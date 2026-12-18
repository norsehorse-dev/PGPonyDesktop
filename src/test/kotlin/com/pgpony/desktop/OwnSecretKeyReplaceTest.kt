// OwnSecretKeyReplaceTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group A, Android 4.7.0 item 47, #78): "Use the secret keys from
// this file". Your own key pair, exported again elsewhere after a passphrase change, replaces the
// stored secret keys once every secret key in the file unlocks with the passphrase given and
// proves to be this key's. Anything less imports nothing and keeps what is stored.

package com.pgpony.desktop

import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.SecretKeyCheck
import com.pgpony.android.crypto.SigningService
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class OwnSecretKeyReplaceTest {

    private val pass = "test-passphrase"
    private val newPass = "changed-elsewhere"

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
        PassphraseCache.clearAll()
    }

    @AfterTest
    fun unhook() {
        PassphraseCache.clearAll()
        SettingsStores.uninstall()
    }

    private fun temp(): Triple<PGPDatabase, DesktopKeyRepository, DesktopKeyEdits> {
        val dir = Files.createTempDirectory("pgpony-replace-secret-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        return Triple(db, repo, DesktopKeyEdits(repo))
    }

    private fun signs(repo: DesktopKeyRepository, fingerprint: String, passphrase: String): Boolean = runCatching {
        SigningService.shared.signClear("signed", repo.loadSecretKeyRing(fingerprint)!!, passphrase)
            .startsWith("-----BEGIN PGP SIGNED MESSAGE-----")
    }.getOrDefault(false)

    /** A key pair held in both keyrings; elsewhere its passphrase then changes. Returns the changed export. */
    private suspend fun heldThenChangedElsewhere(
        other: DesktopKeyRepository,
        otherEdits: DesktopKeyEdits,
        repo: DesktopKeyRepository,
        signingSubkeyToo: Boolean = false
    ): Pair<String, String> {
        val k = other.generateKey("Replace", "replace@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(other.exportArmoredPrivateKey(k.fingerprint)!!))
        otherEdits.changePassphrase(k.fingerprint, pass, newPass)
        if (signingSubkeyToo) {
            otherEdits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN), null, newPass)
        }
        return k.fingerprint to other.exportArmoredPrivateKey(k.fingerprint)!!
    }

    @Test
    fun thePreviewCountsTheSecretsTheFileProtectsDifferently() = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, _) = temp()
        val k = other.generateKey("Preview", "preview@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val same = other.exportArmoredPrivateKey(k.fingerprint)!!
        assertEquals(0, repo.previewArmoredText(same).single().replaceableSecrets, "a key not held has nothing to replace")
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(same))
        assertEquals(0, repo.previewArmoredText(same).single().replaceableSecrets, "the same file has nothing to replace")
        assertEquals(
            0, repo.previewArmoredText(other.exportArmoredPublicKey(k.fingerprint)!!).single().replaceableSecrets,
            "a public key has nothing to replace"
        )

        otherEdits.changePassphrase(k.fingerprint, pass, newPass)
        val changed = other.exportArmoredPrivateKey(k.fingerprint)!!
        assertEquals(2, repo.previewArmoredText(changed).single().replaceableSecrets, "the primary and its encryption subkey")
        otherDb.close(); db.close()
    }

    @Test
    fun aFileOpensThePreviewOnlyWhenItsSecretsCanBeUsed() = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, _) = temp()
        val k = other.generateKey("File", "file@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val same = other.exportArmoredPrivateKey(k.fingerprint)!!
        assertEquals(null, repo.replaceableSecretsText(same.toByteArray()), "a key not held imports directly")
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(same))
        assertEquals(null, repo.replaceableSecretsText(same.toByteArray()), "the same file imports directly")
        assertEquals(null, repo.replaceableSecretsText(other.exportArmoredPublicKey(k.fingerprint)!!.toByteArray()))
        assertEquals(null, repo.replaceableSecretsText("not a key".toByteArray()))

        otherEdits.changePassphrase(k.fingerprint, pass, newPass)
        val changed = other.exportArmoredPrivateKey(k.fingerprint)!!
        val fromArmored = repo.replaceableSecretsText(changed.toByteArray())
        assertTrue(fromArmored != null, "the changed export opens the preview")
        // gpg --export-secret-keys without --armor writes the binary form.
        val fromBinary = repo.replaceableSecretsText(com.pgpony.android.crypto.pqc.CompositeSigPacket.dearmor(changed))
        assertTrue(fromBinary != null, "so does its binary form")
        assertEquals(2, repo.importReplacingSecrets(fromBinary!!, newPass.toCharArray()).replaced)
        assertTrue(signs(repo, k.fingerprint, newPass))
        otherDb.close(); db.close()
    }

    @Test
    fun theFilesSecretsReplaceTheStoredOnes() = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, _) = temp()
        val (fp, changed) = heldThenChangedElsewhere(other, otherEdits, repo)

        val done = repo.importReplacingSecrets(changed, newPass.toCharArray())
        assertEquals(2, done.replaced)
        assertEquals(ImportResolution.MERGED_NEW_MATERIAL, done.resolution)
        assertTrue(signs(repo, fp, newPass), "the key opens with the file's passphrase")
        assertTrue(!signs(repo, fp, pass), "and no longer with the one it had here")
        assertEquals(0, repo.previewArmoredText(changed).single().replaceableSecrets, "nothing is left to replace")
        assertEquals(0, repo.importReplacingSecrets(changed, newPass.toCharArray()).replaced, "again replaces nothing")
        otherDb.close(); db.close()
    }

    @Test
    fun aSubkeyAddedElsewhereAndTheChangedPassphraseEndUnderOnePassphrase() = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, edits) = temp()
        val (fp, changed) = heldThenChangedElsewhere(other, otherEdits, repo, signingSubkeyToo = true)
        val before = edits.subkeyRows(repo.byFingerprint(fp)!!).size

        val done = repo.importReplacingSecrets(changed, newPass.toCharArray())
        assertEquals(2, done.replaced, "the two secrets held before; the new subkey is added, not replaced")
        assertEquals(before + 1, edits.subkeyRows(repo.byFingerprint(fp)!!).size)
        assertTrue(signs(repo, fp, newPass))
        // Every secret now opens with the file's passphrase: changing it here needs only that one.
        edits.changePassphrase(fp, newPass, "third-passphrase")
        assertTrue(signs(repo, fp, "third-passphrase"))
        otherDb.close(); db.close()
    }

    @Test
    fun aWrongOrMissingPassphraseImportsNothing() = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, edits) = temp()
        val (fp, changed) = heldThenChangedElsewhere(other, otherEdits, repo, signingSubkeyToo = true)
        val publicBefore = repo.exportArmoredPublicKey(fp)
        val secretBefore = repo.exportArmoredPrivateKey(fp)
        val subkeysBefore = edits.subkeyRows(repo.byFingerprint(fp)!!).size

        val wrong = assertFailsWith<SecretsNotReplaced> { repo.importReplacingSecrets(changed, "not-it".toCharArray()) }
        assertEquals(SecretKeyCheck.SecretMatch.WRONG_PASSPHRASE, wrong.match)
        val missing = assertFailsWith<SecretsNotReplaced> { repo.importReplacingSecrets(changed, null) }
        assertEquals(SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE, missing.match)
        // The passphrase the key has here is not the file's either.
        assertFailsWith<SecretsNotReplaced> { repo.importReplacingSecrets(changed, pass.toCharArray()) }

        assertEquals(publicBefore, repo.exportArmoredPublicKey(fp), "the stored public key is untouched")
        assertEquals(secretBefore, repo.exportArmoredPrivateKey(fp), "the stored secret key is untouched")
        assertEquals(subkeysBefore, edits.subkeyRows(repo.byFingerprint(fp)!!).size, "no subkey was added")
        assertTrue(signs(repo, fp, pass), "the key still opens with the passphrase it had here")
        otherDb.close(); db.close()
    }

    @Test
    fun anotherKeysSecretIsNeverTakenForThisOne() = runBlocking {
        val (db, repo, _) = temp()
        val mine = repo.generateKey("Mine", "mine@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val (otherDb, other, _) = temp()
        val theirs = other.generateKey("Theirs", "theirs@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        // A key not held here imports as it always does, and replaces nothing.
        val done = repo.importReplacingSecrets(other.exportArmoredPrivateKey(theirs.fingerprint)!!, pass.toCharArray())
        assertEquals(0, done.replaced)
        assertEquals(ImportResolution.INSERTED, done.resolution)
        assertTrue(signs(repo, mine.fingerprint, pass))
        otherDb.close(); db.close()
    }
}
