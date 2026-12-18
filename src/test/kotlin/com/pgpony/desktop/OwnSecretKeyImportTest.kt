// OwnSecretKeyImportTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group A, Android 4.7.0 items 40 and 22, #82): importing your own
// secret key over the key pair you already hold. The desktop took nothing from it. Now a subkey
// added elsewhere arrives with its secret, and nothing already held is replaced. Replacing stored
// secrets (item 47) is a later stage with its own choice in the import dialog.

package com.pgpony.desktop

import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.SigningService
import com.pgpony.android.crypto.SubkeyAdmission
import com.pgpony.android.crypto.pqc.CompositeSigPacket
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class OwnSecretKeyImportTest {

    private val pass = "test-passphrase"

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
        val dir = Files.createTempDirectory("pgpony-own-secret-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        return Triple(db, repo, DesktopKeyEdits(repo))
    }

    private suspend fun subkeys(repo: DesktopKeyRepository, edits: DesktopKeyEdits, fingerprint: String) =
        edits.subkeyRows(repo.byFingerprint(fingerprint)!!).map { it.fingerprint }.toSet()

    private fun locations(repo: DesktopKeyRepository, fingerprint: String) =
        SubkeyAdmission.secretLocations(repo.rawSecretBytes(fingerprint))

    /** With the file's passphrase given, and without it (a protected secret passes on its structure). */
    private fun newSubkeysArrive(givePassphrase: Boolean) = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, edits) = temp()
        val k = other.generateKey("Own Secret", "ownsecret@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(other.exportArmoredPrivateKey(k.fingerprint)!!))
        val before = subkeys(repo, edits, k.fingerprint)

        otherEdits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN), null, pass)
        otherEdits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT), null, pass)
        val fuller = other.exportArmoredPrivateKey(k.fingerprint)!!

        assertEquals(
            ImportResolution.MERGED_NEW_MATERIAL,
            repo.importArmoredKeyDetailed(fuller, secretPassphrase = if (givePassphrase) pass.toCharArray() else null)
        )
        val after = subkeys(repo, edits, k.fingerprint)
        val added = after - before
        assertEquals(2, added.size, "both subkeys made elsewhere are on the key")
        val where = locations(repo, k.fingerprint)
        for (fp in added) {
            assertEquals(SubkeyAdmission.SecretLocation.ON_DEVICE, where[fp.uppercase()], "the secret of $fp came with it")
        }
        for (fp in before) {
            assertEquals(SubkeyAdmission.SecretLocation.ON_DEVICE, where[fp.uppercase()], "the secret of $fp is still here")
        }
        val signed = SigningService.shared.signClear("still signs", repo.loadSecretKeyRing(k.fingerprint)!!, pass)
        assertTrue(signed.startsWith("-----BEGIN PGP SIGNED MESSAGE-----"))

        assertEquals(ImportResolution.ALREADY_IN_KEYRING, repo.importArmoredKeyDetailed(fuller), "again changes nothing")
        otherDb.close(); db.close()
    }

    @Test fun newSubkeysArriveWithTheirSecretsWhenThePassphraseIsGiven() = newSubkeysArrive(givePassphrase = true)
    @Test fun newSubkeysArriveWithTheirSecretsWithoutThePassphrase() = newSubkeysArrive(givePassphrase = false)

    @Test
    fun aSecretAlreadyHeldIsNeverReplaced() = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, edits) = temp()
        val k = other.generateKey("Held", "held@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(other.exportArmoredPrivateKey(k.fingerprint)!!))
        val heldBefore = repo.exportArmoredPrivateKey(k.fingerprint)!!
        val before = subkeys(repo, edits, k.fingerprint)

        // Elsewhere the passphrase changes and a subkey is added.
        otherEdits.changePassphrase(k.fingerprint, pass, "changed-elsewhere")
        // An encryption subkey, so that signing below still goes to the primary: a new signing
        // subkey would be the one picked, and it opens only with the passphrase of the file.
        otherEdits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT), null, "changed-elsewhere")
        val changed = other.exportArmoredPrivateKey(k.fingerprint)!!

        assertEquals(
            ImportResolution.MERGED_NEW_MATERIAL,
            repo.importArmoredKeyDetailed(changed, secretPassphrase = "changed-elsewhere".toCharArray())
        )
        assertEquals(before.size + 1, subkeys(repo, edits, k.fingerprint).size, "the new subkey arrives")
        // The secrets held before are the ones still held: they still differ from the file's,
        // and the key still opens with the passphrase it had here.
        val stillDifferent = SubkeyAdmission.replaceableSecrets(
            repo.rawSecretBytes(k.fingerprint)!!, CompositeSigPacket.dearmor(changed)
        )
        assertEquals(
            SubkeyAdmission.replaceableSecrets(CompositeSigPacket.dearmor(heldBefore), CompositeSigPacket.dearmor(changed)),
            stillDifferent,
            "no stored secret was replaced by the file's"
        )
        assertTrue(stillDifferent.isNotEmpty())
        val signed = SigningService.shared.signClear("old passphrase", repo.loadSecretKeyRing(k.fingerprint)!!, pass)
        assertTrue(signed.startsWith("-----BEGIN PGP SIGNED MESSAGE-----"), "the primary still opens with the passphrase it had here")
        otherDb.close(); db.close()
    }
}
