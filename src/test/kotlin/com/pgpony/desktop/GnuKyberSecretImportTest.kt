// GnuKyberSecretImportTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group A, Android 4.8.3 item 3 and 4.8.5 item 14): a secret key in
// the form GnuPG 2.5 exports it, with a Kyber (ML-KEM) encryption subkey. gpg writes that subkey's
// secret as gpg-agent's S-expression under a GNU S2K, which Bouncy Castle cannot parse; before the
// 4.8.3 engine the key imported as its primary alone. The engine came with the 4.0.0 sync. This is
// the desktop's own run of it, end to end through the repository: import, decrypt, a passphrase
// change, and both exports read back.
//
// The gpg form is made by the engine's own gpg export, so this checks that the desktop's paths
// agree with each other. Files written by a real gpg 2.5 are the engine's GnuCompositeSecretTest
// and a hand check.

package com.pgpony.desktop

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class GnuKyberSecretImportTest {

    private val pass = "test-passphrase"
    private val newPass = "another-passphrase"
    private val text = "kyber round trip"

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
        val dir = Files.createTempDirectory("pgpony-gnu-kyber-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        return Triple(db, repo, DesktopKeyEdits(repo))
    }

    private suspend fun hasKyberSubkey(repo: DesktopKeyRepository, edits: DesktopKeyEdits, fingerprint: String) =
        edits.subkeyRows(repo.byFingerprint(fingerprint)!!).any { it.algorithmLabel.contains("ML-KEM") }

    private fun roundTrip(algorithm: KeyAlgorithm, exportPassphrase: String?) = runBlocking {
        val what = "${algorithm.name}, ${if (exportPassphrase == null) "no passphrase" else "passphrase"}"

        // The owner: a LibrePGP key whose only encryption subkey is the Kyber one, as gpg makes it.
        val (ownerDb, owner, ownerEdits) = temp()
        val k = owner.generateKey("Kyber", "kyber@pgpony.app", algorithm, null)
        ownerEdits.subkeyRows(owner.byFingerprint(k.fingerprint)!!)
            .filter { it.algorithmLabel == "X25519" || it.algorithmLabel == "X448" }
            .forEach { ownerEdits.removeSubkey(k.fingerprint, it.fingerprint, allowLastEncryptionSubkey = true) }
        assertTrue(hasKyberSubkey(owner, ownerEdits, k.fingerprint), "$what: the owner's key has its Kyber subkey")
        val message = owner.encryptText(text, listOf(owner.loadPublicKeyRing(k.fingerprint)!!), null, null)
        val gpgForm = assertNotNull(owner.exportArmoredPrivateKeyGpgCompat(k.fingerprint, exportPassphrase), "$what: the gpg export")

        // Import of the gpg form: the whole key, and the Kyber subkey opens a message.
        val (db, repo, edits) = temp()
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(gpgForm), "$what: the gpg form imports")
        val row = repo.byFingerprint(k.fingerprint)!!
        assertTrue(row.isKeyPair, "$what: as a key pair")
        assertEquals(algorithm, row.algorithm, "$what: named for its Kyber subkey, not as its primary alone")
        assertTrue(hasKyberSubkey(repo, edits, k.fingerprint), "$what: with its Kyber subkey")
        assertEquals(text, repo.decryptText(message, exportPassphrase).plaintext, "$what: and decrypts")

        // A passphrase change keeps the subkey usable.
        PassphraseCache.clearAll()
        edits.changePassphrase(k.fingerprint, exportPassphrase.orEmpty(), newPass)
        assertTrue(hasKyberSubkey(repo, edits, k.fingerprint), "$what: the subkey is still there after a passphrase change")
        assertEquals(text, repo.decryptText(message, newPass).plaintext, "$what: decrypts under the new passphrase")

        // Both exports read back in a fresh keyring and decrypt.
        val exports = mapOf(
            "the export" to assertNotNull(repo.exportArmoredPrivateKey(k.fingerprint)),
            "the export for gpg" to assertNotNull(repo.exportArmoredPrivateKeyGpgCompat(k.fingerprint, newPass), "$what: gpg export again")
        )
        for ((name, armor) in exports) {
            PassphraseCache.clearAll()
            val (db2, repo2, edits2) = temp()
            assertEquals(ImportResolution.INSERTED, repo2.importArmoredKeyDetailed(armor), "$what: $name imports")
            assertTrue(hasKyberSubkey(repo2, edits2, k.fingerprint), "$what: $name carries the Kyber subkey")
            assertEquals(text, repo2.decryptText(message, newPass).plaintext, "$what: $name decrypts")
            db2.close()
        }
        ownerDb.close(); db.close()
    }

    @Test fun kyber768UnprotectedExport() = roundTrip(KeyAlgorithm.MLKEM768_X25519_LIBREPGP, null)
    @Test fun kyber768ProtectedExport() = roundTrip(KeyAlgorithm.MLKEM768_X25519_LIBREPGP, pass)
    @Test fun kyber1024UnprotectedExport() = roundTrip(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, null)
    @Test fun kyber1024ProtectedExport() = roundTrip(KeyAlgorithm.MLKEM1024_X448_LIBREPGP, pass)
}
