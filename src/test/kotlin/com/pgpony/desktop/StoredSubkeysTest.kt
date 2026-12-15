// StoredSubkeysTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group A): three small things about the subkeys of a stored key.
//
//  - Android 4.8.1 item 7 (#119, SubkeyKeep): a write of a stored public key never drops a subkey
//    the primary bound; only Remove subkey takes one out, and only the one it names.
//  - Android 4.8.5 item 1 (#134): a message sent only to a v4 key's ML-KEM subkey decrypts. The
//    desktop already handed the raw key over for such a key; this is the test it did not have.
//  - Android 4.8.1 item 6 (#120): the expiry a subkey row shows is the one in its newest verified
//    binding. The rule itself is the engine's SubkeyShownExpiryTest; here, that the rows use it.

package com.pgpony.desktop

import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.CertificateBindings
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.SubkeyCapability
import com.pgpony.android.crypto.pqc.CompositeSuite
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

class StoredSubkeysTest {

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
        val dir = Files.createTempDirectory("pgpony-stored-subkeys-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        return Triple(db, repo, DesktopKeyEdits(repo))
    }

    private suspend fun subkeys(repo: DesktopKeyRepository, edits: DesktopKeyEdits, fingerprint: String) =
        edits.subkeyRows(repo.byFingerprint(fingerprint)!!).map { it.fingerprint }.toSet()

    @Test
    fun aWriteThatLeavesOutABoundSubkeyKeepsItAndRemoveSubkeyStillRemoves() = runBlocking {
        for (algorithm in listOf(KeyAlgorithm.ED25519_CV25519, KeyAlgorithm.MLDSA65_ED25519_V6)) {
            val (db, repo, edits) = temp()
            val k = repo.generateKey("Keep", "keep@pgpony.app", algorithm, pass)
            val olderPublic = repo.exportArmoredPublicKey(k.fingerprint)!!
            val before = subkeys(repo, edits, k.fingerprint)
            edits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN), null, pass)
            val after = subkeys(repo, edits, k.fingerprint)
            val added = (after - before).single()

            // A write of the older copy, which never had the new subkey.
            repo.materials.storePublic(k.fingerprint, olderPublic)
            assertEquals(after, subkeys(repo, edits, k.fingerprint), "${algorithm.name}: the bound subkey is carried over")

            edits.removeSubkey(k.fingerprint, added, allowLastEncryptionSubkey = true)
            assertEquals(before, subkeys(repo, edits, k.fingerprint), "${algorithm.name}: Remove subkey takes it out")

            // And it stays out: a later write does not bring a removed subkey back.
            repo.materials.storePublic(k.fingerprint, olderPublic)
            assertEquals(before, subkeys(repo, edits, k.fingerprint), "${algorithm.name}: and it stays out")
            db.close()
        }
    }

    @Test
    fun aMessageSentOnlyToAV4KeysMlKemSubkeyDecrypts() = runBlocking {
        val (db, repo, edits) = temp()
        val k = repo.generateKey("Kem Only", "kemonly@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        edits.addSubkey(k.fingerprint, AddSubkeyChoice.PqEncryption(CompositeSuite.IETF_768), null, pass)
        // Take the classical encryption subkey out, so the ML-KEM one is the only way in.
        edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!)
            .filter { !it.algorithmLabel.contains("ML-KEM") && (it.capabilities and SubkeyCapability.Encrypt.flag) != 0 }
            .forEach { edits.removeSubkey(k.fingerprint, it.fingerprint, allowLastEncryptionSubkey = true) }
        val left = edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!)
            .filter { (it.capabilities and SubkeyCapability.Encrypt.flag) != 0 }
        assertEquals(1, left.size, "one encryption subkey is left: ${left.map { it.algorithmLabel }}")
        assertTrue(left.single().algorithmLabel.contains("ML-KEM"))
        assertEquals(KeyAlgorithm.MLKEM768_X25519_V4, repo.byFingerprint(k.fingerprint)!!.algorithm)

        val ops = EncryptOps(repo)
        val plan = ops.plan(listOf(k.fingerprint), signer = null, signerPassphrase = null)
        val armored = String(ops.encryptBytes(plan, "ml-kem only".toByteArray(), null, armor = true))
        assertEquals("ml-kem only", repo.decryptText(armored, pass).plaintext)
        db.close()
    }

    @Test
    fun aSubkeyRowShowsTheExpiryOfItsVerifiedBinding() = runBlocking {
        val (db, repo, edits) = temp()
        val k = repo.generateKey("Shown", "shown@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass, expirationSeconds = 400L * 24 * 60 * 60)
        edits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN), 90L * 24 * 60 * 60, pass)
        val report = assertNotNull(CertificateBindings.analyze(repo.rawPublicBytes(k.fingerprint)!!))
        val rows = edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!)
        assertTrue(rows.size >= 2)
        for (row in rows) {
            val bound = assertNotNull(report.subkeyByFingerprint(row.fingerprint), "the report knows ${row.fingerprint}")
            assertEquals(bound.expiresAtMs, row.expiresAt, "the manage row for ${row.algorithmLabel}")
        }
        val infos = repo.subkeyInfos(k.fingerprint).filter { !it.isPrimary }
        assertEquals(rows.size, infos.size)
        for (info in infos) {
            assertEquals(report.subkeyByFingerprint(info.fingerprintHex)!!.expiresAtMs, info.expiresAtMs, "the detail row for ${info.algorithmLabel}")
        }
        assertTrue(rows.any { it.expiresAt != null }, "at least one subkey carries an expiry")
        db.close()
    }
}
