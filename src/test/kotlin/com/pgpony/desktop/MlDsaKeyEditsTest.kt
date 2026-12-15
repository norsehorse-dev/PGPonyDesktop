// MlDsaKeyEditsTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group A, Android 4.8.1 items 1 and 2): the key edits that had no
// branch for an ML-DSA key and failed on one. Bouncy Castle cannot load a composite primary, so
// each edit runs on the key's packets through the vendored CompositePrimaryKeyGen, the way the
// Android repository does it. Every edit is checked the same way: all of the key's signatures still
// verify (sanitize drops nothing), and the key still opens with its passphrase.

package com.pgpony.desktop

import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.CertificateBindings
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.KeyExpirationService
import com.pgpony.android.crypto.RevocationError
import com.pgpony.android.crypto.UserIdService
import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.RevocationReason
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.math.abs
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MlDsaKeyEditsTest {

    private val pass = "test-passphrase"
    private val suites = listOf(KeyAlgorithm.MLDSA65_ED25519_V6, KeyAlgorithm.MLDSA87_ED448_V6)

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
    }

    @AfterTest
    fun unhook() = SettingsStores.uninstall()

    private fun temp(): Triple<PGPDatabase, DesktopKeyRepository, DesktopKeyEdits> {
        val dir = Files.createTempDirectory("pgpony-mldsa-edits-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        return Triple(db, repo, DesktopKeyEdits(repo))
    }

    /**
     * The stored public copy keeps the self-signature an edit replaced beside the new one (the edit
     * is merged into it), and the newer one wins. Two edits of the same signature inside one second
     * would tie, which no one does by hand, so the tests step over the second between them.
     */
    private fun nextSecond() = Thread.sleep(1100)

    /** Every signature on the stored public key verifies, and the secret still opens. */
    private suspend fun assertSound(repo: DesktopKeyRepository, fingerprint: String, passphrase: String?, what: String) {
        val public = assertNotNull(repo.rawPublicBytes(fingerprint), "$what: the public key is stored")
        assertEquals(public.size, CertificateBindings.sanitized(public).size, "$what: every signature verifies")
        assertNotNull(
            repo.loadCompositeKeyInfo(fingerprint, passphrase?.toCharArray())?.compositeSecret,
            "$what: the key still opens"
        )
    }

    @Test
    fun expiryIsSetChangedAndRemoved() = runBlocking {
        for (suite in suites) for (p in listOf<String?>(null, pass)) {
            val (db, repo, _) = temp()
            val k = repo.generateKey("ML Expiry", "mlexpiry@pgpony.app", suite, p)
            val what = "${suite.name}, ${if (p == null) "no passphrase" else "passphrase"}"

            val inAYear = System.currentTimeMillis() / 1000L + 365L * 24 * 60 * 60
            repo.setKeyExpirationSoftware(k.fingerprint, inAYear, p)
            val set = assertNotNull(repo.byFingerprint(k.fingerprint)!!.expiresAt, "$what: the row has the expiry")
            assertTrue(abs(set - inAYear * 1000L) < 2000L, "$what: the row's expiry is the one asked for")
            assertNotNull(repo.loadCompositePublicInfo(k.fingerprint)!!.expirationSeconds, "$what: the key carries it")
            assertSound(repo, k.fingerprint, p, "$what, expiry set")

            nextSecond()
            val inTwoYears = inAYear + 365L * 24 * 60 * 60
            repo.setKeyExpirationSoftware(k.fingerprint, inTwoYears, p)
            assertTrue(abs(repo.byFingerprint(k.fingerprint)!!.expiresAt!! - inTwoYears * 1000L) < 2000L, "$what: changed")
            assertSound(repo, k.fingerprint, p, "$what, expiry changed")

            nextSecond()
            repo.setKeyExpirationSoftware(k.fingerprint, null, p)
            assertNull(repo.byFingerprint(k.fingerprint)!!.expiresAt, "$what: never expires")
            assertNull(repo.loadCompositePublicInfo(k.fingerprint)!!.expirationSeconds, "$what: the key says never")
            assertSound(repo, k.fingerprint, p, "$what, expiry removed")
            db.close()
        }
    }

    @Test
    fun aWrongOrMissingPassphraseChangesNothing() = runBlocking {
        val (db, repo, edits) = temp()
        val k = repo.generateKey("ML Locked", "mllocked@pgpony.app", KeyAlgorithm.MLDSA65_ED25519_V6, pass)
        val secretBefore = repo.exportArmoredPrivateKey(k.fingerprint)
        val publicBefore = repo.exportArmoredPublicKey(k.fingerprint)
        val inAYear = System.currentTimeMillis() / 1000L + 365L * 24 * 60 * 60

        assertFailsWith<KeyExpirationService.ExpirationError.PassphraseRequired> {
            repo.setKeyExpirationSoftware(k.fingerprint, inAYear, null)
        }
        assertFailsWith<KeyExpirationService.ExpirationError.InvalidPassphrase> {
            repo.setKeyExpirationSoftware(k.fingerprint, inAYear, "not-the-passphrase")
        }
        assertFailsWith<UserIdService.UserIdError.InvalidPassphrase> {
            edits.setNotations(k.fingerprint, listOf(UserIdService.Notation("proof@pgpony.app", "x")), "not-the-passphrase")
        }
        assertFailsWith<RevocationError.InvalidPassphrase> {
            repo.applyRevocation(k.fingerprint, RevocationReason.entries.first(), null, "not-the-passphrase")
        }
        assertEquals(secretBefore, repo.exportArmoredPrivateKey(k.fingerprint), "the secret key is as it was")
        assertEquals(publicBefore, repo.exportArmoredPublicKey(k.fingerprint), "the public key is as it was")
        assertNull(repo.byFingerprint(k.fingerprint)!!.expiresAt)
        assertTrue(!repo.byFingerprint(k.fingerprint)!!.isRevoked)
        db.close()
    }

    @Test
    fun userIdsMakePrimaryAndRevoke() = runBlocking {
        for (suite in suites) for (p in listOf<String?>(null, pass)) {
            val (db, repo, edits) = temp()
            val k = repo.generateKey("ML Ids", "mlids@pgpony.app", suite, p)
            val what = "${suite.name}, ${if (p == null) "no passphrase" else "passphrase"}"
            val work = "ML Ids Work <mlwork@pgpony.app>"
            edits.addUserId(k.fingerprint, work, makePrimary = false, passphrase = p)

            nextSecond()
            edits.setPrimaryUserId(k.fingerprint, work, p)
            var rows = edits.userIdRows(repo.byFingerprint(k.fingerprint)!!)
            assertEquals(2, rows.size, what)
            assertEquals(work, rows.single { it.isPrimary }.raw, "$what: the chosen User ID is primary")
            assertEquals("mlwork@pgpony.app", repo.byFingerprint(k.fingerprint)!!.userEmail, "$what: the row follows it")
            assertSound(repo, k.fingerprint, p, "$what, primary User ID")

            edits.revokeUserId(k.fingerprint, k.userID, RevocationReason.entries.first(), "retired", p)
            rows = edits.userIdRows(repo.byFingerprint(k.fingerprint)!!)
            assertTrue(rows.single { it.raw == k.userID }.isRevoked, "$what: the first User ID is revoked")
            assertTrue(!rows.single { it.raw == work }.isRevoked, "$what: the other one is not")
            assertSound(repo, k.fingerprint, p, "$what, User ID revoked")

            assertFailsWith<UserIdService.UserIdError.Failed>("$what: the last live User ID stays") {
                edits.revokeUserId(k.fingerprint, work, RevocationReason.entries.first(), null, p)
            }
            db.close()
        }
    }

    @Test
    fun notationsAreSetReadAndCleared() = runBlocking {
        for (suite in suites) {
            val (db, repo, edits) = temp()
            val k = repo.generateKey("ML Notes", "mlnotes@pgpony.app", suite, pass)
            val notations = listOf(
                UserIdService.Notation("proof@pgpony.app", "https://example.org/mlnotes"),
                UserIdService.Notation("second@pgpony.app", "value two")
            )
            edits.setNotations(k.fingerprint, notations, pass)
            assertEquals(notations, edits.readNotations(k.fingerprint), suite.name)
            assertSound(repo, k.fingerprint, pass, "${suite.name}, notations set")

            nextSecond()
            edits.setNotations(k.fingerprint, emptyList(), pass)
            assertEquals(emptyList(), edits.readNotations(k.fingerprint), suite.name)

            assertFailsWith<UserIdService.UserIdError.UnsupportedKey> {
                edits.setNotations(k.fingerprint, listOf(UserIdService.Notation("no-at-sign", "x")), pass)
            }
            db.close()
        }
    }

    @Test
    fun theKeyIsRevoked() = runBlocking {
        for (suite in suites) for (p in listOf<String?>(null, pass)) {
            val (db, repo, _) = temp()
            val k = repo.generateKey("ML Revoke", "mlrevoke@pgpony.app", suite, p)
            val what = "${suite.name}, ${if (p == null) "no passphrase" else "passphrase"}"
            val cert = repo.applyRevocation(k.fingerprint, RevocationReason.entries.first(), "retired", p)
            assertTrue(cert.contains("BEGIN PGP PUBLIC KEY BLOCK"), "$what: a revocation certificate comes back")
            val row = repo.byFingerprint(k.fingerprint)!!
            assertTrue(row.isRevoked, "$what: the row is revoked")
            assertEquals(cert, row.revocationCertificate, what)
            val public = repo.rawPublicBytes(k.fingerprint)!!
            assertEquals(public.size, CertificateBindings.sanitized(public).size, "$what: the revocation verifies")
            assertEquals(true, CertificateBindings.analyze(public)?.primaryRevoked, "$what: the key reads as revoked")
            db.close()
        }
    }

    /**
     * Android 4.6.3 item 20, which the desktop never took: revoking a subkey of a protected ML-DSA
     * key failed with the right passphrase, as adding a User ID did (covered above).
     */
    @Test
    fun aSubkeyOfAProtectedKeyIsRevoked() = runBlocking {
        val (db, repo, edits) = temp()
        val k = repo.generateKey("ML Subkey", "mlsubkey@pgpony.app", KeyAlgorithm.MLDSA65_ED25519_V6, pass)
        val sub = edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).first()
        edits.revokeSubkey(k.fingerprint, sub.fingerprint, RevocationReason.entries.first(), null, pass, allowLastEncryptionSubkey = true)
        assertTrue(edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).first { it.fingerprint == sub.fingerprint }.isRevoked)
        assertSound(repo, k.fingerprint, pass, "subkey revoked")
        db.close()
    }

    /**
     * Android 4.8.2 item 2, reported by email on 4.8.1: an Ed25519 subkey added to a protected
     * ML-DSA key was stored without its own secret, and every edit after it that re-protects the
     * key (Add User ID, Add subkey, Change passphrase) failed on that packet. Fixed in the engine;
     * this is the reported sequence through the desktop's edits.
     */
    @Test
    fun anEd25519SubkeyOnAProtectedKeyDoesNotBreakTheEditsAfterIt() = runBlocking {
        for (suite in suites) {
            val (db, repo, edits) = temp()
            val k = repo.generateKey("ML Ed", "mled@pgpony.app", suite, pass)
            val before = edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).size
            edits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN), null, pass)
            assertEquals(before + 1, edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).size, suite.name)

            edits.addUserId(k.fingerprint, "ML Ed Work <mledwork@pgpony.app>", makePrimary = false, passphrase = pass)
            edits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT), null, pass)
            edits.changePassphrase(k.fingerprint, pass, "another-passphrase")
            edits.addUserId(k.fingerprint, "ML Ed Home <mledhome@pgpony.app>", makePrimary = false, passphrase = "another-passphrase")

            assertEquals(before + 2, edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).size, "${suite.name}: both subkeys are there")
            assertEquals(3, edits.userIdRows(repo.byFingerprint(k.fingerprint)!!).size, "${suite.name}: both User IDs were added")
            assertSound(repo, k.fingerprint, "another-passphrase", "${suite.name}, after the edits")
            db.close()
        }
    }

    /**
     * Android 4.8.1, after its review: the stored public copy can hold a subkey the secret ring
     * lacks, and an edit must not drop it. Made here by putting an older secret ring back under a
     * public copy that has since gained a subkey.
     */
    @Test
    fun anEditKeepsASubkeyOnlyTheStoredPublicCopyHas() = runBlocking {
        val (db, repo, edits) = temp()
        val k = repo.generateKey("ML Merge", "mlmerge@pgpony.app", KeyAlgorithm.MLDSA65_ED25519_V6, null)
        val olderSecret = repo.exportArmoredPrivateKey(k.fingerprint)!!
        edits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT), null, null)
        val withSubkey = CompositeKeyFacade.listSubkeys(repo.rawPublicBytes(k.fingerprint)!!).size
        repo.materials.storeSecret(k.fingerprint, olderSecret)

        val inAYear = System.currentTimeMillis() / 1000L + 365L * 24 * 60 * 60
        repo.setKeyExpirationSoftware(k.fingerprint, inAYear, null)
        assertEquals(
            withSubkey, CompositeKeyFacade.listSubkeys(repo.rawPublicBytes(k.fingerprint)!!).size,
            "the subkey only the stored public copy had is still there"
        )
        assertNotNull(repo.byFingerprint(k.fingerprint)!!.expiresAt)
        db.close()
    }
}
