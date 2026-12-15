// RawKeyImportMergeTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group A, Android 4.8.1 item 3 and 4.8.5 item 5): importing a copy
// of a key that is already held, for the two kinds of key Bouncy Castle does not load (an ML-DSA
// key, and a v4 key with an ML-KEM subkey). Before 4.0.0 the desktop took nothing from such a copy.
// Now it is merged into the stored one: what the new copy adds arrives, what the stored copy has
// stays, and the expiry follows the newest self-signature.

package com.pgpony.desktop

import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositeSuite
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.math.abs
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RawKeyImportMergeTest {

    private val pass = "test-passphrase"

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
    }

    @AfterTest
    fun unhook() = SettingsStores.uninstall()

    private fun temp(): Triple<PGPDatabase, DesktopKeyRepository, DesktopKeyEdits> {
        val dir = Files.createTempDirectory("pgpony-import-merge-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        return Triple(db, repo, DesktopKeyEdits(repo))
    }

    /** Self-signatures made in the same second tie; see MlDsaKeyEditsTest. */
    private fun nextSecond() = Thread.sleep(1100)

    @Test
    fun aHeldMlDsaKeyTakesWhatANewerCopyAddsAndKeepsItAgainstAnOlderOne() = runBlocking {
        val (ownerDb, owner, ownerEdits) = temp()
        val (db, repo, edits) = temp()
        val k = owner.generateKey("ML Owner", "mlowner@pgpony.app", KeyAlgorithm.MLDSA65_ED25519_V6, null)
        val first = owner.exportArmoredPublicKey(k.fingerprint)!!
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(first))
        assertNull(repo.byFingerprint(k.fingerprint)!!.expiresAt)

        nextSecond()
        val inAYear = System.currentTimeMillis() / 1000L + 365L * 24 * 60 * 60
        owner.setKeyExpirationSoftware(k.fingerprint, inAYear, null)
        ownerEdits.addUserId(k.fingerprint, "ML Owner Work <mlownerwork@pgpony.app>", makePrimary = false, passphrase = null)
        val newer = owner.exportArmoredPublicKey(k.fingerprint)!!

        assertEquals(ImportResolution.MERGED_NEW_MATERIAL, repo.importArmoredKeyDetailed(newer), "the newer copy is taken")
        val row = repo.byFingerprint(k.fingerprint)!!
        assertTrue(abs(assertNotNull(row.expiresAt) - inAYear * 1000L) < 2000L, "the expiry changed elsewhere arrives")
        assertEquals(2, edits.userIdRows(row).size, "the User ID added elsewhere arrives")

        assertEquals(ImportResolution.ALREADY_IN_KEYRING, repo.importArmoredKeyDetailed(newer), "the same copy again changes nothing")
        assertEquals(ImportResolution.ALREADY_IN_KEYRING, repo.importArmoredKeyDetailed(first), "an older copy changes nothing")
        val after = repo.byFingerprint(k.fingerprint)!!
        assertEquals(2, edits.userIdRows(after).size, "the older copy takes nothing away")
        assertEquals(row.expiresAt, after.expiresAt, "and does not bring the old expiry back")
        ownerDb.close(); db.close()
    }

    @Test
    fun theOwnersFullKeyAddsASubkeyToAKeyPairAlreadyHeld() = runBlocking {
        val (ownerDb, owner, ownerEdits) = temp()
        val (db, repo, _) = temp()
        val k = owner.generateKey("ML Pair", "mlpair@pgpony.app", KeyAlgorithm.MLDSA65_ED25519_V6, null)
        val olderSecret = owner.exportArmoredPrivateKey(k.fingerprint)!!
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(olderSecret))
        assertTrue(repo.byFingerprint(k.fingerprint)!!.isKeyPair)
        val before = CompositeKeyFacade.listSubkeys(repo.rawPublicBytes(k.fingerprint)!!).size

        ownerEdits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT), null, null)
        val fullSecret = owner.exportArmoredPrivateKey(k.fingerprint)!!

        assertEquals(ImportResolution.MERGED_NEW_MATERIAL, repo.importArmoredKeyDetailed(fullSecret))
        assertEquals(
            before + 1, CompositeKeyFacade.listSubkeys(repo.rawPublicBytes(k.fingerprint)!!).size,
            "the subkey the owner added is on the stored public key"
        )
        assertTrue(repo.byFingerprint(k.fingerprint)!!.isKeyPair)
        ownerDb.close(); db.close()
    }

    @Test
    fun aHeldV4KeyWithAnMlKemSubkeyTakesANewerCopyAndKeepsTheSubkey() = runBlocking {
        val (ownerDb, owner, ownerEdits) = temp()
        val (db, repo, edits) = temp()
        val k = owner.generateKey("Kem Owner", "kemowner@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        ownerEdits.addSubkey(k.fingerprint, AddSubkeyChoice.PqEncryption(CompositeSuite.IETF_768), null, pass)
        val first = owner.exportArmoredPublicKey(k.fingerprint)!!
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(first))
        assertNotNull(repo.loadV4Algo35Recipient(k.fingerprint), "the ML-KEM subkey came with the first copy")

        nextSecond()
        ownerEdits.addUserId(k.fingerprint, "Kem Owner Work <kemwork@pgpony.app>", makePrimary = false, passphrase = pass)
        val newer = owner.exportArmoredPublicKey(k.fingerprint)!!

        assertEquals(ImportResolution.MERGED_NEW_MATERIAL, repo.importArmoredKeyDetailed(newer))
        assertEquals(2, edits.userIdRows(repo.byFingerprint(k.fingerprint)!!).size, "the User ID added elsewhere arrives")
        assertNotNull(repo.loadV4Algo35Recipient(k.fingerprint), "the ML-KEM subkey is still usable")
        assertEquals(ImportResolution.ALREADY_IN_KEYRING, repo.importArmoredKeyDetailed(newer))
        ownerDb.close(); db.close()
    }
}
