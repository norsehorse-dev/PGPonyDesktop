// OwnPublicKeyImportTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group A, Android 4.8.5 item 9): importing the public key of a key
// pair you already hold adds the subkeys it binds that the keyring does not have yet. Before, a
// subkey made on another device, or moved to a security key and shared as the public key alone,
// never arrived.

package com.pgpony.desktop

import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class OwnPublicKeyImportTest {

    private val pass = "test-passphrase"

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
    }

    @AfterTest
    fun unhook() = SettingsStores.uninstall()

    private fun temp(): Triple<PGPDatabase, DesktopKeyRepository, DesktopKeyEdits> {
        val dir = Files.createTempDirectory("pgpony-own-public-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        return Triple(db, repo, DesktopKeyEdits(repo))
    }

    @Test
    fun yourOwnPublicKeyAddsTheSubkeysMadeElsewhere() = runBlocking {
        val (otherDb, other, otherEdits) = temp()
        val (db, repo, edits) = temp()
        val k = other.generateKey("Own Key", "ownkey@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        assertEquals(ImportResolution.INSERTED, repo.importArmoredKeyDetailed(other.exportArmoredPrivateKey(k.fingerprint)!!))
        assertTrue(repo.byFingerprint(k.fingerprint)!!.isKeyPair)
        val before = edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).map { it.fingerprint }.toSet()

        otherEdits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_SIGN), null, pass)
        otherEdits.addSubkey(k.fingerprint, AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.X25519_ENCRYPT), null, pass)
        val public = other.exportArmoredPublicKey(k.fingerprint)!!

        assertEquals(ImportResolution.MERGED_NEW_MATERIAL, repo.importArmoredKeyDetailed(public))
        val after = edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).map { it.fingerprint }.toSet()
        assertEquals(before.size + 2, after.size, "both subkeys made elsewhere are on the key now")
        assertTrue(after.containsAll(before), "and the ones it had are still there")
        assertTrue(repo.byFingerprint(k.fingerprint)!!.isKeyPair)

        assertEquals(ImportResolution.ALREADY_IN_KEYRING, repo.importArmoredKeyDetailed(public), "again changes nothing")
        assertEquals(after, edits.subkeyRows(repo.byFingerprint(k.fingerprint)!!).map { it.fingerprint }.toSet())
        otherDb.close(); db.close()
    }
}
