// SubkeysOnlyExportDesktopTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group B, Android 4.8.5 item 3): Export secret key, Subkeys only.
// The copy carries the subkeys' secrets and a stub where the primary's was, as
// `gpg --export-secret-subkeys` writes it, and the stored key is left as it is.

package com.pgpony.desktop

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.OfflineStub
import com.pgpony.android.crypto.SubkeyAdmission
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SubkeysOnlyExportDesktopTest {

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

    private fun temp(): Pair<PGPDatabase, DesktopKeyRepository> {
        val dir = Files.createTempDirectory("pgpony-subkeys-only-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        return db to DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
    }

    private fun exportsWithTheSubkeySecretsAndAStubbedPrimary(gpgCompat: Boolean) = runBlocking {
        val (db, repo) = temp()
        val (otherDb, other) = temp()
        val k = repo.generateKey("Subkeys", "subkeys@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val storedBefore = repo.exportArmoredPrivateKey(k.fingerprint)
        assertTrue(repo.canExportSubkeysOnly(k.fingerprint))

        val exported = repo.exportArmoredSubkeysOnly(k.fingerprint, if (gpgCompat) pass else null, gpgCompat)
        assertNotNull(exported)
        assertEquals(storedBefore, repo.exportArmoredPrivateKey(k.fingerprint), "the stored key is untouched")

        assertEquals(ImportResolution.INSERTED, other.importArmoredKeyDetailed(exported))
        val imported = other.byFingerprint(k.fingerprint)!!
        assertTrue(imported.isKeyPair, "it arrives as a key pair")
        assertEquals(
            OfflineStub.Kind.OFFLINE, OfflineStub.primaryKind(other.loadSecretKeyRing(k.fingerprint)!!),
            "the primary's secret is not in the copy"
        )
        // The location map covers subkeys only; the primary is what the line above checks.
        val subkeys = SubkeyAdmission.secretLocations(other.rawSecretBytes(k.fingerprint))
        assertTrue(subkeys.isNotEmpty())
        assertTrue(subkeys.values.all { it == SubkeyAdmission.SecretLocation.ON_DEVICE }, "every subkey's secret is: $subkeys")

        // The copy has no primary secret to leave out a second time.
        assertTrue(!other.canExportSubkeysOnly(k.fingerprint))
        assertNull(other.exportArmoredSubkeysOnly(k.fingerprint, null, gpgCompat = false))
        db.close(); otherDb.close()
    }

    @Test fun asStored() = exportsWithTheSubkeySecretsAndAStubbedPrimary(gpgCompat = false)
    @Test fun forGnuPG() = exportsWithTheSubkeySecretsAndAStubbedPrimary(gpgCompat = true)

    @Test
    fun aPublicKeyAndAnMlDsaKeyAreNotOffered() = runBlocking {
        val (db, repo) = temp()
        val (otherDb, other) = temp()
        val k = other.generateKey("Contact", "contact@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        repo.importArmoredKeyDetailed(other.exportArmoredPublicKey(k.fingerprint)!!)
        assertTrue(!repo.canExportSubkeysOnly(k.fingerprint), "a contact has no secret to export")
        assertNull(repo.exportArmoredSubkeysOnly(k.fingerprint, null, gpgCompat = false))

        val composite = KeyAlgorithm.entries.first { it.isCompositeSign }
        val pq = repo.generateKey("Composite", "composite@pgpony.app", composite, pass)
        assertTrue(!repo.canExportSubkeysOnly(pq.fingerprint), "an ML-DSA primary is not offered")
        db.close(); otherDb.close()
    }
}
