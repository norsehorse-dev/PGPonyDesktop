// SignatureHashSettingTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group B, Android 4.8.4 item 7): Settings > Signature hash. The
// choice is the vendored SignatureHashPref, a file in the data folder read on every signature, so
// the window, the CLI and the git signing shim agree. Clear All Data removes it.

package com.pgpony.desktop

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.SignatureHashPref
import com.pgpony.android.crypto.SigningService
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import org.bouncycastle.bcpg.HashAlgorithmTags
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SignatureHashSettingTest {

    private val pass = "test-passphrase"
    private val dir = Files.createTempDirectory("pgpony-sig-hash-test")

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
        PassphraseCache.clearAll()
        SignatureHashPref.dirOverride = dir.toFile()
    }

    @AfterTest
    fun unhook() {
        SignatureHashPref.dirOverride = null
        ClearAllData.dataDirOverride = null
        ClearAllData.prefsRootOverride = null
        PassphraseCache.clearAll()
        SettingsStores.uninstall()
    }

    @Test
    fun aSignatureUsesTheChosenHashAndClearAllDataForgetsTheChoice() = runBlocking {
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        val k = repo.generateKey("Hash", "hash@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val ring = repo.loadSecretKeyRing(k.fingerprint)!!

        assertEquals(HashAlgorithmTags.SHA256, SignatureHashPref.current(), "SHA-256 until chosen otherwise")
        assertTrue(SigningService.shared.signClear("text", ring, pass).contains("Hash: SHA256"))

        SignatureHashPref.set(HashAlgorithmTags.SHA512)
        assertTrue(Files.exists(dir.resolve(SignatureHashPref.FILE)))
        assertTrue(SigningService.shared.signClear("text", ring, pass).contains("Hash: SHA512"))

        // The git signing shim reports what the signature really used.
        val signed = ShimSigner.sign(repo, repo.byFingerprint(k.fingerprint)!!, "commit".toByteArray(), pass)
        assertTrue(signed is ShimSigner.Result.Signed)
        assertEquals(HashAlgorithmTags.SHA512, (signed as ShimSigner.Result.Signed).hashAlgo)

        ClearAllData.dataDirOverride = dir
        ClearAllData.prefsRootOverride = MemoryPreferences()
        ClearAllData.run(DesktopKeyEdits(repo))
        assertTrue(!Files.exists(dir.resolve(SignatureHashPref.FILE)), "Clear All Data removes the choice")
        assertEquals(HashAlgorithmTags.SHA256, SignatureHashPref.current())
        db.close()
    }
}
