// MacKeychainKeyStoreTest.kt
// PGPony Desktop 4.0.0 (plan section 2): the Keychain binding for the key that seals key files.
// It makes and deletes a real item in the login keychain, so it runs only on macOS and only when
// asked:
//   ./gradlew test --tests "com.pgpony.desktop.MacKeychainKeyStoreTest" -DrunKeychain=true
// Each run uses a service name of its own and deletes its item at the end. It never touches the
// item the app itself would use.

package com.pgpony.desktop

import org.junit.Assume.assumeTrue
import java.nio.file.Files
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MacKeychainKeyStoreTest {

    private fun store(): MacKeychainKeyStore {
        assumeTrue("uses the login keychain: run with -DrunKeychain=true", System.getProperty("runKeychain") == "true")
        assumeTrue("macOS only", MacKeychainKeyStore.isSupported())
        return MacKeychainKeyStore(service = "app.pgpony.desktop.test.${UUID.randomUUID()}")
    }

    @Test
    fun theSwitchIsOffSoNoBuildSealsYet() {
        // Until the section is finished, files are sealed only when a build is started with the switch.
        if (System.getProperty(OsKeyStores.SWITCH) != "true") assertNull(OsKeyStores.current())
    }

    @Test
    fun aKeyIsStoredOnceReadBackAndDeleted() {
        val keychain = store()
        try {
            assertNull(keychain.load(), "a new service name holds nothing")
            val first = ByteArray(KeyFileWrap.KEY_BYTES) { (it + 1).toByte() }
            assertContentEquals(first, keychain.storeIfAbsent(first))
            assertContentEquals(first, keychain.load())

            // A second key does not replace the first: the earlier one is answered.
            val second = ByteArray(KeyFileWrap.KEY_BYTES) { 0x55 }
            assertContentEquals(first, keychain.storeIfAbsent(second))
            assertContentEquals(first, keychain.load())

            keychain.delete()
            assertNull(keychain.load())
            keychain.delete()
        } finally {
            runCatching { keychain.delete() }
        }
    }

    @Test
    fun keyFilesSealWithAKeyInTheKeychainAndOpenNothingOnceItIsDeleted() {
        val keychain = store()
        val dir = Files.createTempDirectory("pgpony-keychain-test").resolve("keys")
        val fingerprint = "CCCC000000000000000000000000000000000003"
        try {
            val keys = KeyMaterialStore(dir, wrap = KeyFileWrap(keychain))
            assertTrue(keys.sealsFiles)
            keys.storeSecret(fingerprint, "secret half\n")
            assertEquals("secret half\n", KeyMaterialStore(dir, wrap = KeyFileWrap(keychain)).loadSecret(fingerprint))

            keys.destroyWrapKey()
            assertNull(keychain.load())
            val gone = runCatching { KeyMaterialStore(dir, wrap = KeyFileWrap(keychain)).loadSecret(fingerprint) }
            assertEquals(
                KeyFileWrapException.Reason.KEY_MISSING,
                (gone.exceptionOrNull() as? KeyFileWrapException)?.reason
            )
        } finally {
            runCatching { keychain.delete() }
        }
    }
}
