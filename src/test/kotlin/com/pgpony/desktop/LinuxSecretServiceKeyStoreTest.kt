// LinuxSecretServiceKeyStoreTest.kt
// PGPony Desktop 4.0.0 (plan section 2): the Secret Service binding for the key that seals key
// files. It makes and deletes a real item in the default keyring, so it runs only on Linux, only
// in a desktop session with a Secret Service (GNOME Keyring, KWallet, KeePassXC), and only when
// asked:
//   ./gradlew test --tests "com.pgpony.desktop.LinuxSecretServiceKeyStoreTest" -DrunSecretService=true
// Each run uses an attribute value of its own and deletes its item at the end. It never touches
// the item the app itself would use.

package com.pgpony.desktop

import org.junit.Assume.assumeTrue
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LinuxSecretServiceKeyStoreTest {

    private fun folder(): Path {
        assumeTrue("uses the keyring: run with -DrunSecretService=true", System.getProperty("runSecretService") == "true")
        assumeTrue("Linux only", LinuxSecretServiceKeyStore.isSupported())
        return Files.createTempDirectory("pgpony-secret-service-test")
    }

    private fun store(dir: Path) = LinuxSecretServiceKeyStore(
        dir.resolve(LinuxSecretServiceKeyStore.LOCK_FILE_NAME), purpose = "test-${UUID.randomUUID()}"
    )

    @Test
    fun aKeyIsStoredOnceReadBackAndDeleted() {
        val dir = folder()
        val keyring = store(dir)
        try {
            assertNull(keyring.load(), "a new attribute value holds nothing")
            val first = ByteArray(KeyFileWrap.KEY_BYTES) { (it + 1).toByte() }
            assertContentEquals(first, keyring.storeIfAbsent(first))
            assertContentEquals(first, keyring.load())

            // A second key does not replace the first: the earlier one is answered.
            val second = ByteArray(KeyFileWrap.KEY_BYTES) { 0x55 }
            assertContentEquals(first, keyring.storeIfAbsent(second))
            assertContentEquals(first, keyring.load())

            keyring.delete()
            assertNull(keyring.load())
            assertFalse(Files.exists(dir.resolve(LinuxSecretServiceKeyStore.LOCK_FILE_NAME)), "the lock file goes with the key")
            keyring.delete()
        } finally {
            runCatching { keyring.delete() }
        }
    }

    @Test
    fun keyFilesSealWithAKeyInTheKeyringAndOpenNothingOnceItIsDeleted() {
        val dir = folder()
        val keyring = store(dir)
        val keysDir = dir.resolve("keys")
        val fingerprint = "EEEE000000000000000000000000000000000005"
        try {
            val keys = KeyMaterialStore(keysDir, wrap = KeyFileWrap(keyring))
            assertTrue(keys.sealsFiles)
            keys.storeSecret(fingerprint, "secret half\n")
            assertEquals("secret half\n", KeyMaterialStore(keysDir, wrap = KeyFileWrap(keyring)).loadSecret(fingerprint))

            keys.destroyWrapKey()
            assertNull(keyring.load())
            val gone = runCatching { KeyMaterialStore(keysDir, wrap = KeyFileWrap(keyring)).loadSecret(fingerprint) }
            assertEquals(KeyFileWrapException.Reason.KEY_MISSING, (gone.exceptionOrNull() as? KeyFileWrapException)?.reason)
        } finally {
            runCatching { keyring.delete() }
        }
    }
}
