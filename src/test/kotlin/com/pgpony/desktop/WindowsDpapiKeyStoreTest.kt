// WindowsDpapiKeyStoreTest.kt
// PGPony Desktop 4.0.0 (plan section 2): the DPAPI binding for the key that seals key files.
// Windows only, and it runs in every test run there: it writes nothing outside its own temporary
// folder. tools\windows-dpapi-test.cmd runs it from Explorer.

package com.pgpony.desktop

import org.junit.Assume.assumeTrue
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WindowsDpapiKeyStoreTest {

    private fun folder(): Path {
        assumeTrue("Windows only", WindowsDpapiKeyStore.isSupported())
        return Files.createTempDirectory("pgpony-dpapi-test")
    }

    @Test
    fun aKeyIsSealedOnceReadBackAndDeleted() {
        val file = folder().resolve(WindowsDpapiKeyStore.FILE_NAME)
        val dpapi = WindowsDpapiKeyStore(file)
        assertNull(dpapi.load())

        val first = ByteArray(KeyFileWrap.KEY_BYTES) { (it + 1).toByte() }
        assertContentEquals(first, dpapi.storeIfAbsent(first))
        assertTrue(Files.exists(file))
        val onDisk = Files.readAllBytes(file)
        assertTrue(onDisk.size > first.size, "the file holds a DPAPI blob")
        assertFalse(String(onDisk, Charsets.ISO_8859_1).contains(String(first, Charsets.ISO_8859_1)), "and not the key itself")

        // A second key does not replace the first, and a second object on the same file reads it.
        val second = ByteArray(KeyFileWrap.KEY_BYTES) { 0x55 }
        assertContentEquals(first, dpapi.storeIfAbsent(second))
        assertContentEquals(first, WindowsDpapiKeyStore(file).load())
        Files.newDirectoryStream(file.parent).use { stream ->
            assertEquals(1, stream.count(), "no temporary file is left")
        }

        dpapi.delete()
        assertFalse(Files.exists(file))
        assertNull(dpapi.load())
        dpapi.delete()
    }

    @Test
    fun aChangedBlobIsRefusedAndNeverReplaced() {
        val file = folder().resolve(WindowsDpapiKeyStore.FILE_NAME)
        val dpapi = WindowsDpapiKeyStore(file)
        val key = ByteArray(KeyFileWrap.KEY_BYTES) { 9 }
        dpapi.storeIfAbsent(key)

        val bytes = Files.readAllBytes(file)
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        Files.write(file, bytes)
        assertFailsWith<IOException> { dpapi.load() }
        // A blob that does not open is left alone: a new key over it would end any hope of the old one.
        assertFailsWith<IOException> { dpapi.storeIfAbsent(ByteArray(KeyFileWrap.KEY_BYTES) { 3 }) }
        assertContentEquals(bytes, Files.readAllBytes(file))
    }

    @Test
    fun keyFilesSealWithADpapiKeyAndOpenNothingOnceItIsDeleted() {
        val dir = folder()
        val dpapi = WindowsDpapiKeyStore(dir.resolve(WindowsDpapiKeyStore.FILE_NAME))
        val keysDir = dir.resolve("keys")
        val fingerprint = "DDDD000000000000000000000000000000000004"

        val keys = KeyMaterialStore(keysDir, wrap = KeyFileWrap(dpapi))
        assertTrue(keys.sealsFiles)
        keys.storeSecret(fingerprint, "secret half\n")
        assertEquals("secret half\n", KeyMaterialStore(keysDir, wrap = KeyFileWrap(dpapi)).loadSecret(fingerprint))

        keys.destroyWrapKey()
        assertNull(dpapi.load())
        val gone = runCatching { KeyMaterialStore(keysDir, wrap = KeyFileWrap(dpapi)).loadSecret(fingerprint) }
        assertEquals(KeyFileWrapException.Reason.KEY_MISSING, (gone.exceptionOrNull() as? KeyFileWrapException)?.reason)
    }
}
