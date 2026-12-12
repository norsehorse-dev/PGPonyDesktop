// WindowsDpapiKeyStore.kt
// PGPony Desktop 4.0.0 (plan section 2): the key that seals the key files, protected by Windows
// DPAPI for the current user. Nothing to install: crypt32.dll is part of Windows, and JNA calls it.
//
// Windows has no store that hands a secret back by name the way the macOS Keychain does without
// also writing it to a file of its own, so the plan keeps it simple: CryptProtectData seals the
// key for this Windows user on this computer, and the sealed blob is one small file in the data
// folder. Another user, or the same files on another computer, cannot open the blob.
//
// What this does and does not give (also in the plan): destroying the key means deleting that
// file, and the file sits on the same disk as the key files. Old blocks of it that the disk still
// holds open only with this user's Windows sign-in, which is more than the key files had before,
// and less than a key that a chip can be told to forget.
//
// A DATA_BLOB is a length and a pointer. It is laid out by hand here (no JNA Structure): the
// pointer sits at offset 8 on 64-bit Windows and 4 on 32-bit.

package com.pgpony.desktop

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.ptr.PointerByReference
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom

/** crypt32.dll, the two DPAPI calls. BOOL comes back as a Boolean. */
@Suppress("FunctionName")
private interface Crypt32Lib : Library {
    fun CryptProtectData(
        dataIn: Pointer, description: WString?, entropy: Pointer?, reserved: Pointer?,
        prompt: Pointer?, flags: Int, dataOut: Pointer
    ): Boolean

    fun CryptUnprotectData(
        dataIn: Pointer, description: PointerByReference?, entropy: Pointer?, reserved: Pointer?,
        prompt: Pointer?, flags: Int, dataOut: Pointer
    ): Boolean
}

/** kernel32.dll: the blobs DPAPI hands back are freed with LocalFree. */
@Suppress("FunctionName")
private interface DpapiKernel32Lib : Library {
    fun LocalFree(memory: Pointer): Pointer?
}

class WindowsDpapiKeyStore(private val file: Path) : OsKeyStore {

    override val name: String = "Windows DPAPI"

    override fun load(): ByteArray? {
        if (!Files.exists(file)) return null
        return unprotect(Files.readAllBytes(file))
    }

    override fun storeIfAbsent(key: ByteArray): ByteArray {
        if (!Files.exists(file)) {
            val parent = file.toAbsolutePath().parent
            Files.createDirectories(parent)
            val tmp = parent.resolve(".${file.fileName}.${java.lang.Long.toHexString(random.nextLong())}.tmp")
            try {
                Files.write(tmp, protect(key))
                // A plain move never replaces a file on Windows, so of two copies of the app
                // starting together one wins here and the other reads the winner's key below.
                try {
                    Files.move(tmp, file)
                } catch (_: FileAlreadyExistsException) {
                }
            } finally {
                runCatching { Files.deleteIfExists(tmp) }
            }
        }
        return load() ?: throw IOException("DPAPI: the key was stored and cannot be read back")
    }

    override fun delete() = OwnerOnlyPaths.wipe(file)

    private fun protect(plain: ByteArray): ByteArray = transform(plain, "seal the key") { input, entropy, output ->
        crypt32.CryptProtectData(input, null, entropy, null, null, CRYPTPROTECT_UI_FORBIDDEN, output)
    }

    private fun unprotect(sealed: ByteArray): ByteArray = transform(sealed, "open the key") { input, entropy, output ->
        crypt32.CryptUnprotectData(input, null, entropy, null, null, CRYPTPROTECT_UI_FORBIDDEN, output)
    }

    private fun transform(data: ByteArray, what: String, call: (Pointer, Pointer, Pointer) -> Boolean): ByteArray {
        if (data.isEmpty()) throw IOException("DPAPI: could not $what (nothing to work on)")
        val inBytes = Memory(data.size.toLong()).apply { write(0, data, 0, data.size) }
        val entropyBytes = Memory(ENTROPY.size.toLong()).apply { write(0, ENTROPY, 0, ENTROPY.size) }
        val input = blob(inBytes, data.size)
        val entropy = blob(entropyBytes, ENTROPY.size)
        val output = Memory(BLOB_SIZE).apply { clear() }
        try {
            if (!call(input, entropy, output)) {
                throw IOException("DPAPI: could not $what (Windows error ${Native.getLastError()})")
            }
            val length = output.getInt(0)
            val start = output.getPointer(POINTER_OFFSET) ?: throw IOException("DPAPI: could not $what (no data came back)")
            try {
                return start.getByteArray(0, length)
            } finally {
                kernel32.LocalFree(start)
            }
        } finally {
            inBytes.clear()
        }
    }

    /** A DATA_BLOB naming [length] octets at [bytes]. */
    private fun blob(bytes: Memory, length: Int): Memory = Memory(BLOB_SIZE).apply {
        clear()
        setInt(0, length)
        setPointer(POINTER_OFFSET, bytes)
    }

    companion object {
        /** The sealed key, beside the key files' folder in the data folder. */
        const val FILE_NAME = "keyfile-wrap.dpapi"

        private const val CRYPTPROTECT_UI_FORBIDDEN = 0x1
        private val POINTER_OFFSET: Long = if (Native.POINTER_SIZE == 8) 8L else 4L
        private val BLOB_SIZE: Long = POINTER_OFFSET + Native.POINTER_SIZE

        /** Mixed in by DPAPI, so a blob sealed for something else by this user does not open here. */
        private val ENTROPY: ByteArray = "app.pgpony.desktop.keyfiles".toByteArray(Charsets.US_ASCII)

        private val random = SecureRandom()

        fun isSupported(): Boolean = System.getProperty("os.name").orEmpty().startsWith("Windows", ignoreCase = true)

        private val crypt32: Crypt32Lib by lazy { Native.load("crypt32", Crypt32Lib::class.java) }
        private val kernel32: DpapiKernel32Lib by lazy { Native.load("kernel32", DpapiKernel32Lib::class.java) }
    }
}
