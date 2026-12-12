// LinuxSecretServiceKeyStore.kt
// PGPony Desktop 4.0.0 (plan section 2): the key that seals the key files, held by the Secret
// Service on Linux (GNOME Keyring, KWallet's Secret Service, KeePassXC) through libsecret. JNA
// calls libsecret-1.so.0, which desktops that run a Secret Service already have.
//
// The item is a password in the default collection, found again by the schema's one attribute.
// Its value is the key as 64 hex digits, since the password calls carry text.
//
// Where there is no Secret Service (a server, an ssh session, a desktop without a keyring) or no
// libsecret, every call here fails with an IOException, and the key files stay plain, as the plan
// says. A locked keyring is the Secret Service's to unlock: it shows its own prompt.
//
// The Secret Service has no add-if-absent: storing an item replaces one with the same
// attributes. Two copies of the app starting together are kept apart by a file lock in the data
// folder for the moment a key is made.
//
// A SecretSchema is laid out by hand (no JNA Structure), for 64-bit Linux, the only kind the app
// ships for: a name pointer, the flags, then 32 attribute slots of a name pointer and a type. One
// slot is used and the zeroed rest ends the list. A GError is a domain, a code and a message
// pointer at offset 8.

package com.pgpony.desktop

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.PointerByReference
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/** libsecret, the synchronous password calls. Each takes its attributes as name, value pairs ended by null. */
@Suppress("FunctionName")
private interface LibSecretLib : Library {
    fun secret_password_lookup_sync(schema: Pointer, cancellable: Pointer?, error: PointerByReference, vararg attributes: Any?): Pointer?
    fun secret_password_store_sync(
        schema: Pointer, collection: String?, label: String, password: String,
        cancellable: Pointer?, error: PointerByReference, vararg attributes: Any?
    ): Boolean
    fun secret_password_clear_sync(schema: Pointer, cancellable: Pointer?, error: PointerByReference, vararg attributes: Any?): Boolean
    fun secret_password_free(password: Pointer)
}

/** GLib: a GError that came back is freed with g_error_free. */
@Suppress("FunctionName")
private interface SecretGLibLib : Library {
    fun g_error_free(error: Pointer)
}

class LinuxSecretServiceKeyStore(
    /** Held for the moment a key is made, so two copies of the app do not each store one. */
    private val lockFile: Path,
    /** The value of the item's one attribute. The tests use their own. */
    private val purpose: String = PURPOSE
) : OsKeyStore {

    override val name: String = "Secret Service"

    override fun load(): ByteArray? {
        val error = PointerByReference()
        val found = secret().secret_password_lookup_sync(schema, null, error, *attributes())
        check(error, "read the key")
        if (found == null) return null
        val hex = try {
            found.getString(0)
        } finally {
            secret().secret_password_free(found)
        }
        return fromHex(hex) ?: throw IOException("Secret Service: the stored item is not a key")
    }

    override fun storeIfAbsent(key: ByteArray): ByteArray {
        lockFile.toAbsolutePath().parent?.let { Files.createDirectories(it) }
        return FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { channel ->
            channel.lock().use { load() ?: storeAndReadBack(key) }
        }
    }

    private fun storeAndReadBack(key: ByteArray): ByteArray {
        val error = PointerByReference()
        val stored = secret().secret_password_store_sync(schema, null, LABEL, toHex(key), null, error, *attributes())
        check(error, "store the key")
        if (!stored) throw IOException("Secret Service: could not store the key")
        return load() ?: throw IOException("Secret Service: the key was stored and cannot be read back")
    }

    override fun delete() {
        val error = PointerByReference()
        secret().secret_password_clear_sync(schema, null, error, *attributes())
        runCatching { Files.deleteIfExists(lockFile) }
        check(error, "delete the key")
    }

    private fun attributes(): Array<Any?> = arrayOf(ATTRIBUTE, purpose, null)

    /** Throws when a call left a GError, with its message. */
    private fun check(error: PointerByReference, what: String) {
        val raised = error.value ?: return
        val message = runCatching { raised.getPointer(8)?.getString(0) }.getOrNull().orEmpty()
        runCatching { glib().g_error_free(raised) }
        throw IOException("Secret Service: could not $what" + if (message.isEmpty()) "" else " ($message)")
    }

    companion object {
        /** The lock file's name in the data folder. */
        const val LOCK_FILE_NAME = "keyfile-wrap.lock"

        private const val SCHEMA_NAME = "app.pgpony.desktop.KeyFiles"
        private const val ATTRIBUTE = "purpose"
        private const val PURPOSE = "key-file-wrap"
        /** What a keyring manager shows as the item's name. */
        private const val LABEL = "PGPony key file protection"

        private const val SCHEMA_SIZE = 592L
        private const val SCHEMA_FIRST_ATTRIBUTE = 16L

        fun isSupported(): Boolean = System.getProperty("os.name").orEmpty().startsWith("Linux", ignoreCase = true)

        private val schemaName: Memory by lazy { cString(SCHEMA_NAME) }
        private val attributeName: Memory by lazy { cString(ATTRIBUTE) }

        /** name, SECRET_SCHEMA_NONE, one string attribute; everything else zero. */
        private val schema: Memory by lazy {
            Memory(SCHEMA_SIZE).apply {
                clear()
                setPointer(0, schemaName)
                setPointer(SCHEMA_FIRST_ATTRIBUTE, attributeName)
            }
        }

        private fun cString(text: String): Memory {
            val bytes = text.toByteArray(Charsets.UTF_8)
            return Memory(bytes.size + 1L).apply {
                write(0, bytes, 0, bytes.size)
                setByte(bytes.size.toLong(), 0)
            }
        }

        private val secretLib: Result<LibSecretLib> by lazy { runCatching { Native.load("secret-1", LibSecretLib::class.java) } }
        private val glibLib: Result<SecretGLibLib> by lazy { runCatching { Native.load("glib-2.0", SecretGLibLib::class.java) } }

        private fun secret(): LibSecretLib =
            secretLib.getOrElse { throw IOException("Secret Service: libsecret is not installed", it) }

        private fun glib(): SecretGLibLib =
            glibLib.getOrElse { throw IOException("Secret Service: GLib is not installed", it) }

        private fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

        private fun fromHex(text: String): ByteArray? {
            if (text.length % 2 != 0 || text.isEmpty()) return null
            return runCatching { ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() } }.getOrNull()
        }
    }
}
