// KeyFileWrap.kt
// PGPony Desktop 4.0.0 (plan section 2): key files wrapped with a key the operating system holds.
//
// Overwriting a key file does not promise the old blocks are gone on an SSD or a copy-on-write
// file system. So each key file is sealed with one random 256-bit key that lives in the OS (the
// macOS Keychain, Windows DPAPI, the Linux Secret Service), and Clear All Data and the duress
// wipe destroy that one key first. Whatever the disk still holds afterwards opens nothing.
//
// This file is the portable half: the file format, the key's life, and the seam the OS bindings
// sit behind (OsKeyStore). Only the packaged app seals: a development run keeps plain files
// unless it is started with the switch (OsKeyStores has the reason). Portable copies and a
// --data-dir on a drive never wrap (3.1.0 plan 3e.5: passphrase only there).
//
// A wrapped file:  "PGPonyKW" 0x01 | 12-octet nonce | AES-256-GCM ciphertext and tag
// The associated data is the nine header octets followed by the file's name in UTF-8, so a
// wrapped file renamed to another key's name does not open. A file that does not start with the
// header is a plain armored file from before the update, or one the migration has not reached.

package com.pgpony.desktop

import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Where the wrapping key lives. One per operating system; a fake stands in for the unit tests. */
interface OsKeyStore {
    /** A short name for messages and About, such as "Keychain". */
    val name: String

    /** The stored key, or null when none is stored. Throws when the store cannot be reached. */
    fun load(): ByteArray?

    /**
     * Store [key] unless a key is already there, and answer the key that is stored afterwards.
     * Two copies of the app starting at once must end up with the same key, so a binding uses
     * the store's own add-if-absent and never replaces an existing entry.
     */
    fun storeIfAbsent(key: ByteArray): ByteArray

    /** Remove the key. Nothing happens when none is stored. */
    fun delete()
}

class KeyFileWrapException(val reason: Reason, cause: Throwable? = null) : IOException(tr(reason.stringKey), cause) {
    /** [stringKey] names the message the user reads, in the app and on the command line. */
    enum class Reason(val stringKey: String) {
        /** Wrapped files exist and the OS no longer holds their key (cleared, another account, another computer). */
        KEY_MISSING("d_keywrap_err_missing"),
        /** Wrapped files exist and no OS key store answers in this run. */
        NOT_AVAILABLE("d_keywrap_err_unavailable"),
        /** The file does not open with this computer's key: changed, cut short, renamed, or from another computer. */
        DAMAGED("d_keywrap_err_damaged")
    }
}

class KeyFileWrap(private val os: OsKeyStore) {

    private val lock = Any()
    private var key: ByteArray? = null
    private var destroyed = false

    val storeName: String get() = os.name

    /** True when the OS holds the wrapping key. False after [destroyKey] and when the store cannot be read. */
    fun hasKey(): Boolean = runCatching { synchronized(lock) { loadLocked() } != null }.getOrDefault(false)

    /** Why there is no key to use: gone from a store that answers, or a store that does not answer. */
    fun missingReason(): KeyFileWrapException.Reason = try {
        synchronized(lock) { loadLocked() }
        KeyFileWrapException.Reason.KEY_MISSING
    } catch (e: KeyFileWrapException) {
        e.reason
    }

    /** Make the wrapping key when the OS holds none. An existing key is kept. */
    fun createKey() {
        synchronized(lock) {
            if (destroyed) throw KeyFileWrapException(KeyFileWrapException.Reason.KEY_MISSING)
            if (loadLocked() != null) return
            val fresh = ByteArray(KEY_BYTES).also { random.nextBytes(it) }
            val kept = os.storeIfAbsent(fresh)
            if (kept.size != KEY_BYTES) throw KeyFileWrapException(KeyFileWrapException.Reason.DAMAGED)
            key = kept
        }
    }

    /** [plain] sealed for the file called [name]. */
    fun wrap(name: String, plain: ByteArray): ByteArray {
        val k = current()
        val nonce = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(associatedData(name))
        return HEADER + nonce + cipher.doFinal(plain)
    }

    /** The content of the wrapped file called [name]. */
    fun unwrap(name: String, stored: ByteArray): ByteArray {
        if (!isWrapped(stored) || stored.size < HEADER.size + NONCE_BYTES + TAG_BITS / 8) {
            throw KeyFileWrapException(KeyFileWrapException.Reason.DAMAGED)
        }
        val k = current()
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE, SecretKeySpec(k, "AES"),
                GCMParameterSpec(TAG_BITS, stored, HEADER.size, NONCE_BYTES)
            )
            cipher.updateAAD(associatedData(name))
            val from = HEADER.size + NONCE_BYTES
            return cipher.doFinal(stored, from, stored.size - from)
        } catch (e: GeneralSecurityException) {
            throw KeyFileWrapException(KeyFileWrapException.Reason.DAMAGED, e)
        }
    }

    /**
     * Destroy the wrapping key: forgotten here first, then removed from the OS. Every wrapped
     * file is unreadable from this call on, and this object makes no new key afterwards.
     */
    fun destroyKey() {
        synchronized(lock) {
            destroyed = true
            key?.fill(0)
            key = null
        }
        os.delete()
    }

    private fun current(): ByteArray =
        synchronized(lock) { loadLocked() } ?: throw KeyFileWrapException(KeyFileWrapException.Reason.KEY_MISSING)

    private fun loadLocked(): ByteArray? {
        if (destroyed) return null
        key?.let { return it }
        val found: ByteArray? = try {
            os.load()
        } catch (e: Exception) {
            throw KeyFileWrapException(KeyFileWrapException.Reason.NOT_AVAILABLE, e)
        }
        val loaded = found ?: return null
        if (loaded.size != KEY_BYTES) throw KeyFileWrapException(KeyFileWrapException.Reason.DAMAGED)
        key = loaded
        return loaded
    }

    private fun associatedData(name: String): ByteArray = HEADER + name.toByteArray(Charsets.UTF_8)

    companion object {
        const val KEY_BYTES = 32
        private const val NONCE_BYTES = 12
        private const val TAG_BITS = 128
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private val random = SecureRandom()

        /** "PGPonyKW" and the format version. No armored file starts with these octets. */
        internal val HEADER: ByteArray = "PGPonyKW".toByteArray(Charsets.US_ASCII) + byteArrayOf(1)

        fun isWrapped(stored: ByteArray): Boolean =
            stored.size >= HEADER.size && HEADER.indices.all { stored[it] == HEADER[it] }

        /**
         * The wrap for the installed copy's key files, or null where files stay plain: a portable
         * copy, a `--data-dir` on a drive, and a computer with no OS key store this app can use.
         */
        fun default(): KeyFileWrap? {
            if (PortableMode.dataDir != null) return null
            return OsKeyStores.current()?.let { KeyFileWrap(it) }
        }
    }
}

/** The OS key store of the computer this copy runs on. */
object OsKeyStores {

    /**
     * A system property that overrides the rule below: "true" seals from a development run,
     * "false" keeps a packaged app's files plain.
     */
    const val SWITCH = "pgpony.keyFileWrap"

    /**
     * True for the packaged app (the launcher sets `jpackage.app-path`), false for `gradlew run`
     * and the tests. A development run shares its data folder with the installed app, and an
     * installed 3.1.1 cannot read sealed files, so only the packaged app seals (decided Dec 12).
     */
    fun sealsByDefault(): Boolean = !System.getProperty("jpackage.app-path").isNullOrBlank()

    /** The store this copy seals with, or null when this copy does not seal (see [sealsByDefault] and [SWITCH]). */
    fun current(): OsKeyStore? {
        when (System.getProperty(SWITCH)) {
            "true" -> Unit
            "false" -> return null
            else -> if (!sealsByDefault()) return null
        }
        return forThisComputer()
    }

    /**
     * The binding for this operating system, whether or not this copy seals. `unseal-key-files`
     * uses it, so a development run can open what a packaged build sealed. Whether the store
     * answers is only known by asking it.
     */
    fun forThisComputer(): OsKeyStore? = when {
        MacKeychainKeyStore.isSupported() -> MacKeychainKeyStore()
        WindowsDpapiKeyStore.isSupported() -> WindowsDpapiKeyStore(Config.dataDir.resolve(WindowsDpapiKeyStore.FILE_NAME))
        LinuxSecretServiceKeyStore.isSupported() ->
            LinuxSecretServiceKeyStore(Config.dataDir.resolve(LinuxSecretServiceKeyStore.LOCK_FILE_NAME))
        else -> null
    }
}

/**
 * 4.0.0 (plan section 2): the way back from sealed key files to plain ones, for `pgpony
 * unseal-key-files`. A data folder that a 4.0.0 packaged build has sealed cannot be read by 3.1.1
 * or by a development run, and this is what makes it readable to them again.
 *
 * It is written to lose nothing. Each file is opened with the OS-held key first; only then is it
 * replaced, in one atomic step, and read back to see that the plain content is what was opened.
 * A file that does not open is left exactly as it is and reported. The OS-held key is removed
 * only when that was asked for AND every file is plain, so a run that fails halfway can simply be
 * run again.
 */
object KeyFileUnseal {

    class Report(
        /** Files that were sealed and are plain now. */
        val unsealed: Int,
        /** Files that were plain already. */
        val alreadyPlain: Int,
        /** Names of files that could not be opened or written; they are untouched. */
        val failed: List<String>,
        /** True when the OS-held key was removed. */
        val keyRemoved: Boolean
    )

    /** The key files a data folder can hold: the `.asc` files in `keys`, and the Linux TPM key files in `platform`. */
    fun filesIn(keysDir: Path, platformDir: Path): List<Path> =
        list(keysDir, ".asc") + list(platformDir, LinuxTpm.EXTENSION)

    private fun list(dir: Path, suffix: String): List<Path> = runCatching {
        if (!Files.isDirectory(dir)) return@runCatching emptyList<Path>()
        Files.newDirectoryStream(dir).use { stream ->
            stream.filter {
                val name = it.fileName.toString()
                !name.startsWith(".") && name.endsWith(suffix) && Files.isRegularFile(it, LinkOption.NOFOLLOW_LINKS)
            }.sortedBy { it.fileName.toString() }
        }
    }.getOrDefault(emptyList())

    fun isSealed(file: Path): Boolean = runCatching {
        Files.newInputStream(file).use { KeyFileWrap.isWrapped(it.readNBytes(KeyFileWrap.HEADER.size)) }
    }.getOrDefault(false)

    fun run(wrap: KeyFileWrap, files: List<Path>, forgetKey: Boolean): Report {
        var unsealed = 0
        var alreadyPlain = 0
        val failed = ArrayList<String>()
        for (file in files) {
            val name = file.fileName.toString()
            val done = runCatching {
                val stored = Files.readAllBytes(file)
                if (!KeyFileWrap.isWrapped(stored)) return@runCatching false
                val plain = wrap.unwrap(name, stored)
                OwnerOnlyPaths.writeAtomically(file, plain)
                if (!Files.readAllBytes(file).contentEquals(plain)) throw IOException("the plain file does not read back")
                true
            }
            when (done.getOrNull()) {
                true -> unsealed++
                false -> alreadyPlain++
                null -> failed += name
            }
        }
        val removeKey = forgetKey && failed.isEmpty() && files.none { isSealed(it) }
        if (removeKey) wrap.destroyKey()
        return Report(unsealed, alreadyPlain, failed, removeKey)
    }
}
