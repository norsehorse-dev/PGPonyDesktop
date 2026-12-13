// LinuxTpmKey.kt
// PGPony Desktop 4.0.0 (plan section 1): P-256 keys in the computer's TPM on Linux.
//
// PGPony talks to the TPM itself, through /dev/tpmrm0, the kernel's resource-managed TPM
// device: one write sends a command, one read returns its answer. No library is needed, and
// the commands are built in Tpm2Wire.kt, where the tests check them byte for byte. (The plan
// first named libtss2 through JNA; decided Nov 10 to go direct, since the six commands are few
// and libtss2's C structures would have to be reproduced by hand in JNA with nothing to check
// them against but a real TPM.)
//
// How a key is held:
//   * The TPM makes the key under a storage key and hands back two blobs, a private one that
//     only this TPM can open and a public one. PGPony keeps both in a file,
//     platform/<name>.tpm beside the key files. The TPM stores nothing.
//   * The storage key is a primary key under the owner hierarchy, made from a fixed template.
//     The same template gives the same key on the same TPM every time, so it is made again for
//     each operation and never stored.
//   * To use a key: make the storage key, load the two blobs under it, sign or do the key
//     agreement, flush both. Closing the device flushes whatever is left.
//   * Deleting a key is deleting its file. On another computer, or after the TPM is cleared,
//     the blobs no longer load, and that is reported as a missing key.
//
// Access: the device belongs to root and the tss group, so the user has to be in tss. That is
// the same requirement libtss2 has.
//
// No PIN yet, as on Windows.

package com.pgpony.desktop

import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.Path

/** One open channel to a TPM: a command goes in, its answer comes out. */
interface TpmDevice : AutoCloseable {
    fun transact(command: ByteArray): ByteArray
}

/** /dev/tpmrm0. Each open file is its own space of loaded keys, emptied when it closes. */
class TpmrmDevice private constructor(private val file: RandomAccessFile) : TpmDevice {

    override fun transact(command: ByteArray): ByteArray {
        // The driver takes a whole command in one write and gives the whole answer in one read.
        file.write(command)
        val buffer = ByteArray(MAX_RESPONSE)
        val n = file.read(buffer)
        if (n < 10) throw PlatformKeyException("the TPM gave no answer")
        return buffer.copyOf(n)
    }

    override fun close() = file.close()

    companion object {
        const val PATH = "/dev/tpmrm0"
        private const val MAX_RESPONSE = 4096

        fun open(path: String = PATH): TpmrmDevice = try {
            TpmrmDevice(RandomAccessFile(path, "rw"))
        } catch (e: java.io.IOException) {
            throw PlatformKeyException.Unavailable(
                "this computer's TPM could not be opened at $path (is there a TPM 2.0, and is this user in the tss group?)", e
            )
        }
    }
}

/**
 * Platform keys in a Linux TPM. [dir] holds one blob file per key; [openDevice] opens a channel
 * to the TPM, and is the seam the tests put a software TPM behind.
 */
class LinuxTpm(
    private val dir: Path,
    private val openDevice: () -> TpmDevice = { TpmrmDevice.open() }
) {

    /**
     * 4.0.0 (plan section 2): seals each key file with the key the operating system holds, like
     * the OpenPGP key files. The blobs open only in the TPM that made them, but that TPM stays in
     * the computer, so a blob the disk still holds after a wipe could be loaded again. Sealed, it
     * also needs the OS-held key, which the wipe destroys first. Null, or a wrap with no key,
     * leaves the files as they are (a portable copy never gets here, and a development run does
     * not seal).
     */
    internal var wrap: KeyFileWrap? = null

    /** What is in a key's file: what it is for, and the two blobs TPM2_Create returned. */
    internal class Blob(val use: PlatformKeyUse, val privateBlob: ByteArray, val publicArea: ByteArray)

    fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey {
        val file = fileOf(name)
        if (Files.exists(file)) throw PlatformKeyException("a key with this name is already stored")
        val (privateBlob, publicArea) = withTpm { tpm ->
            val parent = storageKey(tpm)
            try {
                Tpm2.createdKey(run(tpm, Tpm2.create(parent, use), "create the key"))
            } finally {
                flush(tpm, parent)
            }
        }
        val point = Tpm2.pointOf(publicArea)
        OwnerOnlyPaths.writeAtomically(file, seal(file, encode(Blob(use, privateBlob, publicArea))))
        return LinuxTpmKey(this, name, use, point)
    }

    fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey {
        val blob = read(name)
        if (blob.use != use) throw PlatformKeyException("this TPM key was made for another use")
        return LinuxTpmKey(this, name, use, Tpm2.pointOf(blob.publicArea))
    }

    fun exists(name: String): Boolean = Files.exists(fileOf(name))

    /** Deletes the key's file. The TPM holds nothing for it, so that is all there is. */
    fun delete(name: String) {
        val file = fileOf(name)
        if (Files.exists(file)) OwnerOnlyPaths.wipe(file)
        Files.deleteIfExists(file)
    }

    internal fun sign(name: String, digest: ByteArray): ByteArray {
        require(digest.size == P256.COORDINATE_LENGTH) { "a SHA-256 digest is 32 octets" }
        return withLoadedKey(name, PlatformKeyUse.SIGN) { tpm, key ->
            Tpm2.signature(run(tpm, Tpm2.sign(key, digest), "sign"))
        }
    }

    internal fun agree(name: String, peerPoint: ByteArray): ByteArray =
        withLoadedKey(name, PlatformKeyUse.AGREE) { tpm, key ->
            Tpm2.sharedX(run(tpm, Tpm2.ecdhZGen(key, peerPoint), "do the key agreement"))
        }

    // ── The TPM ─────────────────────────────────────────────────────────

    private fun <T> withTpm(block: (TpmDevice) -> T): T {
        val tpm = try {
            openDevice()
        } catch (e: PlatformKeyException) {
            throw e
        } catch (e: Exception) {
            throw PlatformKeyException.Unavailable("this computer's TPM could not be opened", e)
        }
        return tpm.use(block)
    }

    private fun <T> withLoadedKey(name: String, use: PlatformKeyUse, block: (TpmDevice, Int) -> T): T {
        val blob = read(name)
        if (blob.use != use) throw PlatformKeyException("this TPM key was made for another use")
        return withTpm { tpm ->
            val parent = storageKey(tpm)
            try {
                val key = Tpm2.handleOf(run(tpm, Tpm2.load(parent, blob.privateBlob, blob.publicArea), "load the key", loading = true))
                try {
                    block(tpm, key)
                } finally {
                    flush(tpm, key)
                }
            } finally {
                flush(tpm, parent)
            }
        }
    }

    private fun storageKey(tpm: TpmDevice): Int = Tpm2.handleOf(run(tpm, Tpm2.createPrimary(), "open its storage key"))

    /** Best effort: the device flushes everything when it closes anyway. */
    private fun flush(tpm: TpmDevice, handle: Int) {
        runCatching { tpm.transact(Tpm2.flushContext(handle)) }
    }

    private fun run(tpm: TpmDevice, command: ByteArray, doing: String, loading: Boolean = false): Tpm2.Response {
        repeat(RETRIES) {
            val raw = try {
                tpm.transact(command)
            } catch (e: PlatformKeyException) {
                throw e
            } catch (e: Exception) {
                throw PlatformKeyException("the TPM could not $doing: ${e.message}", e)
            }
            val response = Tpm2.parse(raw)
            if (response.code == Tpm2.RC_SUCCESS) return response
            if (response.code != Tpm2.RC_RETRY) throw failure(response.code, doing, loading)
            Thread.sleep(RETRY_PAUSE_MS)
        }
        throw PlatformKeyException("the TPM is busy and could not $doing")
    }

    private fun failure(code: Int, doing: String, loading: Boolean): PlatformKeyException {
        val message = "the TPM could not $doing (response code ${"0x%03X".format(code)})"
        val error = Tpm2.formatOneError(code)
        return when {
            // The blobs were made by another TPM, or this one has been cleared since.
            loading && error == Tpm2.FMT1_INTEGRITY ->
                PlatformKeyException.KeyMissing("this key was made in another TPM, or the TPM has been cleared since ($message)")
            error == Tpm2.FMT1_AUTH_FAIL || error == Tpm2.FMT1_BAD_AUTH ->
                PlatformKeyException.NotAuthorized("the TPM refused the request; its owner password may be set ($message)")
            code == Tpm2.RC_LOCKOUT ->
                PlatformKeyException.NotAuthorized("the TPM is locked out after too many failed attempts ($message)")
            else -> PlatformKeyException(message)
        }
    }

    // ── The key files ───────────────────────────────────────────────────

    private fun fileOf(name: String): Path {
        require(NAME.matches(name)) { "not a usable key name" }
        return dir.resolve("$name$EXTENSION")
    }

    private fun read(name: String): Blob {
        val file = fileOf(name)
        if (!Files.exists(file)) throw PlatformKeyException.KeyMissing("no TPM key is stored under this name")
        val stored = Files.readAllBytes(file)
        if (!KeyFileWrap.isWrapped(stored)) {
            // A file from before sealing: sealed now, so a later wipe covers it too.
            runCatching {
                val sealed = seal(file, stored)
                if (sealed !== stored) OwnerOnlyPaths.writeAtomically(file, sealed)
            }
            return decode(stored)
        }
        val opened = try {
            val w = wrap ?: throw KeyFileWrapException(KeyFileWrapException.Reason.NOT_AVAILABLE)
            w.unwrap(file.fileName.toString(), stored)
        } catch (e: KeyFileWrapException) {
            // The key that sealed the file is gone or out of reach: to the caller, the TPM key is.
            throw PlatformKeyException.KeyMissing(e.message ?: "the TPM key's file cannot be opened", e)
        }
        return decode(opened)
    }

    /** [bytes] sealed for [file] when there is an OS-held key to seal with, and as they are when not. */
    private fun seal(file: Path, bytes: ByteArray): ByteArray {
        val w = wrap ?: return bytes
        return if (w.hasKey()) w.wrap(file.fileName.toString(), bytes) else bytes
    }

    companion object {
        const val EXTENSION = ".tpm"
        private const val RETRIES = 3
        private const val RETRY_PAUSE_MS = 50L
        private val NAME = Regex("[A-Za-z0-9._-]{1,128}")
        private val MAGIC = byteArrayOf('P'.code.toByte(), 'P'.code.toByte(), 'T'.code.toByte(), 1)

        /** Magic, one octet for the use, then the private blob and the public area as TPM2Bs. */
        internal fun encode(blob: Blob): ByteArray =
            Tpm2Writer().bytes(MAGIC).u8(blob.use.ordinal).tpm2b(blob.privateBlob).tpm2b(blob.publicArea).toByteArray()

        internal fun decode(bytes: ByteArray): Blob {
            val r = Tpm2Reader(bytes)
            if (!r.bytes(MAGIC.size).contentEquals(MAGIC)) throw PlatformKeyException("the TPM key file is not one PGPony wrote")
            val use = PlatformKeyUse.entries.getOrNull(r.u8()) ?: throw PlatformKeyException("the TPM key file names an unknown use")
            return Blob(use, r.tpm2b(), r.tpm2b())
        }
    }
}

private class LinuxTpmKey(
    private val tpm: LinuxTpm,
    private val name: String,
    private val use: PlatformKeyUse,
    override val publicPoint: ByteArray
) : PlatformPrivateKey {

    override fun sign(digest: ByteArray): ByteArray {
        if (use != PlatformKeyUse.SIGN) throw PlatformKeyException("this TPM key does key agreement, it does not sign")
        return tpm.sign(name, digest)
    }

    override fun agree(peerPoint: ByteArray): ByteArray {
        if (use != PlatformKeyUse.AGREE) throw PlatformKeyException("this TPM key signs, it does not do key agreement")
        return tpm.agree(name, peerPoint)
    }
}

/** The Linux TPM as the app uses it: blobs under the data folder, the real device. */
object LinuxTpmProvider : PlatformKeyProvider {
    const val FOLDER = "platform"

    private val tpm by lazy { LinuxTpm(Config.dataDir.resolve(FOLDER)).also { it.wrap = KeyFileWrap.default() } }

    fun isSupported(): Boolean = System.getProperty("os.name").orEmpty().startsWith("Linux", ignoreCase = true)

    override val id = "linux-tpm"
    override val chipName = "TPM"

    /** True when the device is there and this user may use it. Whether a key can be made is only known by making one. */
    override fun isAvailable(): Boolean {
        if (!isSupported()) return false
        val device = Path.of(TpmrmDevice.PATH)
        return Files.exists(device) && Files.isReadable(device) && Files.isWritable(device)
    }

    override fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey = tpm.generate(name, use)
    override fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey = tpm.open(name, use)
    override fun delete(name: String) = tpm.delete(name)
}
