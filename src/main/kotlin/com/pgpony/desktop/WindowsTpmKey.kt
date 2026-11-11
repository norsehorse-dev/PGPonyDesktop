// WindowsTpmKey.kt
// PGPony Desktop 4.0.0 (plan section 1, stage 2): P-256 keys in the computer's TPM on Windows,
// through CNG's Microsoft Platform Crypto Provider. Nothing to install: ncrypt.dll is part of
// Windows, and JNA calls it.
//
// A key here is a persisted CNG key in the current user's store, named by the app. The TPM
// makes it and keeps it: it has no exportable private part, so it cannot be backed up or moved,
// and clearing the TPM loses it. Each operation opens the provider and the key, does one thing,
// and frees both, so no handle outlives a call.
//
// An OpenPGP key needs two of these, because CNG fixes a key's use when it is made: one
// ECDSA_P256 key that signs and one ECDH_P256 key that does key agreement.
//
// Three facts this file depends on, checked against Microsoft's documentation and a public
// report of the same calls working against a TPM:
//   * NCryptSignHash on an ECDSA key returns r then s, 32 octets each, big-endian.
//   * The peer's public key for ECDH has to be imported into this same provider. A handle from
//     the software provider is refused.
//   * NCryptDeriveKey with the KDF "TRUNCATE" returns the raw shared X coordinate, and returns
//     it little-endian, so it is reversed here.
//
// No PIN yet: these keys are usable by anything running as the user, like a key file with no
// passphrase, except that they cannot be copied off the machine. The optional PIN is its own
// stage.

package com.pgpony.desktop

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference

/** ncrypt.dll, the calls used here. SECURITY_STATUS is an Int: zero is success. */
@Suppress("FunctionName")
private interface NCryptLib : Library {
    fun NCryptOpenStorageProvider(phProvider: PointerByReference, pszProviderName: WString, dwFlags: Int): Int
    fun NCryptCreatePersistedKey(hProvider: Pointer, phKey: PointerByReference, pszAlgId: WString, pszKeyName: WString, dwLegacyKeySpec: Int, dwFlags: Int): Int
    fun NCryptFinalizeKey(hKey: Pointer, dwFlags: Int): Int
    fun NCryptOpenKey(hProvider: Pointer, phKey: PointerByReference, pszKeyName: WString, dwLegacyKeySpec: Int, dwFlags: Int): Int
    fun NCryptExportKey(hKey: Pointer, hExportKey: Pointer?, pszBlobType: WString, pParameterList: Pointer?, pbOutput: ByteArray?, cbOutput: Int, pcbResult: IntByReference, dwFlags: Int): Int
    fun NCryptImportKey(hProvider: Pointer, hImportKey: Pointer?, pszBlobType: WString, pParameterList: Pointer?, phKey: PointerByReference, pbData: ByteArray, cbData: Int, dwFlags: Int): Int
    fun NCryptSignHash(hKey: Pointer, pPaddingInfo: Pointer?, pbHashValue: ByteArray, cbHashValue: Int, pbSignature: ByteArray?, cbSignature: Int, pcbResult: IntByReference, dwFlags: Int): Int
    fun NCryptSecretAgreement(hPrivKey: Pointer, hPubKey: Pointer, phAgreedSecret: PointerByReference, dwFlags: Int): Int
    fun NCryptDeriveKey(hSharedSecret: Pointer, pwszKDF: WString, pParameterList: Pointer?, pbDerivedKey: ByteArray?, cbDerivedKey: Int, pcbResult: IntByReference, dwFlags: Int): Int
    fun NCryptDeleteKey(hKey: Pointer, dwFlags: Int): Int
    fun NCryptFreeObject(hObject: Pointer): Int
}

/** What a platform key is for. CNG fixes this when the key is made. */
enum class PlatformKeyUse(internal val cngAlgorithm: String, internal val publicMagic: Int) {
    SIGN("ECDSA_P256", 0x31534345),   // "ECS1"
    AGREE("ECDH_P256", 0x314B4345)    // "ECK1"
}

object WindowsTpm {

    private const val PROVIDER = "Microsoft Platform Crypto Provider"
    private const val PUBLIC_BLOB = "ECCPUBLICBLOB"
    private const val KDF_RAW_SECRET = "TRUNCATE"

    private const val NTE_BAD_KEYSET = 0x80090016.toInt()
    private const val NTE_NO_KEY = 0x8009000D.toInt()
    private const val NTE_EXISTS = 0x8009000F.toInt()
    private const val NTE_USER_CANCELLED = 0x80090036.toInt()
    private const val NTE_NOT_SUPPORTED = 0x80090029.toInt()
    private const val NTE_DEVICE_NOT_READY = 0x80090030.toInt()

    /** True on Windows. Whether a TPM answers is only known by asking it: see [isAvailable]. */
    fun isSupported(): Boolean = System.getProperty("os.name").orEmpty().startsWith("Windows", ignoreCase = true)

    private val lib: NCryptLib by lazy { Native.load("ncrypt", NCryptLib::class.java) }

    /** True when the Platform Crypto Provider opens, which needs a ready TPM 2.0. */
    fun isAvailable(): Boolean {
        if (!isSupported()) return false
        return runCatching { withProvider { } }.isSuccess
    }

    /**
     * Makes a new key in the TPM under [name] and returns it. Fails with
     * PlatformKeyException when [name] is taken: a key is never replaced without being asked.
     */
    fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey {
        withProvider { provider ->
            val ref = PointerByReference()
            ok(lib.NCryptCreatePersistedKey(provider, ref, WString(use.cngAlgorithm), WString(name), 0, 0), "create the key")
            val key = ref.value
            val finalized = lib.NCryptFinalizeKey(key, 0)
            // A handle that was never finalized is only freed: nothing was stored under the name.
            lib.NCryptFreeObject(key)
            ok(finalized, "store the key in the TPM")
        }
        return open(name, use)
    }

    /** The key stored under [name]. PlatformKeyException.KeyMissing when the TPM has none. */
    fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey = WindowsTpmKey(name, use, readPublicPoint(name, use))

    /** True when a key is stored under [name]. */
    fun exists(name: String): Boolean = try {
        withKey(name) { _, _ -> }
        true
    } catch (e: PlatformKeyException.KeyMissing) {
        false
    }

    /** Deletes the key under [name] from the TPM. A name with no key is not an error. */
    fun delete(name: String) {
        try {
            withProvider { provider ->
                val ref = PointerByReference()
                ok(lib.NCryptOpenKey(provider, ref, WString(name), 0, 0), "open the key")
                // NCryptDeleteKey frees the handle when it succeeds.
                val status = lib.NCryptDeleteKey(ref.value, 0)
                if (status != 0) lib.NCryptFreeObject(ref.value)
                ok(status, "delete the key")
            }
        } catch (e: PlatformKeyException.KeyMissing) {
            // Already gone.
        }
    }

    private fun readPublicPoint(name: String, use: PlatformKeyUse): ByteArray = withKey(name) { _, key ->
        val size = IntByReference()
        ok(lib.NCryptExportKey(key, null, WString(PUBLIC_BLOB), null, null, 0, size, 0), "read the public key size")
        val blob = ByteArray(size.value)
        ok(lib.NCryptExportKey(key, null, WString(PUBLIC_BLOB), null, blob, blob.size, size, 0), "read the public key")
        pointFromBlob(blob, use)
    }

    internal fun sign(name: String, digest: ByteArray): ByteArray = withKey(name) { _, key ->
        require(digest.size == P256.COORDINATE_LENGTH) { "a SHA-256 digest is 32 octets" }
        val out = ByteArray(2 * P256.COORDINATE_LENGTH)
        val size = IntByReference()
        ok(lib.NCryptSignHash(key, null, digest, digest.size, out, out.size, size, 0), "sign")
        if (size.value != out.size) throw PlatformKeyException("the TPM returned a signature of ${size.value} octets")
        out
    }

    internal fun agree(name: String, peerPoint: ByteArray): ByteArray = withKey(name) { provider, key ->
        val blob = blobFromPoint(peerPoint, PlatformKeyUse.AGREE)
        val peerRef = PointerByReference()
        ok(lib.NCryptImportKey(provider, null, WString(PUBLIC_BLOB), null, peerRef, blob, blob.size, 0), "read the sender's public key")
        try {
            val secretRef = PointerByReference()
            ok(lib.NCryptSecretAgreement(key, peerRef.value, secretRef, 0), "do the key agreement")
            try {
                val out = ByteArray(P256.COORDINATE_LENGTH)
                val size = IntByReference()
                ok(lib.NCryptDeriveKey(secretRef.value, WString(KDF_RAW_SECRET), null, out, out.size, size, 0), "read the shared secret")
                if (size.value != out.size) throw PlatformKeyException("the TPM returned a shared secret of ${size.value} octets")
                out.reversedArray()
            } finally {
                lib.NCryptFreeObject(secretRef.value)
            }
        } finally {
            lib.NCryptFreeObject(peerRef.value)
        }
    }

    // ── CNG's ECC public key blob: magic, coordinate length (both little-endian), X, Y ──

    internal fun pointFromBlob(blob: ByteArray, use: PlatformKeyUse): ByteArray {
        val n = P256.COORDINATE_LENGTH
        if (blob.size != 8 + 2 * n || le32(blob, 0) != use.publicMagic || le32(blob, 4) != n) {
            throw PlatformKeyException("the TPM key is not a ${use.cngAlgorithm} key")
        }
        return byteArrayOf(0x04) + blob.copyOfRange(8, blob.size)
    }

    internal fun blobFromPoint(point: ByteArray, use: PlatformKeyUse): ByteArray {
        P256.requirePoint(point)
        return le32Bytes(use.publicMagic) + le32Bytes(P256.COORDINATE_LENGTH) + point.copyOfRange(1, point.size)
    }

    private fun le32(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or
            ((b[o + 2].toInt() and 0xFF) shl 16) or ((b[o + 3].toInt() and 0xFF) shl 24)

    private fun le32Bytes(v: Int): ByteArray =
        byteArrayOf(v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte())

    // ── handles ──

    private fun <T> withProvider(block: (Pointer) -> T): T {
        if (!isSupported()) throw PlatformKeyException.Unavailable("TPM keys through CNG need Windows")
        val ref = PointerByReference()
        val status = try {
            lib.NCryptOpenStorageProvider(ref, WString(PROVIDER), 0)
        } catch (e: UnsatisfiedLinkError) {
            throw PlatformKeyException.Unavailable("ncrypt.dll could not be loaded", e)
        }
        if (status != 0) throw PlatformKeyException.Unavailable("this computer's TPM is not available (status ${hex(status)})")
        try {
            return block(ref.value)
        } finally {
            lib.NCryptFreeObject(ref.value)
        }
    }

    private fun <T> withKey(name: String, block: (provider: Pointer, key: Pointer) -> T): T = withProvider { provider ->
        val ref = PointerByReference()
        ok(lib.NCryptOpenKey(provider, ref, WString(name), 0, 0), "open the key")
        try {
            block(provider, ref.value)
        } finally {
            lib.NCryptFreeObject(ref.value)
        }
    }

    private fun ok(status: Int, doing: String) {
        if (status == 0) return
        val message = "the TPM could not $doing (status ${hex(status)})"
        throw when (status) {
            NTE_BAD_KEYSET, NTE_NO_KEY -> PlatformKeyException.KeyMissing(message)
            NTE_USER_CANCELLED -> PlatformKeyException.NotAuthorized(message)
            NTE_NOT_SUPPORTED, NTE_DEVICE_NOT_READY -> PlatformKeyException.Unavailable(message)
            NTE_EXISTS -> PlatformKeyException("a key with this name is already in the TPM (status ${hex(status)})")
            else -> PlatformKeyException(message)
        }
    }

    private fun hex(status: Int): String = "0x%08X".format(status)
}

/** One key in the Windows TPM, by its CNG name. The public point is read once, when opened. */
private class WindowsTpmKey(
    private val name: String,
    private val use: PlatformKeyUse,
    override val publicPoint: ByteArray
) : PlatformPrivateKey {

    override fun sign(digest: ByteArray): ByteArray {
        if (use != PlatformKeyUse.SIGN) throw PlatformKeyException("this TPM key does key agreement, it does not sign")
        return WindowsTpm.sign(name, digest)
    }

    override fun agree(peerPoint: ByteArray): ByteArray {
        if (use != PlatformKeyUse.AGREE) throw PlatformKeyException("this TPM key signs, it does not do key agreement")
        return WindowsTpm.agree(name, peerPoint)
    }
}
