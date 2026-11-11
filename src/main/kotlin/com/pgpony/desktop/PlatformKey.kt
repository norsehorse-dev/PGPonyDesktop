// PlatformKey.kt
// PGPony Desktop 4.0.0 (plan section 1): a key held by the computer's own chip.
//
// The private key is generated in the TPM (Windows, Linux) or the Secure Enclave (macOS) and
// never leaves it, so the app only ever asks the chip for two things: an ECDSA signature over a
// digest, and an ECDH shared secret. Both chips do NIST P-256, so that is the one curve here.
//
// This file is the seam. Everything OpenPGP sits on top of it (P256KeyPackets, PlatformPgp) and
// is written against the interface, so the offline tests put a software P-256 key in the chip's
// place, the same way the RSA card keygen test puts a software RSA key in the card's place. The
// OS bindings (CNG, libtss2, Security.framework) implement the interface and nothing else.
//
// Written to move as it stands: it uses no desktop class, so it can go upstream to PGPonyAndroid
// with P256KeyPackets and PlatformPgp once the 4.8.0 tag is out.

package com.pgpony.desktop

/** One NIST P-256 private key that lives in the computer's chip. */
interface PlatformPrivateKey {

    /** The public point, uncompressed: 04, then X and Y, 32 octets each. */
    val publicPoint: ByteArray

    /**
     * An ECDSA signature over [digest] (a SHA-256 digest, 32 octets). Returns r then s, 32 octets
     * each, zero padded on the left. The chip hashes nothing: [digest] is signed as given.
     */
    fun sign(digest: ByteArray): ByteArray

    /**
     * ECDH with [peerPoint] (uncompressed, 65 octets). Returns the X coordinate of the shared
     * point, 32 octets, zero padded on the left. No KDF is applied.
     */
    fun agree(peerPoint: ByteArray): ByteArray
}

/** A platform key operation that did not happen. */
open class PlatformKeyException(message: String, cause: Throwable? = null) : Exception(message, cause) {

    /** The chip no longer holds the key (TPM cleared, another computer, the key deleted). */
    class KeyMissing(message: String, cause: Throwable? = null) : PlatformKeyException(message, cause)

    /** The PIN or user presence check failed or was cancelled. */
    class NotAuthorized(message: String, cause: Throwable? = null) : PlatformKeyException(message, cause)

    /** This computer has no usable chip, or the OS refused access to it. */
    class Unavailable(message: String, cause: Throwable? = null) : PlatformKeyException(message, cause)
}

internal object P256 {

    const val COORDINATE_LENGTH = 32
    const val POINT_LENGTH = 1 + 2 * COORDINATE_LENGTH

    /** The curve OID 1.2.840.10045.3.1.7 as its content octets (no tag, no length). */
    val OID: ByteArray = byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07)

    /** [point] when it is an uncompressed P-256 point, or an IllegalArgumentException. */
    fun requirePoint(point: ByteArray): ByteArray {
        require(point.size == POINT_LENGTH && point[0].toInt() == 0x04) {
            "not an uncompressed P-256 point (${point.size} octets)"
        }
        return point
    }

    /** [value] as exactly [COORDINATE_LENGTH] octets: leading zeros dropped or added. */
    fun fixed(value: ByteArray): ByteArray {
        var start = 0
        while (start < value.size - COORDINATE_LENGTH && value[start].toInt() == 0) start++
        val trimmed = value.copyOfRange(start, value.size)
        require(trimmed.size <= COORDINATE_LENGTH) { "value longer than a P-256 coordinate" }
        return ByteArray(COORDINATE_LENGTH - trimmed.size) + trimmed
    }
}
