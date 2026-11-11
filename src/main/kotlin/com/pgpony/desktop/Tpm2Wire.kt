// Tpm2Wire.kt
// PGPony Desktop 4.0.0 (plan section 1): the TPM 2.0 wire format for the six commands a
// platform key needs on Linux. Pure byte building and parsing, no device and no library, so
// every command is checked byte for byte in the unit tests without a TPM.
//
// Everything on the wire is big-endian (TPM 2.0 Library, Part 1, "Marshaling"). A command is
//   tag (2), total size (4), command code (4), handles, then for a command with authorization
//   the size of the authorization area (4) and the area itself, then the parameters.
// A response is tag, total size, response code, then handles, and for a response to a command
// with authorization the size of the parameters (4), the parameters and the authorization area.
//
// Authorization here is always one password session with an empty password (TPM_RS_PW): the
// keys have no authorization value of their own yet, and the storage hierarchy's is empty on a
// TPM nobody has taken ownership of. A TPM whose owner password is set answers with an
// authorization failure, which LinuxTpm reports as such.
//
// Constants are from the TPM 2.0 Library Part 2 (the same values tpm2-tss ships in
// tss2_tpm2_types.h).

package com.pgpony.desktop

import java.io.ByteArrayOutputStream

internal class Tpm2Writer {
    private val out = ByteArrayOutputStream()

    fun u8(v: Int) = apply { out.write(v and 0xFF) }
    fun u16(v: Int) = apply { out.write((v ushr 8) and 0xFF); out.write(v and 0xFF) }
    fun u32(v: Int) = apply { u16(v ushr 16); u16(v) }
    fun bytes(b: ByteArray) = apply { out.write(b) }

    /** A TPM2B: a two-octet size, then that many octets. */
    fun tpm2b(b: ByteArray) = apply { u16(b.size); bytes(b) }

    fun toByteArray(): ByteArray = out.toByteArray()
}

internal class Tpm2Reader(private val data: ByteArray, private var pos: Int = 0) {

    val remaining: Int get() = data.size - pos

    private fun need(n: Int) {
        if (n < 0 || remaining < n) throw PlatformKeyException("the TPM's answer was cut short")
    }

    fun u8(): Int { need(1); return data[pos++].toInt() and 0xFF }
    fun u16(): Int = (u8() shl 8) or u8()
    fun u32(): Int = (u16() shl 16) or u16()
    fun bytes(n: Int): ByteArray { need(n); return data.copyOfRange(pos, pos + n).also { pos += n } }
    fun tpm2b(): ByteArray = bytes(u16())
}

internal object Tpm2 {

    const val ST_NO_SESSIONS = 0x8001
    const val ST_SESSIONS = 0x8002
    const val ST_HASHCHECK = 0x8024

    const val CC_CREATE_PRIMARY = 0x00000131
    const val CC_CREATE = 0x00000153
    const val CC_ECDH_ZGEN = 0x00000154
    const val CC_LOAD = 0x00000157
    const val CC_SIGN = 0x0000015D
    const val CC_FLUSH_CONTEXT = 0x00000165

    const val RH_OWNER = 0x40000001
    const val RH_NULL = 0x40000007
    const val RS_PW = 0x40000009

    const val ALG_AES = 0x0006
    const val ALG_SHA256 = 0x000B
    const val ALG_NULL = 0x0010
    const val ALG_ECDSA = 0x0018
    const val ALG_ECC = 0x0023
    const val ALG_CFB = 0x0043
    const val ECC_NIST_P256 = 0x0003

    // TPMA_OBJECT bits.
    private const val FIXED_TPM = 0x00000002
    private const val FIXED_PARENT = 0x00000010
    private const val SENSITIVE_DATA_ORIGIN = 0x00000020
    private const val USER_WITH_AUTH = 0x00000040
    private const val NO_DA = 0x00000400
    private const val RESTRICTED = 0x00010000
    private const val DECRYPT = 0x00020000
    private const val SIGN = 0x00040000

    /** Made in this TPM, bound to this TPM and this parent, usable with its (empty) password. */
    private const val BASE_ATTRIBUTES = FIXED_TPM or FIXED_PARENT or SENSITIVE_DATA_ORIGIN or USER_WITH_AUTH or NO_DA

    const val STORAGE_ATTRIBUTES = BASE_ATTRIBUTES or RESTRICTED or DECRYPT
    const val SIGN_ATTRIBUTES = BASE_ATTRIBUTES or SIGN
    const val AGREE_ATTRIBUTES = BASE_ATTRIBUTES or DECRYPT

    // Response codes. A "format one" code (bit 7 set) carries its error number in the low six
    // bits, with the parameter, handle or session it is about in the bits above.
    const val RC_SUCCESS = 0
    const val RC_RETRY = 0x922
    const val RC_LOCKOUT = 0x921
    private const val RC_FMT1 = 0x080
    const val FMT1_AUTH_FAIL = 0x0E
    const val FMT1_INTEGRITY = 0x1F
    const val FMT1_BAD_AUTH = 0x22

    /** The error number of a format-one response code, or null for any other code. */
    fun formatOneError(code: Int): Int? = if (code and RC_FMT1 != 0) code and 0x3F else null

    // ── Commands ────────────────────────────────────────────────────────

    /** One password session with an empty password: handle, empty nonce, no attributes, empty password. */
    private val passwordSession: ByteArray = Tpm2Writer().u32(RS_PW).u16(0).u8(0).u16(0).toByteArray()

    private fun command(code: Int, handles: IntArray, parameters: ByteArray, authorized: Boolean = true): ByteArray {
        val body = Tpm2Writer()
        handles.forEach { body.u32(it) }
        if (authorized) body.u32(passwordSession.size).bytes(passwordSession)
        body.bytes(parameters)
        val rest = body.toByteArray()
        return Tpm2Writer()
            .u16(if (authorized) ST_SESSIONS else ST_NO_SESSIONS)
            .u32(10 + rest.size)
            .u32(code)
            .bytes(rest)
            .toByteArray()
    }

    /**
     * A TPMT_PUBLIC for a NIST P-256 key with [attributes]. A storage key (restricted decrypt)
     * protects its children with AES-128 in CFB mode; the others name no symmetric cipher. The
     * scheme and KDF are left open, and the point is empty: the TPM fills it in.
     */
    fun eccTemplate(attributes: Int): ByteArray {
        val w = Tpm2Writer()
            .u16(ALG_ECC)
            .u16(ALG_SHA256)                 // nameAlg
            .u32(attributes)
            .u16(0)                          // authPolicy: none
        if (attributes and RESTRICTED != 0) w.u16(ALG_AES).u16(128).u16(ALG_CFB) else w.u16(ALG_NULL)
        return w
            .u16(ALG_NULL)                   // scheme
            .u16(ECC_NIST_P256)
            .u16(ALG_NULL)                   // kdf
            .u16(0).u16(0)                   // unique: x and y, empty
            .toByteArray()
    }

    /** inSensitive (no password, no data), inPublic, outsideInfo (empty), creationPCR (none). */
    private fun creationParameters(template: ByteArray): ByteArray =
        Tpm2Writer()
            .u16(4).u16(0).u16(0)
            .tpm2b(template)
            .u16(0)
            .u32(0)
            .toByteArray()

    /** TPM2_CreatePrimary: the storage key under the owner hierarchy. The same template gives the same key every time. */
    fun createPrimary(): ByteArray =
        command(CC_CREATE_PRIMARY, intArrayOf(RH_OWNER), creationParameters(eccTemplate(STORAGE_ATTRIBUTES)))

    /** TPM2_Create: a new key under [parent], to sign or to do key agreement. */
    fun create(parent: Int, use: PlatformKeyUse): ByteArray = command(
        CC_CREATE, intArrayOf(parent),
        creationParameters(eccTemplate(if (use == PlatformKeyUse.SIGN) SIGN_ATTRIBUTES else AGREE_ATTRIBUTES))
    )

    /** TPM2_Load: [privateBlob] and [publicArea] are the contents of the two TPM2Bs TPM2_Create returned. */
    fun load(parent: Int, privateBlob: ByteArray, publicArea: ByteArray): ByteArray =
        command(CC_LOAD, intArrayOf(parent), Tpm2Writer().tpm2b(privateBlob).tpm2b(publicArea).toByteArray())

    /**
     * TPM2_Sign: ECDSA with SHA-256 over [digest]. The validation ticket is the null ticket,
     * which an unrestricted key accepts: the digest was not made by the TPM.
     */
    fun sign(key: Int, digest: ByteArray): ByteArray = command(
        CC_SIGN, intArrayOf(key),
        Tpm2Writer()
            .tpm2b(digest)
            .u16(ALG_ECDSA).u16(ALG_SHA256)
            .u16(ST_HASHCHECK).u32(RH_NULL).u16(0)
            .toByteArray()
    )

    /** TPM2_ECDH_ZGen with the uncompressed point [peerPoint] (04, X, Y). */
    fun ecdhZGen(key: Int, peerPoint: ByteArray): ByteArray {
        P256.requirePoint(peerPoint)
        val n = P256.COORDINATE_LENGTH
        val point = Tpm2Writer()
            .tpm2b(peerPoint.copyOfRange(1, 1 + n))
            .tpm2b(peerPoint.copyOfRange(1 + n, 1 + 2 * n))
            .toByteArray()
        return command(CC_ECDH_ZGEN, intArrayOf(key), Tpm2Writer().tpm2b(point).toByteArray())
    }

    /** TPM2_FlushContext: no authorization, and the handle is a parameter. */
    fun flushContext(handle: Int): ByteArray =
        command(CC_FLUSH_CONTEXT, intArrayOf(), Tpm2Writer().u32(handle).toByteArray(), authorized = false)

    // ── Responses ───────────────────────────────────────────────────────

    /** A response: its code, and everything after the ten-octet header. */
    class Response(val tag: Int, val code: Int, val body: ByteArray)

    fun parse(raw: ByteArray): Response {
        val r = Tpm2Reader(raw)
        val tag = r.u16()
        val size = r.u32()
        val code = r.u32()
        if (size != raw.size) throw PlatformKeyException("the TPM's answer has the wrong length (${raw.size}, says $size)")
        return Response(tag, code, r.bytes(r.remaining))
    }

    /** The handle a response starts with (CreatePrimary, Load). */
    fun handleOf(response: Response): Int = Tpm2Reader(response.body).u32()

    /** A reader at the first parameter: past [handles] handles and the parameter size. */
    private fun parametersOf(response: Response, handles: Int): Tpm2Reader {
        val r = Tpm2Reader(response.body)
        repeat(handles) { r.u32() }
        r.u32()
        return r
    }

    /** TPM2_Create's outPrivate and outPublic, each without its size prefix. */
    fun createdKey(response: Response): Pair<ByteArray, ByteArray> {
        val r = parametersOf(response, handles = 0)
        return r.tpm2b() to r.tpm2b()
    }

    /** TPM2_Sign's ECDSA signature as r then s, 32 octets each. */
    fun signature(response: Response): ByteArray {
        val r = parametersOf(response, handles = 0)
        if (r.u16() != ALG_ECDSA) throw PlatformKeyException("the TPM did not return an ECDSA signature")
        r.u16() // hash
        return P256.fixed(r.tpm2b()) + P256.fixed(r.tpm2b())
    }

    /** TPM2_ECDH_ZGen's shared point, its X coordinate, 32 octets. */
    fun sharedX(response: Response): ByteArray {
        val r = parametersOf(response, handles = 0)
        r.u16() // the point's size
        return P256.fixed(r.tpm2b())
    }

    /** The uncompressed point (04, X, Y) of a P-256 key's public area (a TPMT_PUBLIC). */
    fun pointOf(publicArea: ByteArray): ByteArray {
        val r = Tpm2Reader(publicArea)
        if (r.u16() != ALG_ECC) throw PlatformKeyException("the TPM key is not an elliptic curve key")
        r.u16()                                      // nameAlg
        r.u32()                                      // attributes
        r.tpm2b()                                    // authPolicy
        if (r.u16() != ALG_NULL) { r.u16(); r.u16() } // symmetric: key bits and mode
        if (r.u16() != ALG_NULL) r.u16()             // scheme: its hash
        if (r.u16() != ECC_NIST_P256) throw PlatformKeyException("the TPM key is not on NIST P-256")
        if (r.u16() != ALG_NULL) r.u16()             // kdf: its hash
        return byteArrayOf(0x04) + P256.fixed(r.tpm2b()) + P256.fixed(r.tpm2b())
    }
}
