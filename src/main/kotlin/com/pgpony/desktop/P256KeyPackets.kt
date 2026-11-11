// P256KeyPackets.kt
// PGPony Desktop 4.0.0 (plan section 1): the OpenPGP packets of a key generated in the
// computer's chip. A v4 ECDSA P-256 primary (algorithm 19, certify and sign) with an ECDH P-256
// encryption subkey (algorithm 18), the shape gpg, Sequoia, OpenKeychain and PGPony mobile read.
//
// The twin of RsaCardPackets: no chip, no OS call, signing INJECTED, so an offline test stands a
// software key in for the chip and has Bouncy Castle (and gpg) check the result. It reuses the
// vendored CardKeyPacketBuilder's generic helpers and adds only what is P-256 specific.
//
// The public-key bodies must be byte exact, since they feed the v4 fingerprint. The KDF
// parameters are the pair gpg writes for a 256-bit curve: SHA-256 and AES-128.

package com.pgpony.desktop

import com.pgpony.android.crypto.card.CardKeyPacketBuilder
import java.security.MessageDigest

internal object P256KeyPackets {

    const val ECDSA_ALGO = 19
    const val ECDH_ALGO = 18
    private const val HASH_SHA256 = 8
    private const val AES_128 = 7
    private const val SIG_TYPE_CERT = 0x13
    private const val SIG_TYPE_BIND = 0x18

    /** The curve OID as a key packet carries it: one length octet, then the content. */
    private val OID_FIELD = byteArrayOf(P256.OID.size.toByte()) + P256.OID

    /** v4 ECDSA public-key packet body: 4, creation, 19, OID, MPI(point). */
    fun buildEcdsaPublicKeyBody(creationTime: Long, point: ByteArray): ByteArray =
        byteArrayOf(4) + u32be(creationTime) + byteArrayOf(ECDSA_ALGO.toByte()) + OID_FIELD +
            RsaCardPackets.mpi(P256.requirePoint(point))

    /** v4 ECDH public-key packet body: 4, creation, 18, OID, MPI(point), KDF (03 01 hash cipher). */
    fun buildEcdhPublicKeyBody(creationTime: Long, point: ByteArray): ByteArray =
        byteArrayOf(4) + u32be(creationTime) + byteArrayOf(ECDH_ALGO.toByte()) + OID_FIELD +
            RsaCardPackets.mpi(P256.requirePoint(point)) +
            byteArrayOf(0x03, 0x01, HASH_SHA256.toByte(), AES_128.toByte())

    /**
     * The whole transferable public key. [signDigest] takes a SHA-256 digest and returns the
     * chip's ECDSA signature as r then s, 32 octets each (PlatformPrivateKey.sign). Both
     * self-signatures are made by the primary.
     */
    fun assembleTransferableKey(
        creationTime: Long,
        userId: String,
        expirationSeconds: Long?,
        primaryBody: ByteArray,
        subkeyBody: ByteArray,
        signDigest: (ByteArray) -> ByteArray
    ): ByteArray {
        val userIdBytes = userId.toByteArray(Charsets.UTF_8)
        val fingerprint = CardKeyPacketBuilder.fingerprint(primaryBody)
        val issuer = CardKeyPacketBuilder.issuerUnhashedSubpackets(CardKeyPacketBuilder.keyId(fingerprint))
        // Issuer fingerprint (subpacket 33): the key version, then the fingerprint.
        val issuerFingerprint = CardKeyPacketBuilder.buildSubpacket(33, byteArrayOf(4) + fingerprint)

        val certHashed = CardKeyPacketBuilder.certificationHashedSubpackets(creationTime, expirationSeconds) + issuerFingerprint
        val certDigest = sha256(certificationHashData(primaryBody, userIdBytes, SIG_TYPE_CERT, certHashed))
        val certSig = assembleEcdsaSignaturePacket(SIG_TYPE_CERT, certHashed, issuer, certDigest.copyOfRange(0, 2), signDigest(certDigest))

        val bindHashed = CardKeyPacketBuilder.bindingHashedSubpackets(creationTime) + issuerFingerprint
        val bindDigest = sha256(subkeyBindingHashData(primaryBody, subkeyBody, SIG_TYPE_BIND, bindHashed))
        val bindSig = assembleEcdsaSignaturePacket(SIG_TYPE_BIND, bindHashed, issuer, bindDigest.copyOfRange(0, 2), signDigest(bindDigest))

        return CardKeyPacketBuilder.buildPacket(6, primaryBody) +
            CardKeyPacketBuilder.buildPacket(13, userIdBytes) +
            CardKeyPacketBuilder.buildPacket(2, certSig) +
            CardKeyPacketBuilder.buildPacket(14, subkeyBody) +
            CardKeyPacketBuilder.buildPacket(2, bindSig)
    }

    /** v4 ECDSA signature packet body from the chip's r then s. */
    fun assembleEcdsaSignaturePacket(
        signatureType: Int,
        hashedSubpackets: ByteArray,
        unhashedSubpackets: ByteArray,
        digestPrefix: ByteArray,
        rawSignature: ByteArray
    ): ByteArray {
        require(digestPrefix.size == 2) { "digest prefix must be 2 bytes" }
        require(rawSignature.size == 2 * P256.COORDINATE_LENGTH) { "an ECDSA P-256 signature is r then s, 64 octets" }
        val r = rawSignature.copyOfRange(0, P256.COORDINATE_LENGTH)
        val s = rawSignature.copyOfRange(P256.COORDINATE_LENGTH, rawSignature.size)
        return byteArrayOf(4, signatureType.toByte(), ECDSA_ALGO.toByte(), HASH_SHA256.toByte()) +
            u16be(hashedSubpackets.size) + hashedSubpackets +
            u16be(unhashedSubpackets.size) + unhashedSubpackets +
            digestPrefix +
            RsaCardPackets.mpi(r) + RsaCardPackets.mpi(s)
    }

    // The vendored hash-data builders embed the EdDSA algorithm id in their private trailer, so
    // the trailer is rebuilt here with algorithm 19, as RsaCardPackets does with algorithm 1.

    private fun certificationHashData(primaryBody: ByteArray, uid: ByteArray, sigType: Int, hashed: ByteArray): ByteArray =
        byteArrayOf(0x99.toByte()) + u16be(primaryBody.size) + primaryBody +
            byteArrayOf(0xB4.toByte()) + u32be(uid.size.toLong()) + uid +
            signatureTrailer(sigType, hashed)

    private fun subkeyBindingHashData(primaryBody: ByteArray, subkeyBody: ByteArray, sigType: Int, hashed: ByteArray): ByteArray =
        byteArrayOf(0x99.toByte()) + u16be(primaryBody.size) + primaryBody +
            byteArrayOf(0x99.toByte()) + u16be(subkeyBody.size) + subkeyBody +
            signatureTrailer(sigType, hashed)

    private fun signatureTrailer(signatureType: Int, hashed: ByteArray): ByteArray {
        val totalHashedLen = 6 + hashed.size
        return byteArrayOf(4, signatureType.toByte(), ECDSA_ALGO.toByte(), HASH_SHA256.toByte()) +
            u16be(hashed.size) + hashed +
            byteArrayOf(4, 0xFF.toByte()) + u32be(totalHashedLen.toLong())
    }

    private fun u16be(v: Int): ByteArray = byteArrayOf(((v shr 8) and 0xFF).toByte(), (v and 0xFF).toByte())

    private fun u32be(v: Long): ByteArray = byteArrayOf(
        ((v shr 24) and 0xFF).toByte(), ((v shr 16) and 0xFF).toByte(),
        ((v shr 8) and 0xFF).toByte(), (v and 0xFF).toByte()
    )

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}
