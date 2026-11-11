// PlatformPgp.kt
// PGPony Desktop 4.0.0 (plan section 1): the two bridges that let Bouncy Castle build and open
// OpenPGP messages with a key that lives in the computer's chip. They sit next to the card
// bridges (CardPGPContentSigner, CardPublicKeyDataDecryptorFactory) and work the same way, with
// a PlatformPrivateKey where those have a card session.
//
//   * Signing: Bouncy Castle writes the data and the signature trailer into the signer, which
//     hashes them with SHA-256; the chip signs the digest, and r then s goes back as DER.
//   * Decrypting: the chip does the ECDH step, and the RFC 6637 KDF and AES key unwrap run
//     here, with the vendored Rfc6637.

package com.pgpony.desktop

import com.pgpony.android.crypto.card.CardSigningFormat
import com.pgpony.android.crypto.card.Rfc6637
import org.bouncycastle.bcpg.ECDHPublicBCPGKey
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.operator.PGPContentSigner
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory
import java.io.OutputStream
import java.security.MessageDigest

/** The private key Bouncy Castle is handed where it insists on one: it carries no key material. */
internal fun platformStubPrivateKey(publicKey: PGPPublicKey): PGPPrivateKey =
    PGPPrivateKey(publicKey.keyID, publicKey.publicKeyPacket, null)

/**
 * Stands in for BcPGPContentSignerBuilder and signs in the chip. The private key Bouncy Castle
 * passes to [build] is ignored; [publicKey] is the ECDSA P-256 key [key] holds.
 */
class PlatformPGPContentSignerBuilder(
    private val key: PlatformPrivateKey,
    private val publicKey: PGPPublicKey
) : PGPContentSignerBuilder {

    override fun build(signatureType: Int, privateKey: PGPPrivateKey?): PGPContentSigner =
        PlatformPGPContentSigner(signatureType, key, publicKey)
}

class PlatformPGPContentSigner(
    private val signatureType: Int,
    private val key: PlatformPrivateKey,
    private val publicKey: PGPPublicKey
) : PGPContentSigner {

    init {
        require(publicKey.algorithm == P256KeyPackets.ECDSA_ALGO) { "a platform key signs with ECDSA only" }
    }

    private val digest = MessageDigest.getInstance("SHA-256")

    private val sink = object : OutputStream() {
        override fun write(b: Int) {
            digest.update(b.toByte())
        }
        override fun write(b: ByteArray, off: Int, len: Int) {
            digest.update(b, off, len)
        }
    }

    // Bouncy Castle asks for the digest and the signature once each, after all the data. The
    // digest is finished once and kept, so both read the same octets.
    private var finished: ByteArray? = null

    private fun finishedDigest(): ByteArray = finished ?: digest.digest().also { finished = it }

    override fun getOutputStream(): OutputStream = sink
    override fun getDigest(): ByteArray = finishedDigest()

    /** May throw PlatformKeyException, which passes through Bouncy Castle to the caller. */
    override fun getSignature(): ByteArray = CardSigningFormat.rawEcdsaToDer(key.sign(finishedDigest()))

    override fun getType(): Int = signatureType
    override fun getHashAlgorithm(): Int = HashAlgorithmTags.SHA256
    override fun getKeyAlgorithm(): Int = publicKey.algorithm
    override fun getKeyID(): Long = publicKey.keyID
}

/**
 * Recovers a message's session key with the chip's ECDH. [encryptionKey] is the ECDH P-256
 * subkey [key] holds. Both recoverSessionData overloads are overridden, for the reason the card
 * factory gives: Bouncy Castle drives the three-argument one, and the base version of it would
 * try to read key material from the stub private key.
 */
class PlatformPublicKeyDataDecryptorFactory(
    private val key: PlatformPrivateKey,
    private val encryptionKey: PGPPublicKey
) : BcPublicKeyDataDecryptorFactory(platformStubPrivateKey(encryptionKey)) {

    override fun recoverSessionData(keyAlgorithm: Int, secKeyData: Array<ByteArray>): ByteArray =
        recover(keyAlgorithm, secKeyData)

    override fun recoverSessionData(keyAlgorithm: Int, secKeyData: Array<ByteArray>, pkeskVersion: Int): ByteArray =
        recover(keyAlgorithm, secKeyData)

    private fun recover(keyAlgorithm: Int, secKeyData: Array<ByteArray>): ByteArray {
        if (keyAlgorithm != P256KeyPackets.ECDH_ALGO) throw PGPException("a platform key decrypts with ECDH only")
        val ecdh = encryptionKey.publicKeyPacket.key as? ECDHPublicBCPGKey
            ?: throw PGPException("not an ECDH key")

        // As Bouncy Castle lays it out: the ephemeral point as an MPI (two octets of bit
        // length, then the point), one octet of wrapped length, the wrapped session key.
        val enc = secKeyData[0]
        val pointLength = (((enc[0].toInt() and 0xFF) shl 8) + (enc[1].toInt() and 0xFF) + 7) / 8
        val point = enc.copyOfRange(2, 2 + pointLength)
        val wrappedLength = enc[2 + pointLength].toInt() and 0xFF
        val wrapped = enc.copyOfRange(2 + pointLength + 1, 2 + pointLength + 1 + wrappedLength)
        if (point.size != P256.POINT_LENGTH || point[0].toInt() != 0x04) {
            throw PGPException("the message's ECDH point is not on NIST P-256")
        }

        val shared = key.agree(point)

        val kdfHash = ecdh.hashAlgorithm.toInt() and 0xFF
        val kekCipher = ecdh.symmetricKeyAlgorithm.toInt() and 0xFF
        // The KDF hashes the curve OID's content octets: getEncoded() is 06, length, content.
        val oidDer = ecdh.curveOID.encoded
        val param = Rfc6637.kdfParam(oidDer.copyOfRange(2, oidDer.size), kdfHash, kekCipher, encryptionKey.fingerprint)
        val kek = Rfc6637.deriveKek(shared, param, kdfHash, kekCipher)
        // ECDH succeeds for any point, so a packet for another key only shows up here, as a
        // failed unwrap or a bad pad. Both are reported as a PGPException, which callers that
        // try several packets already handle.
        return try {
            Rfc6637.stripPad(Rfc6637.aesKeyUnwrap(kek, wrapped))
        } catch (e: org.bouncycastle.crypto.InvalidCipherTextException) {
            throw PGPException("this message was not encrypted to this computer's key", e)
        } catch (e: IllegalArgumentException) {
            throw PGPException("this message was not encrypted to this computer's key", e)
        }
    }
}
