// PlatformKeyCoreTest.kt
// PGPony Desktop 4.0.0 (plan section 1): the OS-independent half of keys held by the computer's
// chip. A software P-256 key stands in for the TPM or Secure Enclave (it does exactly the two
// things the chip does: ECDSA over a digest, and ECDH), the whole transferable public key is
// assembled, and Bouncy Castle parses it, checks both self-signatures and the fingerprint,
// verifies a document signature made through the signer bridge, and encrypts a message that the
// decryptor bridge opens. The OS bindings are the only part left for the per-OS runs.

package com.pgpony.desktop

import com.pgpony.android.crypto.PonySigGen
import com.pgpony.android.crypto.card.CardKeyPacketBuilder
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** A P-256 key in software, doing what the chip does. Test only. */
internal class SoftwareP256Key : PlatformPrivateKey {
    private val x9 = ECNamedCurveTable.getByOID(SECObjectIdentifiers.secp256r1)
    private val domain = ECNamedDomainParameters(SECObjectIdentifiers.secp256r1, x9)
    private val pair = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(domain, SecureRandom())) }.generateKeyPair()

    var signatures = 0
        private set
    var agreements = 0
        private set

    override val publicPoint: ByteArray = (pair.public as ECPublicKeyParameters).q.getEncoded(false)

    override fun sign(digest: ByteArray): ByteArray {
        signatures++
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, pair.private)
        val rs = signer.generateSignature(digest)
        return P256.fixed(rs[0].toByteArray()) + P256.fixed(rs[1].toByteArray())
    }

    override fun agree(peerPoint: ByteArray): ByteArray {
        agreements++
        val agreement = ECDHBasicAgreement()
        agreement.init(pair.private)
        return P256.fixed(agreement.calculateAgreement(ECPublicKeyParameters(x9.curve.decodePoint(peerPoint), domain)).toByteArray())
    }
}

// Shared with the per-OS chip tests (WindowsTpmKeyTest): encrypt with Bouncy Castle alone, and open
// through the platform decryptor.

internal fun platformTestEncryptTo(recipient: PGPPublicKey, data: ByteArray): ByteArray {
    val encGen = PGPEncryptedDataGenerator(
        BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true).setSecureRandom(SecureRandom())
    )
    encGen.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(recipient))
    val out = ByteArrayOutputStream()
    encGen.open(out, ByteArray(4096)).use { encOut ->
        PGPLiteralDataGenerator().open(encOut, PGPLiteralData.BINARY, "", data.size.toLong(), Date()).use { it.write(data) }
    }
    return out.toByteArray()
}

internal fun platformTestDecryptWith(key: PlatformPrivateKey, encryptionKey: PGPPublicKey, message: ByteArray): ByteArray {
    val list = BcPGPObjectFactory(message).nextObject() as PGPEncryptedDataList
    val packet = list.iterator().next() as PGPPublicKeyEncryptedData
    val clear = packet.getDataStream(PlatformPublicKeyDataDecryptorFactory(key, encryptionKey))
    val literal = BcPGPObjectFactory(clear).nextObject() as PGPLiteralData
    val bytes = literal.inputStream.readBytes()
    assertTrue(packet.verify(), "the integrity check passes")
    return bytes
}

class PlatformKeyCoreTest {

    private val creation = 1_700_000_000L
    private val userId = "Platform Test <platform@pgpony.app>"

    private class Made(val signKey: SoftwareP256Key, val ecdhKey: SoftwareP256Key, val ring: PGPPublicKeyRing, val fingerprint: ByteArray) {
        val primary: PGPPublicKey get() = ring.publicKey
        val subkey: PGPPublicKey get() = ring.publicKeys.asSequence().first { !it.isMasterKey }
    }

    private fun make(expirationSeconds: Long? = null): Made {
        val signKey = SoftwareP256Key()
        val ecdhKey = SoftwareP256Key()
        val primaryBody = P256KeyPackets.buildEcdsaPublicKeyBody(creation, signKey.publicPoint)
        val subkeyBody = P256KeyPackets.buildEcdhPublicKeyBody(creation, ecdhKey.publicPoint)
        val binary = P256KeyPackets.assembleTransferableKey(creation, userId, expirationSeconds, primaryBody, subkeyBody, signKey::sign)
        return Made(signKey, ecdhKey, PGPPublicKeyRing(binary, BcKeyFingerprintCalculator()), CardKeyPacketBuilder.fingerprint(primaryBody))
    }

    @Test
    fun theAssembledKeyParsesWithTheExpectedStructureAndFingerprint() {
        val made = make()
        assertTrue(made.primary.isMasterKey)
        assertEquals(19, made.primary.algorithm, "the primary is ECDSA")
        assertEquals(18, made.subkey.algorithm, "the subkey is ECDH")
        assertEquals(256, made.primary.bitStrength)
        assertEquals(4, made.primary.version)
        assertContentEquals(made.fingerprint, made.primary.fingerprint, "Bouncy Castle computes the same fingerprint")
        assertEquals(userId, made.primary.userIDs.next())
        assertEquals(creation * 1000, made.primary.creationTime.time)
        assertEquals(2, made.signKey.signatures, "one certification and one subkey binding")
        assertEquals(0, made.ecdhKey.signatures, "the ECDH key signs nothing")
    }

    @Test
    fun bothSelfSignaturesVerify() {
        val made = make(expirationSeconds = 2L * 365 * 24 * 60 * 60)
        val cert = made.primary.getSignaturesForID(userId).next()
        cert.init(BcPGPContentVerifierBuilderProvider(), made.primary)
        assertTrue(cert.verifyCertification(userId, made.primary), "the certification must verify")
        assertEquals(PGPSignature.POSITIVE_CERTIFICATION, cert.signatureType)
        assertEquals(2L * 365 * 24 * 60 * 60, made.primary.validSeconds)

        val bind = made.subkey.signatures.asSequence().first()
        bind.init(BcPGPContentVerifierBuilderProvider(), made.primary)
        assertTrue(bind.verifyCertification(made.primary, made.subkey), "the subkey binding must verify")
    }

    @Test
    fun aDocumentSignatureMadeThroughTheSignerVerifies() {
        val made = make()
        val data = "signed in the chip\n".toByteArray()
        val gen = PonySigGen(PlatformPGPContentSignerBuilder(made.signKey, made.primary), made.primary)
        gen.init(PGPSignature.BINARY_DOCUMENT, platformStubPrivateKey(made.primary))
        gen.update(data)
        val signature = gen.generate()
        assertEquals(3, made.signKey.signatures, "one more signature in the chip, for the document")

        signature.init(BcPGPContentVerifierBuilderProvider(), made.primary)
        signature.update(data)
        assertTrue(signature.verify())

        signature.init(BcPGPContentVerifierBuilderProvider(), made.primary)
        signature.update("tampered".toByteArray())
        assertFalse(signature.verify(), "other data does not verify")
    }

    @Test
    fun aMessageEncryptedToTheSubkeyOpensThroughTheDecryptor() {
        val made = make()
        val data = "opened with the chip's ECDH\n".toByteArray()
        val message = platformTestEncryptTo(made.subkey, data)
        assertContentEquals(data, platformTestDecryptWith(made.ecdhKey, made.subkey, message))
        assertEquals(1, made.ecdhKey.agreements, "one ECDH step in the chip")
    }

    @Test
    fun anotherChipsKeyOpensNothing() {
        val made = make()
        val message = platformTestEncryptTo(made.subkey, "not for you".toByteArray())
        // The key file copied to another computer: the same certificate, another chip.
        assertFailsWith<org.bouncycastle.openpgp.PGPException> {
            platformTestDecryptWith(SoftwareP256Key(), made.subkey, message)
        }
    }

    @Test
    fun theKeyBodiesAreByteExact() {
        val point = ByteArray(65).also { it[0] = 0x04; it[1] = 0x7F; it[64] = 0x01 }
        val ecdsa = P256KeyPackets.buildEcdsaPublicKeyBody(creation, point)
        // 4, the creation time, algorithm 19, the OID with its length, then the point as an MPI of 515 bits.
        val head = byteArrayOf(4, 0x65, 0x53, 0xF1.toByte(), 0x00, 19, 8, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07, 0x02, 0x03)
        assertContentEquals(head + point, ecdsa)
        val ecdh = P256KeyPackets.buildEcdhPublicKeyBody(creation, point)
        assertEquals(18, ecdh[5].toInt())
        assertContentEquals(byteArrayOf(0x03, 0x01, 0x08, 0x07), ecdh.copyOfRange(ecdh.size - 4, ecdh.size), "KDF: SHA-256 and AES-128")
        assertFailsWith<IllegalArgumentException> { P256KeyPackets.buildEcdsaPublicKeyBody(creation, ByteArray(33)) }
    }

    @Test
    fun coordinatesAreAlwaysThirtyTwoOctets() {
        assertEquals(32, P256.fixed(byteArrayOf(1)).size)
        assertContentEquals(ByteArray(31) + byteArrayOf(1), P256.fixed(byteArrayOf(1)))
        // A BigInteger with its top bit set carries a sign octet, which is dropped.
        val withSign = byteArrayOf(0) + ByteArray(32) { 0xFF.toByte() }
        assertContentEquals(ByteArray(32) { 0xFF.toByte() }, P256.fixed(withSign))
        assertFailsWith<IllegalArgumentException> { P256.fixed(ByteArray(33) { 1 }) }
    }
}
