// MacEnclaveKeyTest.kt
// PGPony Desktop 4.0.0 (plan section 1): P-256 keys in the Mac's Secure Enclave.
//
// The signature format tests run everywhere. The rest uses this Mac's Secure Enclave, so it runs
// only on macOS and only when asked:
//   ./gradlew test --tests "com.pgpony.desktop.MacEnclaveKeyTest" -DrunTpm=true
// It makes keys that are not stored anywhere (they are gone when closed), which is the one kind
// a test run is allowed to make: keys kept in the keychain need the signed app. So this checks
// every call to the Enclave, and leaves the keychain calls (find, delete) to the signed build.

package com.pgpony.desktop

import com.pgpony.android.crypto.PonySigGen
import com.pgpony.android.crypto.card.CardKeyPacketBuilder
import com.pgpony.android.crypto.card.CardSigningFormat
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.junit.Assume.assumeTrue
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MacEnclaveKeyTest {

    // ── the signature format, no Enclave needed ──

    @Test
    fun aDerSignatureBecomesRThenS() {
        val r = ByteArray(32) { (it + 1).toByte() }
        val s = ByteArray(32) { (0x80 + it).toByte() }
        // s has its top bit set, so DER carries it with a sign octet that has to go again.
        assertContentEquals(r + s, MacEnclave.derToRaw(CardSigningFormat.rawEcdsaToDer(r + s)))
    }

    @Test
    fun shortValuesArePaddedBackToThirtyTwoOctets() {
        val r = ByteArray(31) + byteArrayOf(5)
        val s = ByteArray(2) + ByteArray(30) { 0x7F }
        val der = CardSigningFormat.rawEcdsaToDer(r + s)
        assertTrue(der.size < 70, "DER drops the leading zeros")
        assertContentEquals(r + s, MacEnclave.derToRaw(der))
    }

    @Test
    fun whatIsNotAP256SignatureIsRefused() {
        assertFailsWith<PlatformKeyException> { MacEnclave.derToRaw(byteArrayOf(1, 2, 3)) }
        // A P-384 signature: the right shape, values too long.
        assertFailsWith<PlatformKeyException> { MacEnclave.derToRaw(CardSigningFormat.rawEcdsaToDer(ByteArray(96) { 0x11 })) }
        // One integer where two are needed.
        assertFailsWith<PlatformKeyException> { MacEnclave.derToRaw(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x05)) }
    }

    @Test
    fun aBuildThatIsNotSignedForTheKeychainOffersNoChip() {
        // Every test run is such a build, on any OS: the provider is there on a Mac, and says no.
        assertFalse(MacEnclave.isEntitled())
        assertFalse(MacEnclaveProvider.isAvailable())
        assertFailsWith<PlatformKeyException.Unavailable> { MacEnclave.generate("PGPony-test-never-made", PlatformKeyUse.SIGN) }
        assertFailsWith<PlatformKeyException.Unavailable> { MacEnclave.open("PGPony-test-never-made", PlatformKeyUse.SIGN) }
    }

    // ── the real Secure Enclave ──

    private fun requireEnclave() {
        assumeTrue("uses the Secure Enclave: run with -DrunTpm=true", System.getProperty("runTpm") == "true")
        assumeTrue("macOS only", MacEnclave.isSupported())
        assertTrue(MacEnclave.hasEnclave(), "this Mac's Secure Enclave makes a key")
    }

    @Test
    fun aKeyMadeInTheEnclaveBuildsACertificateSignsAndDecrypts() {
        requireEnclave()
        MacEnclave.generateEphemeral(PlatformKeyUse.SIGN).use { signKey ->
            MacEnclave.generateEphemeral(PlatformKeyUse.AGREE).use { agreeKey ->
                assertEquals(65, signKey.publicPoint.size)
                assertEquals(0x04, signKey.publicPoint[0].toInt())
                assertFalse(signKey.publicPoint.contentEquals(agreeKey.publicPoint), "two keys, two points")

                // The certificate, with both self-signatures made in the Enclave.
                val creation = System.currentTimeMillis() / 1000
                val userId = "Enclave Test <enclave@pgpony.app>"
                val primaryBody = P256KeyPackets.buildEcdsaPublicKeyBody(creation, signKey.publicPoint)
                val subkeyBody = P256KeyPackets.buildEcdhPublicKeyBody(creation, agreeKey.publicPoint)
                val binary = P256KeyPackets.assembleTransferableKey(creation, userId, null, primaryBody, subkeyBody, signKey::sign)
                val ring = PGPPublicKeyRing(binary, BcKeyFingerprintCalculator())
                val primary = ring.publicKey
                val subkey = ring.publicKeys.asSequence().first { !it.isMasterKey }
                assertContentEquals(CardKeyPacketBuilder.fingerprint(primaryBody), primary.fingerprint)

                val cert = primary.getSignaturesForID(userId).next()
                cert.init(BcPGPContentVerifierBuilderProvider(), primary)
                assertTrue(cert.verifyCertification(userId, primary), "the certification made in the Enclave verifies")
                val bind = subkey.signatures.asSequence().first()
                bind.init(BcPGPContentVerifierBuilderProvider(), primary)
                assertTrue(bind.verifyCertification(primary, subkey), "the subkey binding made in the Enclave verifies")

                // A document signature.
                val data = "signed in the Secure Enclave\n".toByteArray()
                val gen = PonySigGen(PlatformPGPContentSignerBuilder(signKey, primary), primary)
                gen.init(PGPSignature.BINARY_DOCUMENT, platformStubPrivateKey(primary))
                gen.update(data)
                val signature = gen.generate()
                signature.init(BcPGPContentVerifierBuilderProvider(), primary)
                signature.update(data)
                assertTrue(signature.verify(), "the document signature verifies")

                // A message encrypted by Bouncy Castle alone opens with the Enclave's ECDH.
                val message = platformTestEncryptTo(subkey, data)
                assertContentEquals(data, platformTestDecryptWith(agreeKey, subkey, message))

                // Each key does only its own job.
                assertFailsWith<PlatformKeyException> { agreeKey.sign(ByteArray(32)) }
                assertFailsWith<PlatformKeyException> { signKey.agree(agreeKey.publicPoint) }
            }
        }
    }

    @Test
    fun manySignaturesAllVerifyWhateverTheirLeadingOctets() {
        requireEnclave()
        // r and s start with a zero octet about once in 128 signatures each, and with the top bit
        // set half the time: enough rounds to meet both in the DER conversion.
        MacEnclave.generateEphemeral(PlatformKeyUse.SIGN).use { key ->
            val x9 = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp256r1)
            val domain = org.bouncycastle.crypto.params.ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
            val public = org.bouncycastle.crypto.params.ECPublicKeyParameters(x9.curve.decodePoint(key.publicPoint), domain)
            repeat(300) { round ->
                val digest = java.security.MessageDigest.getInstance("SHA-256").digest("round $round".toByteArray())
                val raw = key.sign(digest)
                assertEquals(64, raw.size)
                val verifier = org.bouncycastle.crypto.signers.ECDSASigner()
                verifier.init(false, public)
                val r = java.math.BigInteger(1, raw.copyOfRange(0, 32))
                val s = java.math.BigInteger(1, raw.copyOfRange(32, 64))
                assertTrue(verifier.verifySignature(digest, r, s), "signature $round verifies")
            }
        }
    }

    @Test
    fun aPointThatIsNotOnTheCurveIsRefused() {
        requireEnclave()
        MacEnclave.generateEphemeral(PlatformKeyUse.AGREE).use { key ->
            val notOnCurve = byteArrayOf(0x04) + ByteArray(64) { 0x01 }
            assertFailsWith<PlatformKeyException> { key.agree(notOnCurve) }
        }
    }
}
