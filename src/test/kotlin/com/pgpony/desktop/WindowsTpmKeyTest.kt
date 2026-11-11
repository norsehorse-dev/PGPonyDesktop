// WindowsTpmKeyTest.kt
// PGPony Desktop 4.0.0 (plan section 1, stage 2): P-256 keys in the Windows TPM.
//
// The blob tests run everywhere. The rest makes real keys in this computer's TPM and deletes
// them again, so it runs only on Windows and only when asked:
//   gradlew test --tests "com.pgpony.desktop.WindowsTpmKeyTest" -DrunTpm=true
// Every key it makes has a random name under "PGPony-test-" and is deleted in a finally block.

package com.pgpony.desktop

import com.pgpony.android.crypto.PonySigGen
import com.pgpony.android.crypto.card.CardKeyPacketBuilder
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.junit.Assume.assumeTrue
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WindowsTpmKeyTest {

    // ── CNG's public key blob, no TPM needed ──

    @Test
    fun aPublicBlobBecomesAnUncompressedPointAndBack() {
        val x = ByteArray(32) { (it + 1).toByte() }
        val y = ByteArray(32) { (0x80 + it).toByte() }
        val point = byteArrayOf(0x04) + x + y
        val blob = WindowsTpm.blobFromPoint(point, PlatformKeyUse.AGREE)
        // "ECK1", then the coordinate length, both little-endian, then X and Y.
        assertContentEquals(byteArrayOf(0x45, 0x43, 0x4B, 0x31, 32, 0, 0, 0) + x + y, blob)
        assertContentEquals(point, WindowsTpm.pointFromBlob(blob, PlatformKeyUse.AGREE))
        assertEquals(0x53, WindowsTpm.blobFromPoint(point, PlatformKeyUse.SIGN)[2].toInt(), "\"ECS1\" for a signing key")
    }

    @Test
    fun aBlobOfTheWrongKindIsRefused() {
        val point = byteArrayOf(0x04) + ByteArray(64) { 7 }
        val signBlob = WindowsTpm.blobFromPoint(point, PlatformKeyUse.SIGN)
        assertFailsWith<PlatformKeyException> { WindowsTpm.pointFromBlob(signBlob, PlatformKeyUse.AGREE) }
        assertFailsWith<PlatformKeyException> { WindowsTpm.pointFromBlob(signBlob.copyOf(40), PlatformKeyUse.SIGN) }
        assertFailsWith<IllegalArgumentException> { WindowsTpm.blobFromPoint(ByteArray(65), PlatformKeyUse.AGREE) }
    }

    // ── A real TPM ──

    private fun requireTpm() {
        assumeTrue("makes keys in the TPM: run with -DrunTpm=true", System.getProperty("runTpm") == "true")
        assumeTrue("Windows only", WindowsTpm.isSupported())
        assertTrue(WindowsTpm.isAvailable(), "the Platform Crypto Provider opens (a ready TPM 2.0)")
    }

    private fun testName(kind: String) = "PGPony-test-${UUID.randomUUID()}-$kind"

    @Test
    fun aKeyMadeInTheTpmBuildsACertificateSignsAndDecrypts() {
        requireTpm()
        val signName = testName("sign")
        val agreeName = testName("ecdh")
        try {
            val signKey = WindowsTpm.generate(signName, PlatformKeyUse.SIGN)
            val agreeKey = WindowsTpm.generate(agreeName, PlatformKeyUse.AGREE)
            assertEquals(65, signKey.publicPoint.size)
            assertEquals(0x04, signKey.publicPoint[0].toInt())
            assertFalse(signKey.publicPoint.contentEquals(agreeKey.publicPoint), "two keys, two points")

            // The certificate, with both self-signatures made in the TPM.
            val creation = System.currentTimeMillis() / 1000
            val userId = "TPM Test <tpm@pgpony.app>"
            val primaryBody = P256KeyPackets.buildEcdsaPublicKeyBody(creation, signKey.publicPoint)
            val subkeyBody = P256KeyPackets.buildEcdhPublicKeyBody(creation, agreeKey.publicPoint)
            val binary = P256KeyPackets.assembleTransferableKey(creation, userId, null, primaryBody, subkeyBody, signKey::sign)
            val ring = PGPPublicKeyRing(binary, BcKeyFingerprintCalculator())
            val primary = ring.publicKey
            val subkey = ring.publicKeys.asSequence().first { !it.isMasterKey }
            assertContentEquals(CardKeyPacketBuilder.fingerprint(primaryBody), primary.fingerprint)

            val cert = primary.getSignaturesForID(userId).next()
            cert.init(BcPGPContentVerifierBuilderProvider(), primary)
            assertTrue(cert.verifyCertification(userId, primary), "the certification made in the TPM verifies")
            val bind = subkey.signatures.asSequence().first()
            bind.init(BcPGPContentVerifierBuilderProvider(), primary)
            assertTrue(bind.verifyCertification(primary, subkey), "the subkey binding made in the TPM verifies")

            // A document signature.
            val data = "signed in the TPM\n".toByteArray()
            val gen = PonySigGen(PlatformPGPContentSignerBuilder(signKey, primary), primary)
            gen.init(PGPSignature.BINARY_DOCUMENT, platformStubPrivateKey(primary))
            gen.update(data)
            val signature = gen.generate()
            signature.init(BcPGPContentVerifierBuilderProvider(), primary)
            signature.update(data)
            assertTrue(signature.verify(), "the document signature verifies")

            // A message encrypted by Bouncy Castle alone opens with the TPM's ECDH.
            val message = platformTestEncryptTo(subkey, data)
            assertContentEquals(data, platformTestDecryptWith(agreeKey, subkey, message))

            // The key opened again by name is the same key.
            val reopened = WindowsTpm.open(agreeName, PlatformKeyUse.AGREE)
            assertContentEquals(agreeKey.publicPoint, reopened.publicPoint)
            assertContentEquals(data, platformTestDecryptWith(reopened, subkey, message))

            // Each key does only its own job, and a name is never reused silently.
            assertFailsWith<PlatformKeyException> { agreeKey.sign(ByteArray(32)) }
            assertFailsWith<PlatformKeyException> { signKey.agree(agreeKey.publicPoint) }
            assertFailsWith<PlatformKeyException> { WindowsTpm.generate(signName, PlatformKeyUse.SIGN) }
        } finally {
            WindowsTpm.delete(signName)
            WindowsTpm.delete(agreeName)
        }
        assertFalse(WindowsTpm.exists(signName), "deleted")
        assertFalse(WindowsTpm.exists(agreeName), "deleted")
    }

    @Test
    fun aDeletedKeyIsMissingNotBroken() {
        requireTpm()
        val name = testName("gone")
        val key = WindowsTpm.generate(name, PlatformKeyUse.SIGN)
        WindowsTpm.delete(name)
        assertFailsWith<PlatformKeyException.KeyMissing> { key.sign(ByteArray(32)) }
        assertFailsWith<PlatformKeyException.KeyMissing> { WindowsTpm.open(name, PlatformKeyUse.SIGN) }
        WindowsTpm.delete(name)
    }
}
