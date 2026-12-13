// LinuxTpmKeyTest.kt
// PGPony Desktop 4.0.0 (plan section 1): P-256 keys in a Linux TPM, driven directly through
// /dev/tpmrm0.
//
// Three layers:
//   * The commands, byte for byte, against bytes written out by hand from the TPM 2.0 Library
//     (Part 3 for each command's layout, Part 2 for the constants). No TPM needed.
//   * The whole flow against a software TPM that reads those commands and answers in the
//     TPM's response layout, with software P-256 keys inside. It checks the order of commands,
//     the key files, the handles being flushed, and the errors. It is PGPony's own reading of
//     the format on both sides, so it cannot catch a misreading of the specification.
//   * A real TPM, which is the check that can: Linux only, and only when asked.
//       ./gradlew test --tests "com.pgpony.desktop.LinuxTpmKeyTest" -DrunTpm=true
//     It writes its key files to a temporary folder and deletes them. The TPM itself stores
//     nothing, so nothing is left in it.

package com.pgpony.desktop

import com.pgpony.android.crypto.PonySigGen
import com.pgpony.android.crypto.card.CardKeyPacketBuilder
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.junit.Assume.assumeTrue
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A TPM in software, for the six commands PGPony sends. Keys made by one instance load only in
 * that instance, as a real TPM's blobs load only in the TPM that made them.
 */
/** The OS key store, in memory, for the test of sealed TPM key files. */
private class TpmTestOsKeyStore : OsKeyStore {
    private var key: ByteArray? = null
    override val name = "Test"
    override fun load(): ByteArray? = key?.copyOf()
    override fun storeIfAbsent(key: ByteArray): ByteArray {
        if (this.key == null) this.key = key.copyOf()
        return this.key!!.copyOf()
    }
    override fun delete() {
        key = null
    }
}

internal class SoftwareTpm {

    private val created = HashMap<String, Pair<Int, SoftwareP256Key>>()   // private blob (hex) -> attributes, key
    private val loaded = HashMap<Int, Pair<Int, SoftwareP256Key>?>()      // handle -> attributes, key (null: the storage key)
    private var nextHandle = 0x80000000.toInt()

    /** Every command received, by its command code, in order. */
    val commands = ArrayList<Int>()

    /** Handles currently loaded, across every channel. Zero when everything was flushed. */
    val loadedCount: Int get() = loaded.size

    /** Answer the next TPM2_Sign with this response code instead of signing. */
    var failNextSignWith: Int? = null

    /** Answer the next command with TPM_RC_RETRY once. */
    var retryOnce = false

    fun open(): TpmDevice = object : TpmDevice {
        override fun transact(command: ByteArray): ByteArray = answer(command)
        override fun close() {}
    }

    private fun error(code: Int): ByteArray = Tpm2Writer().u16(Tpm2.ST_NO_SESSIONS).u32(10).u32(code).toByteArray()

    /** A success response: handles, then the parameter size, the parameters and an empty password session's reply. */
    private fun success(handles: IntArray, parameters: ByteArray): ByteArray {
        val body = Tpm2Writer()
        handles.forEach { body.u32(it) }
        body.u32(parameters.size).bytes(parameters).u16(0).u8(0).u16(0)
        val rest = body.toByteArray()
        return Tpm2Writer().u16(Tpm2.ST_SESSIONS).u32(10 + rest.size).u32(0).bytes(rest).toByteArray()
    }

    private fun publicArea(attributes: Int, point: ByteArray): ByteArray {
        val template = Tpm2.eccTemplate(attributes)
        // The template ends in two empty TPM2Bs for the point; replace them with the real one.
        return template.copyOf(template.size - 4) +
            Tpm2Writer().tpm2b(point.copyOfRange(1, 33)).tpm2b(point.copyOfRange(33, 65)).toByteArray()
    }

    private fun answer(command: ByteArray): ByteArray {
        val r = Tpm2Reader(command)
        val tag = r.u16()
        val size = r.u32()
        val code = r.u32()
        assertEquals(command.size, size, "the size field is the command's length")
        commands += code
        if (retryOnce) { retryOnce = false; return error(Tpm2.RC_RETRY) }

        if (code == Tpm2.CC_FLUSH_CONTEXT) {
            assertEquals(Tpm2.ST_NO_SESSIONS, tag)
            loaded.remove(r.u32())
            return Tpm2Writer().u16(Tpm2.ST_NO_SESSIONS).u32(10).u32(0).toByteArray()
        }

        assertEquals(Tpm2.ST_SESSIONS, tag)
        val handle = r.u32()
        // The authorization area: one empty password session.
        assertEquals(9, r.u32())
        assertEquals(Tpm2.RS_PW, r.u32())
        assertEquals(0, r.u16()); assertEquals(0, r.u8()); assertEquals(0, r.u16())

        return when (code) {
            Tpm2.CC_CREATE_PRIMARY -> {
                assertEquals(Tpm2.RH_OWNER, handle)
                val h = nextHandle++
                loaded[h] = null
                val area = publicArea(Tpm2.STORAGE_ATTRIBUTES, SoftwareP256Key().publicPoint)
                // outPublic, creationData, creationHash, creationTicket (tag, hierarchy, digest), name.
                success(intArrayOf(h), Tpm2Writer().tpm2b(area).u16(0).u16(0).u16(0x8021).u32(Tpm2.RH_NULL).u16(0).u16(0).toByteArray())
            }
            Tpm2.CC_CREATE -> {
                assertTrue(loaded.containsKey(handle) && loaded[handle] == null, "the parent is a loaded storage key")
                assertEquals(4, r.u16()); assertEquals(0, r.u16()); assertEquals(0, r.u16())   // inSensitive
                val template = r.tpm2b()
                val attributes = Tpm2Reader(template, 4).u32()
                val key = SoftwareP256Key()
                val blob = ByteArray(48).also { SecureRandom().nextBytes(it) }
                created[blob.joinToString("") { "%02x".format(it) }] = attributes to key
                val area = publicArea(attributes, key.publicPoint)
                success(intArrayOf(), Tpm2Writer().tpm2b(blob).tpm2b(area).u16(0).u16(0).u16(0x8021).u32(Tpm2.RH_NULL).u16(0).toByteArray())
            }
            Tpm2.CC_LOAD -> {
                val blob = r.tpm2b()
                r.tpm2b()
                val made = created[blob.joinToString("") { "%02x".format(it) }]
                    ?: return error(0x1DF)   // TPM_RC_INTEGRITY on parameter 1: not this TPM's blob
                val h = nextHandle++
                loaded[h] = made
                success(intArrayOf(h), Tpm2Writer().u16(0).toByteArray())
            }
            Tpm2.CC_SIGN -> {
                failNextSignWith?.let { failNextSignWith = null; return error(it) }
                val (attributes, key) = loaded[handle] ?: return error(0x18B)
                assertEquals(Tpm2.SIGN_ATTRIBUTES, attributes, "only a signing key signs")
                val digest = r.tpm2b()
                assertEquals(Tpm2.ALG_ECDSA, r.u16()); assertEquals(Tpm2.ALG_SHA256, r.u16())
                assertEquals(Tpm2.ST_HASHCHECK, r.u16()); assertEquals(Tpm2.RH_NULL, r.u32()); assertEquals(0, r.u16())
                val rs = key.sign(digest)
                success(intArrayOf(), Tpm2Writer().u16(Tpm2.ALG_ECDSA).u16(Tpm2.ALG_SHA256)
                    .tpm2b(rs.copyOfRange(0, 32)).tpm2b(rs.copyOfRange(32, 64)).toByteArray())
            }
            Tpm2.CC_ECDH_ZGEN -> {
                val (attributes, key) = loaded[handle] ?: return error(0x18B)
                assertEquals(Tpm2.AGREE_ATTRIBUTES, attributes, "only a key agreement key does ECDH")
                val point = Tpm2Reader(r.tpm2b())
                val x = key.agree(byteArrayOf(0x04) + point.tpm2b() + point.tpm2b())
                val out = Tpm2Writer().tpm2b(x).tpm2b(ByteArray(32)).toByteArray()
                success(intArrayOf(), Tpm2Writer().tpm2b(out).toByteArray())
            }
            else -> error(0x143)   // TPM_RC_COMMAND_CODE
        }
    }
}

class LinuxTpmKeyTest {

    private fun hex(s: String): ByteArray = s.filterNot { it.isWhitespace() }.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun tempDir(): Path = Files.createTempDirectory("pgpony-linux-tpm-test")

    // ── The commands, byte for byte ──

    @Test
    fun createPrimaryIsTheStorageKeyTemplateUnderTheOwnerHierarchy() {
        assertContentEquals(
            hex(
                "8002 00000043 00000131" +           // sessions, 67 octets, TPM2_CreatePrimary
                    "40000001" +                     // TPM_RH_OWNER
                    "00000009 40000009 0000 00 0000" + // one empty password session
                    "0004 0000 0000" +               // inSensitive: no password, no data
                    "001A" +                         // inPublic, 26 octets:
                    "0023 000B 00030472 0000" +      //   ECC, SHA-256 name, storage attributes, no policy
                    "0006 0080 0043" +               //   AES-128-CFB protects its children
                    "0010 0003 0010" +               //   no scheme, NIST P-256, no KDF
                    "0000 0000" +                    //   the point: for the TPM to fill in
                    "0000" +                         // outsideInfo
                    "00000000"                       // creationPCR: none
            ),
            Tpm2.createPrimary()
        )
    }

    @Test
    fun createAsksForASigningKeyOrAKeyAgreementKey() {
        val sign = Tpm2.create(0x80000000.toInt(), PlatformKeyUse.SIGN)
        assertContentEquals(
            hex(
                "8002 0000003F 00000153 80000000" +
                    "00000009 40000009 0000 00 0000" +
                    "0004 0000 0000" +
                    "0016 0023 000B 00040472 0000 0010 0010 0003 0010 0000 0000" +   // 22 octets: sign, no symmetric cipher
                    "0000 00000000"
            ),
            sign
        )
        val agree = Tpm2.create(0x80000000.toInt(), PlatformKeyUse.AGREE)
        assertEquals(sign.size, agree.size)
        // The same but for the attributes: decrypt in place of sign.
        assertContentEquals(hex("00020472"), agree.copyOfRange(39, 43))
        assertContentEquals(hex("00040472"), sign.copyOfRange(39, 43))
    }

    @Test
    fun signSendsTheDigestTheSchemeAndTheNullTicket() {
        val digest = ByteArray(32) { 0x11 }
        assertContentEquals(
            hex(
                "8002 00000049 0000015D 80000001" +
                    "00000009 40000009 0000 00 0000" +
                    "0020 " + "11".repeat(32) +      // the digest
                    "0018 000B" +                    // ECDSA with SHA-256
                    "8024 40000007 0000"             // the null hash check ticket
            ),
            Tpm2.sign(0x80000001.toInt(), digest)
        )
    }

    @Test
    fun ecdhSendsThePeerPointAndFlushSendsOnlyTheHandle() {
        val x = ByteArray(32) { 0x22 }
        val y = ByteArray(32) { 0x33 }
        assertContentEquals(
            hex(
                "8002 00000061 00000154 80000001" +
                    "00000009 40000009 0000 00 0000" +
                    "0044 0020 " + "22".repeat(32) + " 0020 " + "33".repeat(32)
            ),
            Tpm2.ecdhZGen(0x80000001.toInt(), byteArrayOf(0x04) + x + y)
        )
        assertContentEquals(hex("8001 0000000E 00000165 80000001"), Tpm2.flushContext(0x80000001.toInt()))
        assertFailsWith<IllegalArgumentException> { Tpm2.ecdhZGen(1, ByteArray(33)) }
    }

    @Test
    fun loadSendsBothBlobsAndAPublicAreaGivesItsPoint() {
        assertContentEquals(
            hex("8002 00000024 00000157 80000000 00000009 40000009 0000 00 0000 0003 AABBCC 0002 DDEE"),
            Tpm2.load(0x80000000.toInt(), hex("AABBCC"), hex("DDEE"))
        )
        val x = ByteArray(32) { 0x44 }
        val y = ByteArray(32) { 0x55 }
        val area = hex("0023 000B 00040472 0000 0010 0010 0003 0010 0020") + x + hex("0020") + y
        assertContentEquals(byteArrayOf(0x04) + x + y, Tpm2.pointOf(area))
        // A storage key's area carries its cipher, and a short coordinate is padded on the left.
        val storage = hex("0023 000B 00030472 0000 0006 0080 0043 0010 0003 0010 001F") + ByteArray(31) { 0x44 } + hex("0020") + y
        assertContentEquals(byteArrayOf(0x04, 0x00) + ByteArray(31) { 0x44 } + y, Tpm2.pointOf(storage))
        assertFailsWith<PlatformKeyException> { Tpm2.pointOf(hex("0001 000B 00040472 0000")) }
        assertFailsWith<PlatformKeyException> { Tpm2.parse(hex("8001 00000010 00000000")) }
        assertEquals(0x1F, Tpm2.formatOneError(0x1DF))
        assertEquals(null, Tpm2.formatOneError(0x922))
    }

    // ── The flow, against a software TPM ──

    @Test
    fun aKeyIsMadeStoredAsAFileUsedAndEverythingIsFlushed() {
        val chip = SoftwareTpm()
        val dir = tempDir()
        val tpm = LinuxTpm(dir, chip::open)

        val signKey = tpm.generate("PGPony-test-sign", PlatformKeyUse.SIGN)
        val agreeKey = tpm.generate("PGPony-test-ecdh", PlatformKeyUse.AGREE)
        assertTrue(Files.exists(dir.resolve("PGPony-test-sign.tpm")))
        assertEquals(0, chip.loadedCount, "nothing is left loaded after generating")
        assertEquals(
            listOf(Tpm2.CC_CREATE_PRIMARY, Tpm2.CC_CREATE, Tpm2.CC_FLUSH_CONTEXT, Tpm2.CC_CREATE_PRIMARY, Tpm2.CC_CREATE, Tpm2.CC_FLUSH_CONTEXT),
            chip.commands
        )

        // The certificate, a document signature and a decrypt, as on any other chip.
        val creation = 1_700_000_000L
        val userId = "Linux TPM Test <tpm@pgpony.app>"
        val primaryBody = P256KeyPackets.buildEcdsaPublicKeyBody(creation, signKey.publicPoint)
        val subkeyBody = P256KeyPackets.buildEcdhPublicKeyBody(creation, agreeKey.publicPoint)
        val ring = PGPPublicKeyRing(
            P256KeyPackets.assembleTransferableKey(creation, userId, null, primaryBody, subkeyBody, signKey::sign),
            BcKeyFingerprintCalculator()
        )
        val primary = ring.publicKey
        val subkey = ring.publicKeys.asSequence().first { !it.isMasterKey }
        val cert = primary.getSignaturesForID(userId).next()
        cert.init(BcPGPContentVerifierBuilderProvider(), primary)
        assertTrue(cert.verifyCertification(userId, primary))

        chip.commands.clear()
        val data = "through /dev/tpmrm0\n".toByteArray()
        val message = platformTestEncryptTo(subkey, data)
        // A key opened again from its file, as after a restart.
        val reopened = tpm.open("PGPony-test-ecdh", PlatformKeyUse.AGREE)
        assertContentEquals(agreeKey.publicPoint, reopened.publicPoint)
        assertContentEquals(data, platformTestDecryptWith(reopened, subkey, message))
        assertEquals(
            listOf(Tpm2.CC_CREATE_PRIMARY, Tpm2.CC_LOAD, Tpm2.CC_ECDH_ZGEN, Tpm2.CC_FLUSH_CONTEXT, Tpm2.CC_FLUSH_CONTEXT),
            chip.commands
        )
        assertEquals(0, chip.loadedCount, "the key and the storage key were both flushed")

        // Each key does only its own job, and a name is never reused.
        assertFailsWith<PlatformKeyException> { agreeKey.sign(ByteArray(32)) }
        assertFailsWith<PlatformKeyException> { signKey.agree(agreeKey.publicPoint) }
        assertFailsWith<PlatformKeyException> { tpm.open("PGPony-test-sign", PlatformKeyUse.AGREE) }
        assertFailsWith<PlatformKeyException> { tpm.generate("PGPony-test-sign", PlatformKeyUse.SIGN) }
        assertFailsWith<IllegalArgumentException> { tpm.generate("../escape", PlatformKeyUse.SIGN) }
    }

    @Test
    fun aKeyFromAnotherTpmOrADeletedOneIsMissing() {
        val dir = tempDir()
        LinuxTpm(dir, SoftwareTpm()::open).generate("PGPony-test-sign", PlatformKeyUse.SIGN)

        // The data folder on another computer: the file is there, the TPM is not the one that made it.
        val elsewhere = SoftwareTpm()
        val moved = LinuxTpm(dir, elsewhere::open)
        val key = moved.open("PGPony-test-sign", PlatformKeyUse.SIGN)
        assertFailsWith<PlatformKeyException.KeyMissing> { key.sign(ByteArray(32)) }
        assertEquals(0, elsewhere.loadedCount, "the storage key was flushed after the failed load")

        moved.delete("PGPony-test-sign")
        assertFalse(moved.exists("PGPony-test-sign"))
        assertFailsWith<PlatformKeyException.KeyMissing> { moved.open("PGPony-test-sign", PlatformKeyUse.SIGN) }
        moved.delete("PGPony-test-sign")
    }

    @Test
    fun aKeyFileIsSealedWithTheOsHeldKeyAndIsMissingOnceThatKeyIsGone() {
        val chip = SoftwareTpm()
        val dir = tempDir()
        val os = TpmTestOsKeyStore()
        val wrap = KeyFileWrap(os).also { it.createKey() }
        val tpm = LinuxTpm(dir, chip::open).also { it.wrap = wrap }

        val key = tpm.generate("PGPony-test-sign", PlatformKeyUse.SIGN)
        val file = dir.resolve("PGPony-test-sign.tpm")
        assertTrue(KeyFileWrap.isWrapped(Files.readAllBytes(file)), "the file on disk is sealed")
        key.sign(ByteArray(32) { 1 })
        // Another copy of the app, with the same OS key, uses it too.
        LinuxTpm(dir, chip::open).also { it.wrap = KeyFileWrap(os) }
            .open("PGPony-test-sign", PlatformKeyUse.SIGN).sign(ByteArray(32) { 2 })

        // A file written before sealing is sealed the first time it is read, and still works.
        val oldDir = tempDir()
        LinuxTpm(oldDir, chip::open).generate("PGPony-test-old", PlatformKeyUse.SIGN)
        val oldFile = oldDir.resolve("PGPony-test-old.tpm")
        assertFalse(KeyFileWrap.isWrapped(Files.readAllBytes(oldFile)))
        val later = LinuxTpm(oldDir, chip::open).also { it.wrap = KeyFileWrap(os) }
        later.open("PGPony-test-old", PlatformKeyUse.SIGN).sign(ByteArray(32) { 3 })
        assertTrue(KeyFileWrap.isWrapped(Files.readAllBytes(oldFile)))
        later.open("PGPony-test-old", PlatformKeyUse.SIGN).sign(ByteArray(32) { 4 })

        // A store with no key seals nothing: the file is written as before.
        val plainDir = tempDir()
        LinuxTpm(plainDir, chip::open).also { it.wrap = KeyFileWrap(TpmTestOsKeyStore()) }
            .generate("PGPony-test-plain", PlatformKeyUse.SIGN)
        assertFalse(KeyFileWrap.isWrapped(Files.readAllBytes(plainDir.resolve("PGPony-test-plain.tpm"))))

        // The wipe destroys the OS-held key first. The file, still on disk, is then a missing key,
        // in the same TPM that made it.
        wrap.destroyKey()
        val after = LinuxTpm(dir, chip::open).also { it.wrap = KeyFileWrap(os) }
        assertFailsWith<PlatformKeyException.KeyMissing> { after.open("PGPony-test-sign", PlatformKeyUse.SIGN) }
        assertFailsWith<PlatformKeyException.KeyMissing> { LinuxTpm(dir, chip::open).open("PGPony-test-sign", PlatformKeyUse.SIGN) }
        after.delete("PGPony-test-sign")
        assertFalse(after.exists("PGPony-test-sign"))
    }

    @Test
    fun aBusyTpmIsAskedAgainAndARefusalIsReported() {
        val chip = SoftwareTpm()
        val tpm = LinuxTpm(tempDir(), chip::open)
        chip.retryOnce = true
        val key = tpm.generate("PGPony-test-sign", PlatformKeyUse.SIGN)
        assertEquals(Tpm2.CC_CREATE_PRIMARY, chip.commands[1], "the command the TPM was busy for was sent again")

        chip.failNextSignWith = 0x9A2   // TPM_RC_BAD_AUTH, session 1
        assertFailsWith<PlatformKeyException.NotAuthorized> { key.sign(ByteArray(32)) }
        assertEquals(0, chip.loadedCount, "flushed after the failure too")

        chip.failNextSignWith = 0x101   // TPM_RC_FAILURE
        val e = assertFailsWith<PlatformKeyException> { key.sign(ByteArray(32)) }
        assertTrue(e.message!!.contains("0x101"), e.message)

        assertFailsWith<PlatformKeyException.Unavailable> {
            LinuxTpm(tempDir()) { throw java.io.IOException("no such device") }.generate("PGPony-test-x", PlatformKeyUse.SIGN)
        }
    }

    @Test
    fun theStoreWorksOverTheLinuxBinding() {
        val chip = SoftwareTpm()
        val dir = tempDir()
        val tpm = LinuxTpm(dir.resolve("platform"), chip::open)
        val provider = object : PlatformKeyProvider {
            override val id = "linux-tpm"
            override val chipName = "TPM"
            override fun isAvailable() = true
            override fun generate(name: String, use: PlatformKeyUse) = tpm.generate(name, use)
            override fun open(name: String, use: PlatformKeyUse) = tpm.open(name, use)
            override fun delete(name: String) = tpm.delete(name)
        }
        val store = PlatformKeyStore(dir.resolve(PlatformKeyStore.FILE_NAME), provider)
        val generated = store.generate("Store on Linux <linux@pgpony.app>", null)
        val ring = PGPPublicKeyRing(generated.publicKey, BcKeyFingerprintCalculator())
        val data = "store, then TPM\n".toByteArray()
        val gen = PonySigGen(PlatformPGPContentSignerBuilder(store.signingKey(generated.record.fingerprint), ring.publicKey), ring.publicKey)
        gen.init(PGPSignature.BINARY_DOCUMENT, platformStubPrivateKey(ring.publicKey))
        gen.update(data)
        val signature = gen.generate()
        signature.init(BcPGPContentVerifierBuilderProvider(), ring.publicKey)
        signature.update(data)
        assertTrue(signature.verify())

        assertEquals(2, Files.list(dir.resolve("platform")).use { it.count() }.toInt())
        store.delete(generated.record.fingerprint)
        assertEquals(0, Files.list(dir.resolve("platform")).use { it.count() }.toInt(), "both key files are gone")
    }

    // ── A real TPM ──

    @Test
    fun aKeyMadeInARealTpmBuildsACertificateSignsAndDecrypts() {
        assumeTrue("makes keys in the TPM: run with -DrunTpm=true", System.getProperty("runTpm") == "true")
        assumeTrue("Linux only", LinuxTpmProvider.isSupported())
        assertTrue(LinuxTpmProvider.isAvailable(), "/dev/tpmrm0 is there and this user may use it (the tss group)")

        val dir = tempDir()
        val tpm = LinuxTpm(dir)
        try {
            val signKey = tpm.generate("PGPony-test-sign", PlatformKeyUse.SIGN)
            val agreeKey = tpm.generate("PGPony-test-ecdh", PlatformKeyUse.AGREE)
            assertFalse(signKey.publicPoint.contentEquals(agreeKey.publicPoint))

            val creation = System.currentTimeMillis() / 1000
            val userId = "TPM Test <tpm@pgpony.app>"
            val primaryBody = P256KeyPackets.buildEcdsaPublicKeyBody(creation, signKey.publicPoint)
            val subkeyBody = P256KeyPackets.buildEcdhPublicKeyBody(creation, agreeKey.publicPoint)
            val ring = PGPPublicKeyRing(
                P256KeyPackets.assembleTransferableKey(creation, userId, null, primaryBody, subkeyBody, signKey::sign),
                BcKeyFingerprintCalculator()
            )
            val primary = ring.publicKey
            val subkey = ring.publicKeys.asSequence().first { !it.isMasterKey }
            assertContentEquals(CardKeyPacketBuilder.fingerprint(primaryBody), primary.fingerprint)
            val cert = primary.getSignaturesForID(userId).next()
            cert.init(BcPGPContentVerifierBuilderProvider(), primary)
            assertTrue(cert.verifyCertification(userId, primary), "the certification made in the TPM verifies")
            val bind = subkey.signatures.asSequence().first()
            bind.init(BcPGPContentVerifierBuilderProvider(), primary)
            assertTrue(bind.verifyCertification(primary, subkey), "the subkey binding made in the TPM verifies")

            val data = "signed in the TPM\n".toByteArray()
            val gen = PonySigGen(PlatformPGPContentSignerBuilder(signKey, primary), primary)
            gen.init(PGPSignature.BINARY_DOCUMENT, platformStubPrivateKey(primary))
            gen.update(data)
            val signature = gen.generate()
            signature.init(BcPGPContentVerifierBuilderProvider(), primary)
            signature.update(data)
            assertTrue(signature.verify(), "the document signature verifies")

            val message = platformTestEncryptTo(subkey, data)
            assertContentEquals(data, platformTestDecryptWith(agreeKey, subkey, message))
            // Opened again from its file: the storage key came out the same, so the blobs still load.
            val reopened = LinuxTpm(dir).open("PGPony-test-ecdh", PlatformKeyUse.AGREE)
            assertContentEquals(data, platformTestDecryptWith(reopened, subkey, message))
        } finally {
            tpm.delete("PGPony-test-sign")
            tpm.delete("PGPony-test-ecdh")
        }
    }
}
