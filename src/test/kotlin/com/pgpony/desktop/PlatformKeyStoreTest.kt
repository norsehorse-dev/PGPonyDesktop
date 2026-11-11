// PlatformKeyStoreTest.kt
// PGPony Desktop 4.0.0 (plan section 1, stage 3): the record of which OpenPGP keys live in this
// computer's chip. A provider of software keys stands in for the chip.

package com.pgpony.desktop

import com.pgpony.android.crypto.PonySigGen
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A chip made of software keys, by name. [failOn] makes generate fail for one use. */
internal class FakeChip(override val id: String = "fake", var failOn: PlatformKeyUse? = null) : PlatformKeyProvider {
    override val chipName = "TPM"
    val keys = HashMap<String, Pair<PlatformKeyUse, SoftwareP256Key>>()

    override fun isAvailable(): Boolean = true

    override fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey {
        if (use == failOn) throw PlatformKeyException("the chip refused")
        if (name in keys) throw PlatformKeyException("a key with this name is already there")
        return SoftwareP256Key().also { keys[name] = use to it }
    }

    override fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey {
        val (madeFor, key) = keys[name] ?: throw PlatformKeyException.KeyMissing("no key named $name")
        if (madeFor != use) throw PlatformKeyException("wrong kind of key")
        return key
    }

    override fun delete(name: String) {
        keys.remove(name)
    }
}

/**
 * The keyring half: a generated key becomes a keyring row, and a purge, Clear All Data and the
 * duress wipe (which all end in DesktopKeyEdits) delete the chip keys with it.
 */
class PlatformKeyKeyringTest {

    private class Keyring(val db: com.pgpony.android.data.PGPDatabase, val repo: DesktopKeyRepository, val edits: DesktopKeyEdits, val chip: FakeChip)

    private fun temp(chip: FakeChip = FakeChip()): Keyring {
        val dir = Files.createTempDirectory("pgpony-platform-keyring-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(
            db, KeyMaterialStore(dir.resolve("keys")),
            platformKeys = PlatformKeyStore(dir.resolve(PlatformKeyStore.FILE_NAME), chip)
        )
        return Keyring(db, repo, DesktopKeyEdits(repo), chip)
    }

    @Test
    fun aGeneratedKeyIsAKeyringRowThatTheRepositoryKnowsAsAPlatformKey() = kotlinx.coroutines.runBlocking {
        val k = temp()
        val entity = k.repo.generatePlatformKey("Keyring Test <keyring@pgpony.app>", expirationSeconds = null)
        assertEquals(1, k.repo.allKeys().size)
        assertEquals("Keyring Test <keyring@pgpony.app>", entity.userID)
        assertFalse(entity.isKeyPair, "no secret is in the key files")
        assertFalse(entity.isCardBacked, "and it is not a card")
        assertTrue(k.repo.isPlatformKey(entity.fingerprint))
        assertTrue(k.repo.isPlatformKey(entity.fingerprint.lowercase()))
        assertEquals(setOf(entity.fingerprint.uppercase()), k.repo.platformFingerprints())
        assertNull(k.repo.exportArmoredPrivateKey(entity.fingerprint), "nothing secret to export")
        assertNotNull(k.repo.loadPublicKeyRing(entity.fingerprint), "the certificate is stored")
        assertEquals(2, k.chip.keys.size)
        k.db.close()
    }

    @Test
    fun recentlyDeletedKeepsTheChipKeysAndAPurgeDeletesThem() = kotlinx.coroutines.runBlocking {
        val k = temp()
        val entity = k.repo.generatePlatformKey("Purge Test <purge@pgpony.app>", null)
        k.edits.softDelete(entity.fingerprint)
        assertEquals(2, k.chip.keys.size, "a key in Recently Deleted can still be restored")
        assertTrue(k.repo.isPlatformKey(entity.fingerprint))

        k.edits.emptyBin()
        assertTrue(k.chip.keys.isEmpty(), "purged from the chip with the row")
        assertFalse(k.repo.isPlatformKey(entity.fingerprint))
        k.db.close()
    }

    @Test
    fun clearAllDataEmptiesTheChip() = kotlinx.coroutines.runBlocking {
        val k = temp()
        k.repo.generatePlatformKey("One <one@pgpony.app>", null)
        k.repo.generatePlatformKey("Two <two@pgpony.app>", null)
        assertEquals(4, k.chip.keys.size)
        k.edits.purgeEverything()
        assertTrue(k.chip.keys.isEmpty())
        assertTrue(k.repo.platformFingerprints().isEmpty())
        assertEquals(0, k.repo.allKeys().size)
        k.db.close()
    }

    @Test
    fun aRepositoryWithNoChipOffersNothing() = kotlinx.coroutines.runBlocking {
        val dir = Files.createTempDirectory("pgpony-platform-none-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        assertFalse(repo.isPlatformKey("00"))
        assertTrue(repo.platformFingerprints().isEmpty())
        assertFailsWith<PlatformKeyException.Unavailable> { repo.generatePlatformKey("None <none@pgpony.app>", null) }
        db.close()
    }
}

class PlatformKeyStoreTest {

    private val userId = "Store Test <store@pgpony.app>"

    private fun tempFile(): Path = Files.createTempDirectory("pgpony-platform-test").resolve(PlatformKeyStore.FILE_NAME)

    private fun ringOf(generated: PlatformKeyStore.Generated) = PGPPublicKeyRing(generated.publicKey, BcKeyFingerprintCalculator())

    @Test
    fun aGeneratedKeyHasACertificateARecordAndTwoChipKeys() {
        val chip = FakeChip()
        val file = tempFile()
        val store = PlatformKeyStore(file, chip)
        assertTrue(store.isAvailable())
        assertTrue(store.records().isEmpty())

        val generated = store.generate(userId, expirationSeconds = null, nowSeconds = 1_700_000_000L)
        val ring = ringOf(generated)
        val primary = ring.publicKey
        val subkey = ring.publicKeys.asSequence().first { !it.isMasterKey }

        assertEquals(primary.fingerprint.joinToString("") { "%02X".format(it.toInt() and 0xFF) }, generated.record.fingerprint)
        assertEquals("fake", generated.record.provider)
        assertEquals(1_700_000_000L, generated.record.createdAt)
        assertEquals(setOf(generated.record.signName, generated.record.agreeName), chip.keys.keys)
        assertTrue(generated.record.signName.startsWith(PlatformKeyStore.NAME_PREFIX))

        val cert = primary.getSignaturesForID(userId).next()
        cert.init(BcPGPContentVerifierBuilderProvider(), primary)
        assertTrue(cert.verifyCertification(userId, primary))

        // A second store on the same file finds the key: the record is on disk, not in memory.
        val reopened = PlatformKeyStore(file, chip)
        assertEquals(listOf(generated.record), reopened.records())
        assertNotNull(reopened.record(generated.record.fingerprint.lowercase()), "found whatever the case")

        // The chip keys the record names sign and decrypt for this certificate.
        val data = "through the store\n".toByteArray()
        val gen = PonySigGen(PlatformPGPContentSignerBuilder(reopened.signingKey(generated.record.fingerprint), primary), primary)
        gen.init(PGPSignature.BINARY_DOCUMENT, platformStubPrivateKey(primary))
        gen.update(data)
        val signature = gen.generate()
        signature.init(BcPGPContentVerifierBuilderProvider(), primary)
        signature.update(data)
        assertTrue(signature.verify())
        val message = platformTestEncryptTo(subkey, data)
        assertContentEquals(data, platformTestDecryptWith(reopened.agreementKey(generated.record.fingerprint), subkey, message))
    }

    @Test
    fun aFailedGenerateLeavesNothingBehind() {
        val chip = FakeChip(failOn = PlatformKeyUse.AGREE)
        val file = tempFile()
        val store = PlatformKeyStore(file, chip)
        assertFailsWith<PlatformKeyException> { store.generate(userId, null) }
        assertTrue(chip.keys.isEmpty(), "the signing key made before the failure was deleted again")
        assertTrue(store.records().isEmpty())
        assertFalse(Files.exists(file), "no record file was written")
    }

    @Test
    fun deletingAKeyRemovesItsChipKeysAndItsRecordOnly() {
        val chip = FakeChip()
        val store = PlatformKeyStore(tempFile(), chip)
        val first = store.generate("First <first@pgpony.app>", null).record
        val second = store.generate("Second <second@pgpony.app>", null).record
        assertEquals(4, chip.keys.size)

        assertTrue(store.delete(first.fingerprint))
        assertEquals(setOf(second.signName, second.agreeName), chip.keys.keys)
        assertEquals(listOf(second), store.records())
        assertFalse(store.delete(first.fingerprint), "already gone")
        assertFailsWith<PlatformKeyException.KeyMissing> { store.signingKey(first.fingerprint) }
    }

    @Test
    fun deleteAllEmptiesTheChipAndRemovesTheFile() {
        val chip = FakeChip()
        val file = tempFile()
        val store = PlatformKeyStore(file, chip)
        store.generate(userId, null)
        store.generate("Other <other@pgpony.app>", null)
        store.deleteAll()
        assertTrue(chip.keys.isEmpty())
        assertFalse(Files.exists(file))
        assertTrue(store.records().isEmpty())
    }

    @Test
    fun aRecordFromAnotherKindOfChipIsNotOpenedOrDeletedHere() {
        val file = tempFile()
        val other = FakeChip(id = "other-chip")
        val record = PlatformKeyStore(file, other).generate(userId, null).record

        // The data folder moved to a computer with a different chip (or to another OS).
        val here = FakeChip(id = "fake")
        val store = PlatformKeyStore(file, here)
        assertFailsWith<PlatformKeyException.Unavailable> { store.signingKey(record.fingerprint) }
        assertTrue(store.delete(record.fingerprint), "the record goes")
        assertEquals(2, other.keys.size, "the other chip's keys were not touched")
        assertNull(store.record(record.fingerprint))
    }

    @Test
    fun withNoChipNothingIsOfferedAndADamagedFileIsNotReadAsEmpty() {
        val file = tempFile()
        val none = PlatformKeyStore(file, null)
        assertFalse(none.isAvailable())
        assertFailsWith<PlatformKeyException.Unavailable> { none.generate(userId, null) }

        Files.write(file, "{ not json".toByteArray())
        val store = PlatformKeyStore(file, FakeChip())
        assertFailsWith<PlatformKeyException> { store.records() }
        assertFailsWith<PlatformKeyException> { store.generate(userId, null) }
        assertEquals("{ not json", String(Files.readAllBytes(file)), "the damaged file is left as it was")
    }
}
