// PlatformKeyStore.kt
// PGPony Desktop 4.0.0 (plan section 1, stage 3): which OpenPGP keys live in this computer's
// chip, and the chip keys behind each.
//
// A platform key has nothing in the key files but its public certificate. The secret half is
// two keys in the chip (one signs, one does key agreement), found by name. This store is the
// record that ties an OpenPGP fingerprint to those two names, kept as platform-keys.json beside
// the key files. The record holds no secret: copied to another computer it names keys that are
// not there.
//
// The chip itself is behind PlatformKeyProvider, one per OS, so the tests run the store against
// software keys and the OS bindings stay thin.

package com.pgpony.desktop

import com.pgpony.android.crypto.card.CardKeyPacketBuilder
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID

/** Makes, opens and deletes chip keys on one OS. */
interface PlatformKeyProvider {

    /** Recorded with each key, so a record made by another provider is never opened here. */
    val id: String

    /** What the chip is called on this OS ("TPM", "Secure Enclave"). A product name, never translated. */
    val chipName: String

    /** True when this computer's chip answers. */
    fun isAvailable(): Boolean

    /** A new key under [name]. Fails when the name is taken. */
    fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey

    /** The key under [name]. PlatformKeyException.KeyMissing when the chip has none. */
    fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey

    /** Deletes the key under [name]. A name with no key is not an error. */
    fun delete(name: String)
}

/** The Windows TPM, through CNG (WindowsTpmKey.kt). */
object WindowsTpmProvider : PlatformKeyProvider {
    override val id = "windows-tpm"
    override val chipName = "TPM"
    override fun isAvailable(): Boolean = WindowsTpm.isAvailable()
    override fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey = WindowsTpm.generate(name, use)
    override fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey = WindowsTpm.open(name, use)
    override fun delete(name: String) = WindowsTpm.delete(name)
}

object PlatformKeyProviders {
    /** The provider for the OS this runs on, or null where no binding exists yet. */
    fun current(): PlatformKeyProvider? = when {
        WindowsTpm.isSupported() -> WindowsTpmProvider
        LinuxTpmProvider.isSupported() -> LinuxTpmProvider
        MacEnclave.isSupported() -> MacEnclaveProvider
        else -> null
    }
}

/** One OpenPGP key held by the chip. [fingerprint] is the primary's, uppercase hex. */
@Serializable
data class PlatformKeyRecord(
    val fingerprint: String,
    val provider: String,
    val signName: String,
    val agreeName: String,
    val createdAt: Long
)

@Serializable
private data class PlatformKeyFile(val version: Int = 1, val keys: List<PlatformKeyRecord> = emptyList())

class PlatformKeyStore(private val file: Path, private val provider: PlatformKeyProvider?) {

    /** A key just made: its record, and the transferable public key (binary) to import. */
    class Generated(val record: PlatformKeyRecord, val publicKey: ByteArray)

    private val lock = Any()

    /** True when this computer can make and use platform keys. */
    fun isAvailable(): Boolean = provider?.isAvailable() == true

    /** The chip's name on this OS, or null where there is no binding. */
    val chipName: String? get() = provider?.chipName

    fun records(): List<PlatformKeyRecord> = synchronized(lock) { load().keys }

    fun record(fingerprint: String): PlatformKeyRecord? =
        records().firstOrNull { it.fingerprint.equals(fingerprint, ignoreCase = true) }

    /**
     * Makes a new OpenPGP key in the chip: two chip keys, then the certificate, whose
     * self-signatures the chip makes. Nothing is left behind when any step fails: chip keys made
     * so far are deleted and no record is written.
     */
    fun generate(
        userId: String,
        expirationSeconds: Long?,
        nowSeconds: Long = System.currentTimeMillis() / 1000
    ): Generated = synchronized(lock) {
        val chip = provider ?: throw PlatformKeyException.Unavailable("keys in this computer's chip are not supported on this system")
        require(userId.isNotBlank()) { "a key needs a User ID" }
        val id = UUID.randomUUID().toString()
        val signName = "$NAME_PREFIX$id-sign"
        val agreeName = "$NAME_PREFIX$id-ecdh"
        val made = ArrayList<String>(2)
        try {
            val signKey = chip.generate(signName, PlatformKeyUse.SIGN)
            made += signName
            val agreeKey = chip.generate(agreeName, PlatformKeyUse.AGREE)
            made += agreeName
            val primaryBody = P256KeyPackets.buildEcdsaPublicKeyBody(nowSeconds, signKey.publicPoint)
            val subkeyBody = P256KeyPackets.buildEcdhPublicKeyBody(nowSeconds, agreeKey.publicPoint)
            val binary = P256KeyPackets.assembleTransferableKey(nowSeconds, userId, expirationSeconds, primaryBody, subkeyBody, signKey::sign)
            val record = PlatformKeyRecord(
                fingerprint = hex(CardKeyPacketBuilder.fingerprint(primaryBody)),
                provider = chip.id,
                signName = signName,
                agreeName = agreeName,
                createdAt = nowSeconds
            )
            save(load().keys + record)
            Generated(record, binary)
        } catch (e: Throwable) {
            made.forEach { name -> runCatching { chip.delete(name) } }
            throw e
        }
    }

    /** The chip key that signs for [fingerprint]. */
    fun signingKey(fingerprint: String): PlatformPrivateKey = open(fingerprint, PlatformKeyUse.SIGN)

    /** The chip key that does key agreement for [fingerprint]. */
    fun agreementKey(fingerprint: String): PlatformPrivateKey = open(fingerprint, PlatformKeyUse.AGREE)

    private fun open(fingerprint: String, use: PlatformKeyUse): PlatformPrivateKey {
        val record = record(fingerprint)
            ?: throw PlatformKeyException.KeyMissing("no key for this certificate is recorded on this computer")
        val chip = provider?.takeIf { it.id == record.provider }
            ?: throw PlatformKeyException.Unavailable("this key was made in another kind of chip (${record.provider})")
        return chip.open(if (use == PlatformKeyUse.SIGN) record.signName else record.agreeName, use)
    }

    /**
     * Deletes [fingerprint]'s chip keys, then its record. The record goes even when the chip
     * could not be reached, since a record is no use without it. True when a record was removed.
     */
    fun delete(fingerprint: String): Boolean = synchronized(lock) {
        val all = load().keys
        val record = all.firstOrNull { it.fingerprint.equals(fingerprint, ignoreCase = true) } ?: return@synchronized false
        deleteChipKeys(record)
        save(all - record)
        true
    }

    /** Deletes every platform key and the record file. For Clear All Data and the duress wipe. */
    fun deleteAll() = synchronized(lock) {
        load().keys.forEach { deleteChipKeys(it) }
        runCatching { Files.deleteIfExists(file) }
        Unit
    }

    private fun deleteChipKeys(record: PlatformKeyRecord) {
        val chip = provider?.takeIf { it.id == record.provider } ?: return
        runCatching { chip.delete(record.signName) }
        runCatching { chip.delete(record.agreeName) }
    }

    private fun load(): PlatformKeyFile {
        if (!Files.exists(file)) return PlatformKeyFile()
        return try {
            JSON.decodeFromString(PlatformKeyFile.serializer(), String(Files.readAllBytes(file), Charsets.UTF_8))
        } catch (e: Exception) {
            // A damaged file is not read as "no keys": that would let generate() overwrite the
            // only record of chip keys that still exist.
            throw PlatformKeyException("the record of this computer's keys could not be read (${file.fileName})", e)
        }
    }

    private fun save(keys: List<PlatformKeyRecord>) {
        val text = JSON.encodeToString(PlatformKeyFile.serializer(), PlatformKeyFile(keys = keys))
        OwnerOnlyPaths.writeAtomically(file, text.toByteArray(Charsets.UTF_8))
    }

    companion object {
        const val FILE_NAME = "platform-keys.json"
        const val NAME_PREFIX = "PGPony-"

        private val JSON = Json { prettyPrint = true; ignoreUnknownKeys = true }

        /**
         * A system property that shows "Generate in this computer's chip" (`-Dpgpony.platformKeys=true`).
         * Off in every build of 4.0.0: a chip key can be made and listed, but nothing signs or decrypts
         * with one yet (the signer and the decryptor in PlatformPgp.kt are not wired into the engine),
         * so a release must not offer to make a key nobody can use (plan section 1, Dec 28).
         */
        const val OFFER_SWITCH = "pgpony.platformKeys"

        /** True when this copy may offer to generate a key in the chip. See [OFFER_SWITCH]. */
        fun generateOffered(): Boolean = System.getProperty(OFFER_SWITCH) == "true"

        /**
         * The store beside the key files, on this OS's chip. A portable copy gets no chip: it
         * moves between computers, and a key in one computer's chip would be missing on the
         * next. A `--data-dir` on a drive is a portable copy too.
         */
        fun default(): PlatformKeyStore = PlatformKeyStore(
            Config.dataDir.resolve(FILE_NAME),
            if (PortableMode.dataDir != null) null else PlatformKeyProviders.current()
        )

        private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02X".format(it.toInt() and 0xFF) }
    }
}
