// DesktopKeyRepository.kt
// PGPony Desktop — D2a keyring repository: the desktop twin of the Android KeyRepository's
// import/list/export/delete core, built on the SAME vendored DAO + entities + crypto engine.
// The resolution names deliberately mirror Android's ImportResolution so screens and future
// vendored callers speak one vocabulary. Not yet ported from Android: card pairing
// (PAIRED_WITH_CARD, D7), merge of newer public material (MERGED_NEW_MATERIAL, D2b with the
// dedup service), generate/trust/notes/revocation/expiration (D2b/D2c).
//
// D11b/D11c — localization. Every string here that can reach a human is a key: the
// ImportReport summary and the IllegalStateException / UnsupportedKey messages, which the
// screens surface verbatim through Throwable.message. Two strings stay English on purpose —
// the "<manufacturer> hardware key" label and the "Serial <hex>" e-mail placeholder — because
// they are PERSISTED into PGPKeyEntity, travel inside backups, and cross the phone/desktop
// restore boundary; Android's KeyRepository leaves them English for exactly the same reason,
// and localizing them here would make one restored keyring read differently depending on
// which machine imported the card. The summary clauses are all <plurals> because es/fr/pt-BR
// need number agreement with the implied feminine noun (clave / cle / chave), and each
// continuation clause carries its own leading separator so ja can use a full-width comma.

package com.pgpony.desktop

import com.pgpony.android.crypto.CertificateBindings
import com.pgpony.android.crypto.CertificateMerge
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.KeyExpirationService
import com.pgpony.android.crypto.PGPCryptoService
import com.pgpony.android.crypto.RevocationError
import com.pgpony.android.crypto.RevocationService
import com.pgpony.android.crypto.SecretKeyCheck
import com.pgpony.android.crypto.SecretKeyUnlock
import com.pgpony.android.crypto.SubkeyCapability
import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositePrimaryKeyGen
import com.pgpony.android.crypto.pqc.CompositeSigPacket
import com.pgpony.android.crypto.pqc.CompositeSignSuite
import com.pgpony.android.crypto.pqc.V4Algo35Recipient
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.PGPKeyEntity
import com.pgpony.android.data.RemovedUserIdStore
import com.pgpony.android.data.RevocationReason
import com.pgpony.android.data.TrustLevel
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID

/** Mirrors the Android ImportResolution vocabulary (card pairing arrives D7). */
/** 3.0.0: a selected recipient gave no key to encrypt to. The operation stops; nothing is
 *  encrypted to the others (Android 4.6.1, #67). The message names every such key. */
class RecipientLoadException(val keys: List<String>) :
    Exception(tr("d_err_recipient_unusable", keys.joinToString(", ")))

/**
 * 3.0.0: [NEEDS_PASSPHRASE] is a protected secret key for a contact already in the keyring. It is
 * not added until its passphrase proves it (DesktopKeyRepository.pendingSecrets).
 */
enum class ImportResolution { INSERTED, UPGRADED_TO_KEY_PAIR, MERGED_NEW_MATERIAL, ALREADY_IN_KEYRING, FAILED, NEEDS_PASSPHRASE }

/**
 * 3.0.0: a secret key offered for a contact the keyring already holds as a public key, waiting for
 * its passphrase. [block] is the key as offered (still protected by its own passphrase).
 */
data class PendingSecret(val fingerprint: String, val label: String, val block: String)

/**
 * 4.0.0 (Android 4.7.0 item 47, KeyRepoError.SecretsNotReplaced): "Use the secret keys from this
 * file" was chosen, and the file's secret keys did not all unlock with the passphrase given, or
 * did not prove to be this key's. Nothing was imported and the stored secret keys were kept.
 */
class SecretsNotReplaced(val fingerprint: String, val match: SecretKeyCheck.SecretMatch) :
    Exception("the secret keys in the file were not used for ${fingerprint.takeLast(8).uppercase()}: $match") {
    /** The text for the user (Android's two strings). */
    fun userMessage(): String {
        val short = fingerprint.takeLast(8).uppercase()
        return when (match) {
            SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE, SecretKeyCheck.SecretMatch.WRONG_PASSPHRASE ->
                tr("err_replace_secrets_passphrase", short)
            else -> tr("err_replace_secrets_unproven", short)
        }
    }
}

/** What [DesktopKeyRepository.importReplacingSecrets] did: the import's answer and how many stored secret keys the file's replaced. */
data class SecretsReplaced(val resolution: ImportResolution, val replaced: Int)

data class ImportReport(
    val inserted: Int,
    val upgraded: Int,
    val already: Int,
    val failed: Int,
    val merged: Int = 0,
    /** Secret keys for held contacts that wait for their passphrase (see [PendingSecret]). */
    val pending: List<PendingSecret> = emptyList(),
    /** Contacts whose offered secret key did not prove to be theirs; nothing was added for them. */
    val refused: List<String> = emptyList()
) {
    val total: Int get() = inserted + upgraded + already + failed + merged + pending.size
    fun summary(): String {
        val clauses = StringBuilder(trQuantity("d_import_summary_added", inserted))
        if (upgraded > 0) clauses.append(trQuantity("d_import_summary_upgraded", upgraded))
        if (merged > 0) clauses.append(trQuantity("d_import_summary_merged", merged))
        if (already > 0) clauses.append(trQuantity("d_import_summary_already", already))
        if (failed > 0) clauses.append(trQuantity("d_import_summary_failed", failed))
        if (pending.isNotEmpty()) {
            clauses.append(tr("d_import_summary_needs_passphrase", pending.joinToString(tr("d_list_separator")) { it.label }))
        }
        if (refused.isNotEmpty()) {
            clauses.append(tr("d_import_summary_secret_refused", refused.joinToString(tr("d_list_separator"))))
        }
        return trQuantity("d_import_summary_blocks", total, clauses.toString())
    }
}

class DesktopKeyRepository(
    internal val db: PGPDatabase,
    internal val materials: KeyMaterialStore,
    private val crypto: PGPCryptoService = PGPCryptoService.shared,
    private val revocation: RevocationService = RevocationService.shared,
    private val keyExpiration: KeyExpirationService = KeyExpirationService.shared,
    /** 4.0.0 (plan section 1): the keys held by this computer's chip. Null where there are none. */
    internal val platformKeys: PlatformKeyStore? = null
) {
    private val dao get() = db.keyDao()

    // ── 4.0.0 (plan section 1): keys in this computer's chip ────────────

    /**
     * True when [fingerprint]'s secret is held by this computer's chip. The keyring row of such a
     * key is a plain public key (the vendored entity has no field for it), so desktop's own
     * screens ask here to treat it as one of the user's keys.
     */
    fun isPlatformKey(fingerprint: String): Boolean =
        runCatching { platformKeys?.record(fingerprint) != null }.getOrDefault(false)

    /** The fingerprints (uppercase hex) of every key held by this computer's chip. */
    fun platformFingerprints(): Set<String> =
        runCatching { platformKeys?.records()?.map { it.fingerprint.uppercase() }?.toSet() }.getOrNull() ?: emptySet()

    /**
     * Make a key in this computer's chip and add its certificate to the keyring. The certificate
     * goes through the normal import, as a key generated on a card does. When the import fails,
     * the chip keys just made are deleted again, so nothing is left that the keyring cannot see.
     */
    suspend fun generatePlatformKey(userId: String, expirationSeconds: Long?): PGPKeyEntity {
        val store = platformKeys
            ?: throw PlatformKeyException.Unavailable("keys in this computer's chip are not supported on this system")
        val generated = store.generate(userId, expirationSeconds)
        try {
            val ring = crypto.importKeyData(generated.publicKey).publicKeyRing
                ?: throw IllegalStateException(tr("d_repo_err_no_public_ring"))
            importArmoredKeyDetailed(crypto.exportArmoredPublicKey(ring))
            return byFingerprint(generated.record.fingerprint)
                ?: throw IllegalStateException(tr("d_repo_err_card_row_missing"))
        } catch (e: Throwable) {
            runCatching { store.delete(generated.record.fingerprint) }
            throw e
        }
    }

    // ── Generate (D2b — the Android KeyRepository.generateKey port) ─────

    /**
     * Same sequence as Android: generate → store both material halves → derive expiry from the
     * generated master key → pre-cache a NO_REASON revocation certificate while the passphrase
     * is still in scope (Phase A6 semantics; non-fatal on failure) → insert the entity.
     * All six generatable algorithms are supported, including both PQC composites.
     */
    suspend fun generateKey(
        name: String,
        email: String,
        algorithm: KeyAlgorithm,
        passphrase: String?,
        expirationSeconds: Long? = null
    ): PGPKeyEntity {
        // 3.1.0 (plan 3e.5): a portable copy stores only keys with a passphrase.
        if (materials.requiresProtectedSecrets && passphrase.isNullOrEmpty()) error(tr("d_portable_err_keygen_passphrase"))
        if (algorithm.isCompositeSign) {
            return generateCompositeSigningKey(name, email, algorithm, passphrase, expirationSeconds)
        }
        // 3.0.0 (Android item 14, #56): the v4 Ed25519 + algo-35 interop shape takes the raw path.
        if (algorithm == KeyAlgorithm.MLKEM768_X25519_V4) {
            return generateV4Algo35Key(name, email, passphrase, expirationSeconds)
        }
        val result = crypto.generateKeyPair(name, email, algorithm, passphrase, expirationSeconds)

        materials.storePublic(result.fingerprint, result.armoredPublicKey)
        materials.storeSecret(result.fingerprint, result.armoredPrivateKey)

        val importResult = crypto.importKeyData(result.publicKeyData)
        val masterKey = importResult.publicKeyRing?.publicKey
        val expiresAtMs = masterKey?.let { key ->
            val validSec = key.validSeconds
            if (validSec > 0) (key.creationTime.time + validSec * 1000) else null
        }

        // Android 4.1.0 Phase 12a: parse the BINARY secret ring, not the armor, which is not always
        // the framing BouncyCastle produced (v5 composite rings go through the LibrePGP exporter).
        val preCachedRevocationCert: String? = try {
            runCatching { crypto.importKeyData(result.privateKeyData).secretKeyRing }.getOrNull()?.let { secRing ->
                revocation.generateRevocationCertificate(
                    secretKeyRing = secRing,
                    reason = RevocationReason.NO_REASON,
                    comment = null,
                    passphrase = passphrase
                )
            }
        } catch (_: RevocationError) {
            null
        }

        // 3.0.0 (Android 4.5.0 item 3): the email is optional, so a name-only User ID.
        val uid = PGPKeyEntity.composeUserID(name, email)
        val parsed = PGPKeyEntity.parseUserID(uid)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = result.fingerprint,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = algorithm,
            isKeyPair = true,
            createdAt = System.currentTimeMillis(),
            expiresAt = expiresAtMs,
            armoredPublicKey = result.armoredPublicKey,
            revocationCertificate = preCachedRevocationCert
        )
        dao.insert(entity)
        return entity
    }

    /**
     * Composite ML-DSA signing keygen (P2c; the desktop port of the Android
     * KeyRepository.generateCompositeSigningKey). BouncyCastle cannot build or sign with a
     * composite primary, so the key is assembled, described, and stored via the raw-bytes
     * composite path and kept as ASCII armor at rest like every other desktop key.
     */
    private suspend fun generateCompositeSigningKey(
        name: String,
        email: String,
        algorithm: KeyAlgorithm,
        passphrase: String?,
        expirationSeconds: Long?
    ): PGPKeyEntity {
        val suite = if (algorithm == KeyAlgorithm.MLDSA87_ED448_V6)
            CompositeSignSuite.MLDSA87_ED448 else CompositeSignSuite.MLDSA65_ED25519
        val uid = PGPKeyEntity.composeUserID(name, email)
        var secretRing = CompositePrimaryKeyGen.assemble(uid, suite, expirationSeconds = expirationSeconds)
        if (!passphrase.isNullOrEmpty()) {
            secretRing = CompositeKeyFacade.reprotect(secretRing, null, passphrase.toCharArray())
        }
        val publicRing = CompositeKeyFacade.publicRingOf(secretRing)
        val info = CompositeKeyFacade.parse(secretRing)
        val fingerprintHex = info.fingerprintHex.uppercase()

        val armoredPublic = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", publicRing
        )
        val armoredSecret = CompositeSigPacket.armor(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", secretRing
        )
        materials.storePublic(fingerprintHex, armoredPublic)
        materials.storeSecret(fingerprintHex, armoredSecret)

        val expiresAtMs = info.expirationSeconds?.let { info.creationTimeMillis + it * 1000 }
        val parsed = PGPKeyEntity.parseUserID(uid)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fingerprintHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = algorithm,
            isKeyPair = true,
            createdAt = System.currentTimeMillis(),
            expiresAt = expiresAtMs,
            armoredPublicKey = armoredPublic,
            revocationCertificate = null
        )
        dao.insert(entity)
        return entity
    }

    /**
     * 3.0.0 (Android item 14, #56): a v4 Ed25519 + algo-35 ML-KEM-768+X25519 interop key. The v4
     * base keeps a classical Cv25519 subkey for older senders and advertises SEIPDv2, then the
     * algo-35 subkey is grafted on. BouncyCastle cannot parse that subkey, so the key is stored as
     * raw octets like the composite signing keys.
     */
    private suspend fun generateV4Algo35Key(
        name: String,
        email: String,
        passphrase: String?,
        expirationSeconds: Long?
    ): PGPKeyEntity {
        val uid = PGPKeyEntity.composeUserID(name, email)
        val baseRing = crypto.buildV4InteropBaseSecretRing(uid, passphrase, expirationSeconds = expirationSeconds)
        val rings = com.pgpony.android.crypto.pqc.CompositeKeyGen.addV4Algo35SubkeyRings(
            baseRing, passphrase, expirationSeconds = expirationSeconds
        )
        val fingerprintHex = rings.primaryFingerprintHex.uppercase()
        val armoredPublic = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", rings.publicRaw
        )
        materials.storePublic(fingerprintHex, armoredPublic)
        materials.storeSecret(
            fingerprintHex,
            CompositeSigPacket.armor("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", rings.secretRaw)
        )
        val parsed = PGPKeyEntity.parseUserID(uid)
        val now = System.currentTimeMillis()
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fingerprintHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = KeyAlgorithm.MLKEM768_X25519_V4,
            isKeyPair = true,
            createdAt = now,
            expiresAt = expirationSeconds?.let { now + it * 1000 },
            armoredPublicKey = armoredPublic,
            revocationCertificate = null
        )
        dao.insert(entity)
        return entity
    }

    /**
     * 3.0.0 (Android 4.5.0 item 7, #55): granular keygen. A v6 Ed25519 primary, its default
     * X25519 encryption subkey kept or stripped, then each chosen subkey grafted on. Every shape
     * stays a BouncyCastle ring, so it is stored like any v6 key and labelled V6_ED25519.
     */
    suspend fun generateGranularKey(
        name: String,
        email: String,
        includeDefaultEncryptionSubkey: Boolean,
        subkeys: List<com.pgpony.android.crypto.GranularSubkeySpec>,
        passphrase: String?,
        expirationSeconds: Long? = null
    ): PGPKeyEntity {
        val uid = PGPKeyEntity.composeUserID(name, email)
        val ring = crypto.assembleGranularV6Ring(
            userID = uid,
            includeDefaultEncryptionSubkey = includeDefaultEncryptionSubkey,
            subkeys = subkeys,
            passphrase = passphrase,
            expirationSeconds = expirationSeconds
        )
        val publicRing = PGPPublicKeyRing(ring.publicKeys.asSequence().toList())
        val primary = publicRing.publicKey
        val fpHex = primary.fingerprint.joinToString("") { "%02X".format(it) }
        val armoredPublic = crypto.exportArmoredPublicKey(publicRing)
        materials.storePublic(fpHex, armoredPublic)
        materials.storeSecret(
            fpHex,
            CompositeSigPacket.armor("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", ring.encoded)
        )
        val validSec = primary.validSeconds
        val parsed = PGPKeyEntity.parseUserID(uid)
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = fpHex,
            userID = uid,
            userName = parsed.first,
            userEmail = parsed.second,
            algorithm = KeyAlgorithm.V6_ED25519,
            isKeyPair = true,
            createdAt = System.currentTimeMillis(),
            expiresAt = if (validSec > 0) primary.creationTime.time + validSec * 1000 else null,
            armoredPublicKey = armoredPublic,
            revocationCertificate = runCatching {
                revocation.generateRevocationCertificate(ring, RevocationReason.NO_REASON, null, passphrase)
            }.getOrNull()
        )
        dao.insert(entity)
        return entity
    }

    // ── Query ───────────────────────────────────────────────────────────

    suspend fun allKeys(): List<PGPKeyEntity> = dao.getAllKeys()
    suspend fun count(): Int = dao.count()
    suspend fun byFingerprint(fingerprint: String): PGPKeyEntity? =
        dao.getByFingerprint(fingerprint)
            ?: dao.getByFingerprint(fingerprint.lowercase())
            ?: dao.getByFingerprint(fingerprint.uppercase())   // engine emits uppercase; backup meta lowercases

    /** The newest row in Recently Deleted for [fingerprint], or null. */
    suspend fun binnedByFingerprint(fingerprint: String): PGPKeyEntity? =
        dao.getDeletedKeys().firstOrNull { it.fingerprint.equals(fingerprint, ignoreCase = true) }

    /** A row for [fingerprint] in the keyring or in Recently Deleted. */
    suspend fun byFingerprintAnyState(fingerprint: String): PGPKeyEntity? =
        byFingerprint(fingerprint) ?: binnedByFingerprint(fingerprint)

    /**
     * The row for [fingerprint] an import should build on: the live row, or else a row in Recently
     * Deleted, which is brought back (its trust, notes and settings with it). Key material is
     * stored per fingerprint, so a second row for a binned key would share its files, and purging
     * the binned row later would delete the live key's material.
     */
    private suspend fun rowForImport(fingerprint: String, outcome: UpgradeOutcome): PGPKeyEntity? {
        byFingerprint(fingerprint)?.let { return it }
        if (!reviveBinned(fingerprint)) return null
        outcome.restoredFromBin = true
        return byFingerprint(fingerprint)
    }

    /**
     * Brings the row for [fingerprint] back from Recently Deleted when the keyring has no live
     * one. True when a row was restored. Every path that may insert a row calls this first, so
     * a fingerprint never gets a second row (Android 4.8.0 item 4c).
     */
    private suspend fun reviveBinned(fingerprint: String): Boolean {
        if (byFingerprint(fingerprint) != null) return false
        val binned = binnedByFingerprint(fingerprint) ?: return false
        dao.restoreFromBin(binned.id)
        return true
    }

    // ── Secret keys waiting for their passphrase (KEYSTORE-4) ───────────

    private val pendingFlow = kotlinx.coroutines.flow.MutableStateFlow<List<PendingSecret>>(emptyList())

    /** Secret keys for held contacts that an import could not prove yet; the GUI asks for each. */
    val pendingSecrets: kotlinx.coroutines.flow.StateFlow<List<PendingSecret>> get() = pendingFlow

    private fun addPending(p: PendingSecret) {
        pendingFlow.value = pendingFlow.value.filter { !it.fingerprint.equals(p.fingerprint, true) } + p
    }

    /** Forget a waiting secret key without adding it. */
    fun dismissPendingSecret(fingerprint: String) {
        pendingFlow.value = pendingFlow.value.filter { !it.fingerprint.equals(fingerprint, true) }
    }

    // ── 3.1.0 (plan 3e.5): unprotected secret keys in portable mode ────────
    //
    // Whoever holds the drive holds the keyring, so a portable copy stores a secret key only when
    // it carries a passphrase. An import that brings one without stores the public key, keeps the
    // secret here in memory, and the window asks for a passphrase to protect it with. Skipping
    // leaves the public key only; quitting forgets the secret, since it was never written.

    private val unprotectedFlow = kotlinx.coroutines.flow.MutableStateFlow<List<PendingSecret>>(emptyList())

    /** Secret keys without a passphrase that a portable import held back; the GUI asks for each. */
    val unprotectedSecrets: kotlinx.coroutines.flow.StateFlow<List<PendingSecret>> get() = unprotectedFlow

    /** False in portable mode for a secret block that is not passphrase-protected throughout. */
    private fun mayStoreSecret(block: String): Boolean = !materials.requiresProtectedSecrets || materials.isProtected(block)

    private fun holdUnprotected(fingerprint: String, label: String, block: String) {
        val p = PendingSecret(fingerprint, label, block)
        unprotectedFlow.value = unprotectedFlow.value.filter { !it.fingerprint.equals(fingerprint, true) } + p
    }

    /** Leave a held secret out; the key stays public only. */
    fun dismissUnprotectedSecret(fingerprint: String) {
        unprotectedFlow.value = unprotectedFlow.value.filter { !it.fingerprint.equals(fingerprint, true) }
    }

    /**
     * Protect a held secret with [newPassphrase] and add it to its key. The block is stored, the
     * row becomes a key pair, and the key's passphrase is changed from none to [newPassphrase]
     * through the same path as Key Detail's Change passphrase; if that fails nothing stays behind.
     */
    suspend fun protectHeldSecret(pending: PendingSecret, newPassphrase: String): Boolean {
        require(newPassphrase.isNotEmpty())
        val row = byFingerprint(pending.fingerprint) ?: run { dismissUnprotectedSecret(pending.fingerprint); return false }
        return try {
            materials.storeSecretUnchecked(row.fingerprint, pending.block)
            dao.update(row.copy(isKeyPair = true))
            DesktopKeyEdits(this).changePassphrase(row.fingerprint, "", newPassphrase)
            check(materials.isProtected(materials.loadSecret(row.fingerprint).orEmpty()))
            dismissUnprotectedSecret(pending.fingerprint)
            true
        } catch (t: Throwable) {
            runCatching { materials.deleteSecret(row.fingerprint) }
            runCatching { dao.update(row.copy(isKeyPair = false)) }
            false
        }
    }

    /**
     * Add a waiting secret key with its [passphrase]. The key is added only when the secret
     * unlocks with it and proves to belong to the stored contact (SecretKeyCheck); the result
     * says what happened. On OK, or on any answer other than a wrong passphrase, the key stops
     * waiting.
     */
    suspend fun completeSecretUpgrade(pending: PendingSecret, passphrase: CharArray): SecretKeyCheck.SecretMatch {
        val existing = byFingerprint(pending.fingerprint)
        if (existing == null || existing.isKeyPair) {
            dismissPendingSecret(pending.fingerprint)
            return if (existing?.isKeyPair == true) SecretKeyCheck.SecretMatch.OK else SecretKeyCheck.SecretMatch.PUBLIC_MISMATCH
        }
        val outcome = UpgradeOutcome()
        val resolution = runCatching { importDetailed(pending.block, passphrase, emptySet(), outcome) }
            .getOrElse { ImportResolution.FAILED }
        val match = outcome.match
            ?: if (resolution == ImportResolution.UPGRADED_TO_KEY_PAIR) SecretKeyCheck.SecretMatch.OK
            else SecretKeyCheck.SecretMatch.UNREADABLE
        if (match != SecretKeyCheck.SecretMatch.WRONG_PASSPHRASE) dismissPendingSecret(pending.fingerprint)
        return match
    }

    /**
     * Whether [secretBytes] really is the secret of the stored contact [existing]
     * (SecretKeyCheck.checkSecretForPublic against the stored certificate).
     */
    private suspend fun proveSecret(existing: PGPKeyEntity, secretBytes: ByteArray, passphrase: CharArray?): SecretKeyCheck.SecretMatch {
        val stored = rawPublicBytes(existing.fingerprint) ?: return SecretKeyCheck.SecretMatch.UNREADABLE
        return runCatching { SecretKeyCheck.checkSecretForPublic(secretBytes, stored, passphrase) }
            .getOrDefault(SecretKeyCheck.SecretMatch.UNREADABLE)
    }

    /** Label for messages about [e]: its User ID, else its short fingerprint. */
    private fun labelOf(e: PGPKeyEntity): String = e.userID.ifBlank { e.shortFingerprint }

    // ── Import ──────────────────────────────────────────────────────────

    /**
     * [insertedInSession]: for an import that spans several calls (a public export followed by
     * the secret of the same keys). Every key a call inserts is added to it, and a secret key for
     * a key in it upgrades without proof, as within one call; see [importArmoredKeyDetailed].
     */
    suspend fun importArmoredText(text: String, insertedInSession: MutableSet<String>? = null): ImportReport =
        importBlocks(splitArmoredBlocks(normalizeArmor(text)).flatMap { splitKeys(it) }, insertedInSession)

    suspend fun importBytes(input: ByteArray, insertedInSession: MutableSet<String>? = null): ImportReport {
        // #13: armor saved by a Windows app (CR CR LF line endings, a leading BOM) is
        // normalized before any parser sees it; binary input passes through untouched.
        val data = normalizeArmorBytes(input)
        // 3.0.0: a BINARY composite ML-DSA or v4 algo-35 key cannot go through BouncyCastle's
        // explode; armor it as-is and take the raw-octet import path.
        val looksArmored = data.take(64).toByteArray().toString(Charsets.ISO_8859_1).contains("-----BEGIN PGP")
        if (!looksArmored && runCatching {
                CompositeKeyFacade.isCompositePrimary(data) || CompositeKeyFacade.hasV4Algo35Subkey(data)
            }.getOrDefault(false)
        ) {
            val header = if (CompositeKeyFacade.hasSecret(data)) "PRIVATE" else "PUBLIC"
            return importBlocks(
                splitKeys(
                    CompositeSigPacket.armor(
                        "-----BEGIN PGP $header KEY BLOCK-----", "-----END PGP $header KEY BLOCK-----", data
                    )
                ),
                insertedInSession
            )
        }
        // 3.0.0 (5d-3): the same for an ARMORED one. BouncyCastle's explode would hand back
        // a v4 algo-35 key without its algo-35 subkey (and fail on a composite primary), so
        // such blocks go block by block through importArmoredKeyDetailed, which recognizes them.
        if (looksArmored) {
            val text = data.toString(Charsets.UTF_8)
            val composite = splitArmoredBlocks(text).any { block ->
                runCatching {
                    val raw = org.bouncycastle.bcpg.ArmoredInputStream(block.byteInputStream()).readBytes()
                    CompositeKeyFacade.isCompositePrimary(raw) || CompositeKeyFacade.hasV4Algo35Subkey(raw)
                }.getOrDefault(false)
            }
            if (composite) return importArmoredText(text, insertedInSession)
        }
        val blocks = runCatching { crypto.explodeToArmoredKeys(data) }.getOrDefault(emptyList())
        if (blocks.isNotEmpty()) return importBlocks(blocks, insertedInSession)
        val asText = data.toString(Charsets.UTF_8)
        return if (asText.contains("-----BEGIN PGP")) importArmoredText(asText, insertedInSession)
        else ImportReport(0, 0, 0, failed = 1)
    }

    private suspend fun importBlocks(blocks: List<String>, insertedInSession: MutableSet<String>? = null): ImportReport {
        var inserted = 0; var upgraded = 0; var already = 0; var failed = 0; var merged = 0
        val pending = ArrayList<PendingSecret>()
        val refused = ArrayList<String>()
        // Rows this call inserted: a public block followed by the secret of the same key (an
        // OpenKeychain backup, a gpg export of both) was never a contact the user held before.
        val fresh = insertedInSession ?: HashSet()
        for (block in blocks) {
            val outcome = UpgradeOutcome()
            val resolution = runCatching {
                importDetailed(block, null, fresh, outcome)
            }.getOrElse { ImportResolution.FAILED }
            outcome.inserted?.let { fresh.add(it.uppercase()) }
            when (resolution) {
                ImportResolution.INSERTED -> inserted++
                ImportResolution.UPGRADED_TO_KEY_PAIR -> upgraded++
                ImportResolution.MERGED_NEW_MATERIAL -> merged++
                ImportResolution.ALREADY_IN_KEYRING -> already++
                ImportResolution.FAILED -> {
                    failed++
                    outcome.refusedLabel?.let { refused.add(it) }
                }
                ImportResolution.NEEDS_PASSPHRASE -> outcome.pending?.let { pending.add(it) }
            }
        }
        return ImportReport(inserted, upgraded, already, failed, merged, pending, refused)
    }

    /** What one import did beyond its resolution, for [importBlocks] and [completeSecretUpgrade]. */
    private class UpgradeOutcome {
        var inserted: String? = null
        var match: SecretKeyCheck.SecretMatch? = null
        var refusedLabel: String? = null
        var pending: PendingSecret? = null
        var restoredFromBin = false
        var secretsReplaced = 0
    }

    /**
     * One armored block → one resolution. Same core semantics as Android's
     * importArmoredKeyDetailed: dedupe by fingerprint; secret material arriving for a
     * public-only row upgrades in place; a held secret is never overwritten.
     *
     * 3.0.0: a secret key for a contact already held as a public key is added only when it
     * proves to be that contact's secret (SecretKeyCheck.checkSecretForPublic). An unprotected
     * secret is tested at once; a protected one needs [secretPassphrase], and without it the
     * block waits in [pendingSecrets] and the result is [ImportResolution.NEEDS_PASSPHRASE].
     * Anything that does not prove itself is [ImportResolution.FAILED] and nothing is written.
     * A block holding several keys imports only its first; [importArmoredText] splits them.
     * [insertedInSession] spans an import made of several calls: a key an earlier call inserted
     * was never a contact the user held, so its secret upgrades without proof, and a key this
     * call inserts is added to it.
     */
    suspend fun importArmoredKeyDetailed(
        block: String,
        secretPassphrase: CharArray? = null,
        insertedInSession: MutableSet<String>? = null
    ): ImportResolution {
        val outcome = UpgradeOutcome()
        val resolution = importDetailed(block, secretPassphrase, insertedInSession ?: emptySet(), outcome)
        outcome.inserted?.let { insertedInSession?.add(it.uppercase()) }
        return resolution
    }

    /**
     * 4.0.0 (Android 4.7.0 item 47, #78, KeyRepository.importReplacingSecrets): import the one key
     * in [text] and, when it is your own key pair, replace the stored secret keys that the file
     * protects differently with the file's, so the passphrase becomes the one the file was
     * exported with. [secretPassphrase] must unlock every secret key in the file (null for a file
     * without a passphrase); otherwise [SecretsNotReplaced] and nothing changes. A key that is
     * not a key pair held here imports as it always does and replaces nothing.
     */
    suspend fun importReplacingSecrets(text: String, secretPassphrase: CharArray?): SecretsReplaced {
        val block = splitArmoredBlocks(normalizeArmor(text)).flatMap { splitKeys(it) }.firstOrNull()
            ?: return SecretsReplaced(ImportResolution.FAILED, 0)
        val outcome = UpgradeOutcome()
        val resolution = importDetailed(block, secretPassphrase, emptySet(), outcome, replaceSecrets = true)
        return SecretsReplaced(resolution, outcome.secretsReplaced)
    }

    private suspend fun importDetailed(
        offered: String,
        secretPassphrase: CharArray?,
        freshInCall: Set<String>,
        outcome: UpgradeOutcome,
        replaceSecrets: Boolean = false
    ): ImportResolution {
        val resolution = importDetailedCore(offered, secretPassphrase, freshInCall, outcome, replaceSecrets)
        // A key brought back from Recently Deleted reads as added, whatever the material did.
        return if (outcome.restoredFromBin && resolution == ImportResolution.ALREADY_IN_KEYRING) {
            ImportResolution.INSERTED
        } else resolution
    }

    private suspend fun importDetailedCore(
        offered: String,
        secretPassphrase: CharArray?,
        freshInCall: Set<String>,
        outcome: UpgradeOutcome,
        replaceSecrets: Boolean = false
    ): ImportResolution {
        // Only ever one key per stored block (KEYSTORE-5): a block with several keys keeps the first.
        val block = splitKeys(offered).firstOrNull() ?: offered
        // 3.0.0 (Android 4.4.0 RC3 #30/#31 and 4.5.0 item 14 #56): composite ML-DSA keys and v4
        // Ed25519 + algo-35 interop keys are not BouncyCastle rings. They are recognized first
        // and stored as raw octets, exactly as Android does; everything else falls through to
        // the BouncyCastle path below. Before 3.0.0 desktop sent them down that path, which
        // failed on a composite key and silently dropped the algo-35 subkey of a v4 key.
        compositeFromArmored(block)?.let { (bytes, info) ->
            val expiresAt = info.expirationSeconds?.let { info.creationTimeMillis + it * 1000 }
            return importRawKey(
                bytes = bytes,
                publicBytes = CompositeKeyFacade.publicRingOf(bytes),
                fingerprint = info.fingerprintHex.uppercase(),
                userId = info.userIds.firstOrNull() ?: "",
                algorithm = if (info.primaryAlgId == 31) KeyAlgorithm.MLDSA87_ED448_V6 else KeyAlgorithm.MLDSA65_ED25519_V6,
                createdAt = info.creationTimeMillis,
                expiresAt = expiresAt,
                gate = UpgradeGate(block, secretPassphrase, freshInCall, outcome)
            )
        }
        v4Algo35FromArmored(block)?.let { bytes ->
            val meta = v4Algo35Meta(bytes) ?: return ImportResolution.FAILED
            return importRawKey(
                bytes = bytes,
                publicBytes = CompositeKeyFacade.v4Algo35PublicRingOf(bytes),
                fingerprint = meta.fingerprintHex,
                userId = meta.userId,
                algorithm = KeyAlgorithm.MLKEM768_X25519_V4,
                createdAt = meta.createdAtMs,
                expiresAt = meta.expiresAtMs,
                gate = UpgradeGate(block, secretPassphrase, freshInCall, outcome)
            )
        }
        val result = crypto.importArmoredKey(block)
        val fingerprint = result.fingerprint
        val publicArmor = result.publicKeyRing?.let { crypto.exportArmoredPublicKey(it) }

        val existing = rowForImport(fingerprint, outcome)
        return when {
            existing == null -> {
                val (name, email) = PGPKeyEntity.parseUserID(result.userID)
                val createdAt = result.creationDate.time
                val expiresAt = result.publicKeyRing?.publicKey?.validSeconds
                    ?.takeIf { it > 0 }?.let { createdAt + it * 1000L }
                publicArmor?.let { materials.storePublic(fingerprint, it) }
                // 3.1.0 (plan 3e.5): in portable mode an unprotected secret waits for a passphrase.
                val keepSecret = result.hasPrivateKey && mayStoreSecret(block)
                if (result.hasPrivateKey && !keepSecret) holdUnprotected(fingerprint, result.userID.ifBlank { fingerprint.take(16) }, block)
                if (keepSecret) materials.storeSecret(fingerprint, block)
                dao.insert(
                    PGPKeyEntity(
                        id = UUID.randomUUID().toString(),
                        fingerprint = fingerprint,
                        userID = result.userID,
                        userName = name,
                        userEmail = email,
                        algorithm = result.algorithm,
                        isKeyPair = keepSecret,
                        createdAt = createdAt,
                        expiresAt = expiresAt,
                        armoredPublicKey = publicArmor
                    )
                )
                outcome.inserted = fingerprint
                ImportResolution.INSERTED
            }
            result.hasPrivateKey && !existing.isKeyPair -> {
                val gate = UpgradeGate(block, secretPassphrase, freshInCall, outcome)
                gate.check(existing, block.toByteArray(Charsets.UTF_8))?.let { return it }
                if (!mayStoreSecret(block)) {
                    holdUnprotected(fingerprint, labelOf(existing), block)
                    return ImportResolution.ALREADY_IN_KEYRING
                }
                materials.storeSecret(fingerprint, block)
                // 3.0.0 (5d-3): the certificate already held may carry newer self-signatures
                // (changed preferences, a later expiry) than the key being added; keep the
                // verified union rather than replacing it with the key's public part.
                val union = runCatching {
                    val stored = rawPublicBytes(fingerprint)
                    val incoming = result.publicKeyRing?.encoded
                    if (stored == null || incoming == null) null
                    else CertificateMerge.merge(stored = stored, fetched = incoming, isKeyPair = false)
                        .let { com.pgpony.android.crypto.BcPqcCompat.publicRing(PGPPublicKeyRing(it, BcKeyFingerprintCalculator())) }
                        .let { crypto.exportArmoredPublicKey(it) }
                }.getOrNull()
                val armor = union ?: publicArmor
                armor?.let { materials.storePublic(fingerprint, it) }
                dao.update(existing.copy(isKeyPair = true, armoredPublicKey = armor ?: existing.armoredPublicKey))
                ImportResolution.UPGRADED_TO_KEY_PAIR
            }
            else -> {
                // 4.0.0 (Android 4.7.0 item 47): prove the file's secrets before anything changes.
                val replaceTargets: Set<String> = result.secretKeyRing?.takeIf {
                    replaceSecrets && existing.isKeyPair && !existing.isCardBacked
                }?.let { replaceTargetsFor(existing, block, it, secretPassphrase) } ?: emptySet()
                val resolution = mergeIfNewMaterial(existing, result.publicKeyRing)
                // 4.0.0 (Android 4.8.5 item 9): your own public key, imported by you, adds the
                // subkeys it binds that the keyring lacks. A subkey made elsewhere or moved to a
                // security key is usually shared as the public key alone.
                val incomingSecret = result.secretKeyRing
                var added = 0
                var grafted = 0
                if (existing.isKeyPair && incomingSecret == null) {
                    added = addBoundSubkeysFromOwnPublic(existing.fingerprint, result.publicKeyRing)
                } else if (existing.isKeyPair && !existing.isCardBacked && incomingSecret != null) {
                    // 4.0.0 (Android 4.7.0 items 40 and 22, #82): your own secret key, imported over
                    // the key pair you hold. Before, nothing was taken from it. Now a subkey added
                    // elsewhere (in gpg, on another device) arrives, its public part once the
                    // secret is proven to be this key's, and its secret by the graft; a subkey
                    // held only as a stub gets its secret. A secret already held is never
                    // replaced here.
                    if (ownSecretProven(existing, block, secretPassphrase, freshInCall)) {
                        added = addBoundSubkeysFromOwnPublic(existing.fingerprint, result.publicKeyRing)
                    }
                    grafted = graftNewSecretSubkeys(existing.fingerprint, incomingSecret)
                    if (grafted > 0) PassphraseCache.clear(existing.fingerprint)
                }
                val replaced = if (replaceTargets.isNotEmpty() && incomingSecret != null) {
                    replaceStoredSecrets(existing.fingerprint, incomingSecret, replaceTargets)
                } else 0
                outcome.secretsReplaced = replaced
                if (added > 0 || grafted > 0 || replaced > 0) ImportResolution.MERGED_NEW_MATERIAL else resolution
            }
        }
    }

    /**
     * 4.0.0 (Android 4.7.0 item 40, KeyRepository.secretProvenForReimport): [block] is proven to
     * hold the secret of the stored key pair [existing], by the check that upgrades a contact to a
     * key pair (SecretKeyCheck against the stored certificate). A protected secret with no
     * passphrase given passes on its structure, as there. Unproven only means no subkeys are added.
     */
    private suspend fun ownSecretProven(
        existing: PGPKeyEntity,
        block: String,
        passphrase: CharArray?,
        freshInCall: Set<String>
    ): Boolean {
        if (existing.fingerprint.uppercase() in freshInCall) return true
        val match = proveSecret(existing, block.toByteArray(Charsets.UTF_8), passphrase)
        return match == SecretKeyCheck.SecretMatch.OK ||
            (match == SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE && passphrase == null)
    }

    /**
     * 4.0.0 (Android 4.7.0 item 22, KeyRepository.graftNewSecretSubkeys): graft the secret subkeys
     * of [incoming] that the stored secret ring of [fingerprint] lacks or holds only as a stub.
     * Only a subkey the stored certificate binds is taken, with that bound public part, and a
     * secret already held is never replaced (SubkeyAdmission.graftSecrets). Returns how many were
     * added; 0 when nothing could be read, or when a portable copy would have had to store a
     * secret with no passphrase.
     */
    private suspend fun graftNewSecretSubkeys(fingerprint: String, incoming: PGPSecretKeyRing): Int = runCatching {
        val storedBytes = rawSecretBytes(fingerprint) ?: return@runCatching 0
        if (CompositeKeyFacade.isCompositePrimary(storedBytes) || CompositeKeyFacade.hasV4Algo35Subkey(storedBytes)) {
            return@runCatching 0
        }
        val stored = loadSecretKeyRing(fingerprint) ?: return@runCatching 0
        val certificate = loadPublicKeyRing(fingerprint) ?: return@runCatching 0
        val (ring, count) = com.pgpony.android.crypto.SubkeyAdmission.graftSecrets(stored, incoming, certificate)
        if (count > 0) storeCarriedSecret(fingerprint, ring.encoded)
        count
    }.getOrDefault(0)

    /**
     * 4.0.0 (item 47): import from a file goes straight in, with no preview, so it could never
     * offer "Use the secret keys from this file". When [input] (armored or binary) holds exactly
     * one key, a key pair held here whose secrets the file protects differently, this returns it
     * as armored text for the import preview to show with that choice. Null for everything else,
     * which imports directly as before.
     */
    suspend fun replaceableSecretsText(input: ByteArray): String? = runCatching {
        val data = normalizeArmorBytes(input)
        val armored = data.take(64).toByteArray().toString(Charsets.ISO_8859_1).contains("-----BEGIN PGP")
        val text = if (armored) data.toString(Charsets.UTF_8) else crypto.explodeToArmoredKeys(data).singleOrNull()
        text?.takeIf { (previewArmoredText(it).singleOrNull()?.replaceableSecrets ?: 0) > 0 }
    }.getOrNull()

    /**
     * 4.0.0 (Android 4.7.0 item 47): how many stored secret keys of [existing] the secret ring
     * [incoming] (from [block]) protects differently, so that a re-import can replace them. 0 for
     * a key that is not a key pair here, a card backed key, the two key kinds kept as raw octets,
     * and a portable copy offered a secret with no passphrase (it would not be stored).
     */
    private suspend fun replaceableCount(existing: PGPKeyEntity?, block: String, incoming: PGPSecretKeyRing?): Int {
        if (existing == null || incoming == null || !existing.isKeyPair || existing.isCardBacked) return 0
        if (!mayStoreSecret(block)) return 0
        val stored = rawSecretBytes(existing.fingerprint) ?: return 0
        if (CompositeKeyFacade.isCompositePrimary(stored) || CompositeKeyFacade.hasV4Algo35Subkey(stored)) return 0
        return runCatching {
            com.pgpony.android.crypto.SubkeyAdmission.replaceableSecrets(stored, incoming.encoded).size
        }.getOrDefault(0)
    }

    /**
     * 4.0.0 (Android 4.7.0 item 47, KeyRepository.replaceTargetsFor): the keys of [existing] whose
     * secret [incoming] protects differently, once [incoming] is proven to unlock with
     * [passphrase] and to hold this key's material (SecretKeyCheck, every secret in the file).
     * Throws [SecretsNotReplaced] when it is not; an empty set when there is nothing to replace.
     */
    private suspend fun replaceTargetsFor(
        existing: PGPKeyEntity,
        block: String,
        incoming: PGPSecretKeyRing,
        passphrase: CharArray?
    ): Set<String> {
        if (replaceableCount(existing, block, incoming) == 0) return emptySet()
        val stored = rawSecretBytes(existing.fingerprint) ?: return emptySet()
        val incomingBytes = incoming.encoded
        val targets = com.pgpony.android.crypto.SubkeyAdmission.replaceableSecrets(stored, incomingBytes)
        if (targets.isEmpty()) return emptySet()
        val match = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) { proveSecret(existing, incomingBytes, passphrase) }
        if (match != SecretKeyCheck.SecretMatch.OK) throw SecretsNotReplaced(existing.fingerprint, match)
        return targets
    }

    /**
     * 4.0.0 (Android 4.7.0 item 47, KeyRepository.replaceStoredSecrets): put the file's secrets for
     * [targets] in place of the stored ones, under the public parts of the stored (already merged)
     * certificate. Returns how many were replaced.
     */
    private suspend fun replaceStoredSecrets(fingerprint: String, incoming: PGPSecretKeyRing, targets: Set<String>): Int {
        val stored = loadSecretKeyRing(fingerprint) ?: return 0
        val certificate = loadPublicKeyRing(fingerprint) ?: return 0
        val (ring, replaced) = com.pgpony.android.crypto.SubkeyAdmission.replaceSecrets(stored, incoming, certificate, targets)
        if (replaced == 0) return 0
        storeCarriedSecret(fingerprint, ring.encoded)
        PassphraseCache.clear(fingerprint)
        return replaced
    }

    /**
     * 4.0.0 (Android 4.8.5 item 9, KeyRepository.addBoundSubkeysFromImport with no secret): add to
     * the stored certificate of the key pair [fingerprint] every subkey of [incoming] it lacks and
     * that the primary verifiably binds (SubkeyAdmission: a verified binding, and for a signing
     * subkey its back-signature). The subkeys' secrets stay wherever they are. A key server
     * refresh never comes this way, so it still adds none. Returns how many were added.
     */
    private suspend fun addBoundSubkeysFromOwnPublic(fingerprint: String, incoming: PGPPublicKeyRing?): Int {
        incoming ?: return 0
        val stored = rawPublicBytes(fingerprint) ?: return 0
        if (CompositeKeyFacade.isCompositePrimary(stored) || CompositeKeyFacade.hasV4Algo35Subkey(stored)) return 0
        val incomingBytes = incoming.encoded
        val candidates = runCatching {
            com.pgpony.android.crypto.SubkeyAdmission.newBoundSubkeys(stored, incomingBytes, ownImport = true)
        }.getOrDefault(emptyList())
        if (candidates.isEmpty()) return 0
        val merged = com.pgpony.android.crypto.SubkeyAdmission.withSubkeys(
            stored, incomingBytes, candidates.map { it.fingerprintHex.uppercase() }.toSet()
        )
        val added = com.pgpony.android.crypto.SubkeyAdmission.subkeyFingerprints(merged).size -
            com.pgpony.android.crypto.SubkeyAdmission.subkeyFingerprints(stored).size
        if (added <= 0) return 0
        // The merged octets must still read as a certificate before they replace the stored one.
        runCatching {
            com.pgpony.android.crypto.BcPqcCompat.publicRing(PGPPublicKeyRing(merged, BcKeyFingerprintCalculator()))
        }.getOrNull() ?: return 0
        val armor = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", merged
        )
        materials.storePublic(fingerprint, armor)
        byFingerprint(fingerprint)?.let { dao.update(it.copy(armoredPublicKey = armor)) }
        return added
    }

    /** One key in an import preview (Android ImportPreview): nothing is stored to show it. */
    data class ImportPreviewItem(
        val fingerprint: String,
        val userIds: List<String>,
        val algorithmName: String,
        val hasPrivateKey: Boolean,
        val inKeyring: Boolean,
        /** 4.0.0: stored secret keys the file protects differently, that its import can replace (item 47). */
        val replaceableSecrets: Int = 0
    )

    /**
     * 3.0.0 (plan 6.5, 6.6): what [text] would import, read without writing anything. Surrounding
     * page text is ignored (ArmorExtractor-style: only the key blocks count). Unreadable blocks
     * are left out; an empty list means there is no key to import.
     */
    suspend fun previewArmoredText(text: String): List<ImportPreviewItem> =
        splitArmoredBlocks(normalizeArmor(text)).flatMap { splitKeys(it) }.mapNotNull { runCatching { previewBlock(it) }.getOrNull() }

    /**
     * The fingerprint of every key [armored] holds, read without writing anything (the backup
     * restore checks an entry holds exactly the key its name says). Unreadable keys are left out.
     */
    internal suspend fun fingerprintsOf(armored: String): List<String> =
        previewArmoredText(armored).map { it.fingerprint }

    /**
     * [block] as one armored block per key. `gpg --export-secret-keys` with several keys writes
     * them all into ONE armor block, and Bouncy Castle reads only the first; stored as is, the
     * other secret keys would travel hidden inside the first key's file. A block with one key is
     * returned unchanged; a block with several is cut at each primary key packet, each part
     * keeping its own packets as they were (trust packets, which only mean something to the
     * program that wrote them, are dropped).
     */
    internal fun splitKeys(block: String): List<String> {
        val raw = runCatching { CompositeSigPacket.dearmor(block) }.getOrNull() ?: return listOf(block)
        val packets = runCatching { CertificateBindings.packets(raw) }.getOrNull() ?: return listOf(block)
        if (packets.count { it.tag == TAG_SECRET_KEY || it.tag == TAG_PUBLIC_KEY } <= 1) return listOf(block)
        val groups = ArrayList<MutableList<CertificateBindings.Packet>>()
        for (p in packets) {
            when {
                p.tag == TAG_SECRET_KEY || p.tag == TAG_PUBLIC_KEY -> groups.add(mutableListOf(p))
                p.tag == TAG_TRUST -> Unit
                else -> groups.lastOrNull()?.add(p)
            }
        }
        return groups.map { g ->
            val out = java.io.ByteArrayOutputStream()
            g.forEach { out.write(CertificateBindings.frame(it.tag, it.body)) }
            if (g.first().tag == TAG_SECRET_KEY) {
                CompositeSigPacket.armor("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", out.toByteArray())
            } else {
                CompositeSigPacket.armor("-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", out.toByteArray())
            }
        }
    }

    private suspend fun previewBlock(block: String): ImportPreviewItem? {
        compositeFromArmored(block)?.let { (bytes, info) ->
            val fp = info.fingerprintHex.uppercase()
            val algo = if (info.primaryAlgId == 31) KeyAlgorithm.MLDSA87_ED448_V6 else KeyAlgorithm.MLDSA65_ED25519_V6
            return ImportPreviewItem(fp, info.userIds, algo.displayName, CompositeKeyFacade.hasSecret(bytes), byFingerprint(fp) != null)
        }
        v4Algo35FromArmored(block)?.let { bytes ->
            val meta = v4Algo35Meta(bytes) ?: return null
            return ImportPreviewItem(
                meta.fingerprintHex, listOf(meta.userId), KeyAlgorithm.MLKEM768_X25519_V4.displayName,
                CompositeKeyFacade.hasSecret(bytes), byFingerprint(meta.fingerprintHex) != null
            )
        }
        val result = crypto.importArmoredKey(block)
        val uids = result.publicKeyRing?.publicKey?.userIDs?.asSequence()?.toList()?.takeIf { it.isNotEmpty() }
            ?: listOf(result.userID)
        val held = byFingerprint(result.fingerprint)
        return ImportPreviewItem(
            result.fingerprint, uids, result.algorithm.displayName, result.hasPrivateKey, held != null,
            replaceableCount(held, block, result.secretKeyRing)
        )
    }

    // ── Raw-octet key types (composite ML-DSA, v4 algo-35), Android KeyRepository ported ──

    private fun compositeFromArmored(armoredText: String): Pair<ByteArray, CompositeKeyFacade.Info>? =
        try {
            // Android 4.6.0 (item 17.1): only components the primary verifiably bound.
            val bytes = CertificateBindings.sanitized(CompositeSigPacket.dearmor(armoredText))
            if (CompositeKeyFacade.isCompositePrimary(bytes)) bytes to CompositeKeyFacade.parse(bytes) else null
        } catch (_: Exception) { null }

    private fun v4Algo35FromArmored(armoredText: String): ByteArray? =
        try {
            val bytes = CertificateBindings.sanitized(CompositeSigPacket.dearmor(armoredText))
            if (CompositeKeyFacade.hasV4Algo35Subkey(bytes) && !CompositeKeyFacade.isCompositePrimary(bytes)) bytes
            else null
        } catch (_: Exception) { null }

    private data class V4Algo35Meta(
        val fingerprintHex: String,
        val userId: String,
        val createdAtMs: Long,
        val expiresAtMs: Long?
    )

    private fun v4Algo35Meta(bytes: ByteArray): V4Algo35Meta? {
        return try {
            // BouncyCastle cannot parse the algo-35 subkey, so read the primary from the
            // packets before it (public or secret).
            val base = CompositeKeyFacade.v4Algo35BaseBytes(bytes) ?: return null
            val pubKey = if (CompositeKeyFacade.hasSecret(bytes)) {
                PGPSecretKeyRing(base, BcKeyFingerprintCalculator()).publicKey
            } else {
                PGPPublicKeyRing(base, BcKeyFingerprintCalculator()).publicKey
            }
            val fpHex = pubKey.fingerprint.joinToString("") { "%02X".format(it) }
            val uid = pubKey.userIDs.asSequence().firstOrNull() ?: ""
            val createdMs = pubKey.creationTime.time
            val valid = pubKey.validSeconds
            V4Algo35Meta(fpHex, uid, createdMs, if (valid > 0) createdMs + valid * 1000 else null)
        } catch (_: Exception) { null }
    }

    /** Store a raw-octet key (armored at rest like every desktop key) and resolve it against
     *  the keyring: insert, upgrade a public-only row to a key pair, or already present. */
    /**
     * 4.0.0 (Android 4.8.1 KeyRepository.mergeImportedPublic): fold an imported copy of a key that
     * is already held (a composite ML-DSA key, or a v4 key with an ML-KEM subkey, neither of which
     * Bouncy Castle loads) into the stored public copy as a verified union. [ownerCopy] is true
     * when the import carries the key's own secret material: then subkeys and User IDs the owner
     * bound are added, as for a public-only key. Otherwise a key pair's stored copy stays
     * authoritative. The expiry follows the merged certificate's newest valid self-signature
     * (4.8.5 item 5); a certificate that cannot be verified here keeps the stored date. True when
     * the stored copy changed.
     */
    private suspend fun mergeImportedPublic(existing: PGPKeyEntity, incoming: ByteArray, ownerCopy: Boolean): Boolean {
        val fp = existing.fingerprint
        val stored = rawPublicBytes(fp)
        val merged = if (stored == null || stored.isEmpty()) incoming else CertificateMerge.merge(
            stored = stored,
            fetched = incoming,
            isKeyPair = existing.isKeyPair && !ownerCopy,
            removedUserIds = RemovedUserIdStore.removed(fp)
        )
        if (stored != null && merged.contentEquals(stored)) return false
        val armor = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", merged
        )
        materials.storePublic(fp, armor)
        val report = runCatching { CertificateBindings.analyze(merged) }.getOrNull()?.takeIf { it.supported }
        dao.update(
            (byFingerprint(fp) ?: existing).copy(
                armoredPublicKey = armor,
                expiresAt = if (report != null) report.primaryExpiresAtMs else existing.expiresAt
            )
        )
        return true
    }

    private suspend fun importRawKey(
        bytes: ByteArray,
        publicBytes: ByteArray,
        fingerprint: String,
        userId: String,
        algorithm: KeyAlgorithm,
        createdAt: Long,
        expiresAt: Long?,
        gate: UpgradeGate
    ): ImportResolution {
        val hasPrivate = CompositeKeyFacade.hasSecret(bytes)
        val armoredPublic = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", publicBytes
        )
        val armoredSecret = if (hasPrivate) CompositeSigPacket.armor(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", bytes
        ) else null
        val existing = rowForImport(fingerprint, gate.outcome)
        if (existing != null) {
            if (hasPrivate && !existing.isKeyPair) {
                gate.check(existing, bytes)?.let { return it }
                if (!mayStoreSecret(armoredSecret!!)) {
                    holdUnprotected(existing.fingerprint, labelOf(existing), armoredSecret)
                    return ImportResolution.ALREADY_IN_KEYRING
                }
                // 4.0.0 (Android 4.8.1 item 3): the secret's own public half is merged into the
                // stored copy, which may hold what this copy lacks.
                mergeImportedPublic(existing, publicBytes, ownerCopy = true)
                materials.storeSecret(existing.fingerprint, armoredSecret)
                dao.update((byFingerprint(existing.fingerprint) ?: existing).copy(isKeyPair = true))
                return ImportResolution.UPGRADED_TO_KEY_PAIR
            }
            // 4.0.0 (Android 4.8.1 item 3, 4.8.5 item 5): a copy of a key already held is merged
            // into the stored one. Before, nothing was taken from it: a subkey or User ID added
            // elsewhere, a revocation, or an expiry changed elsewhere never arrived.
            val changed = mergeImportedPublic(existing, publicBytes, ownerCopy = hasPrivate)
            return if (changed) ImportResolution.MERGED_NEW_MATERIAL else ImportResolution.ALREADY_IN_KEYRING
        }
        materials.storePublic(fingerprint, armoredPublic)
        // 3.1.0 (plan 3e.5): in portable mode an unprotected secret waits for a passphrase.
        val keepSecret = armoredSecret != null && mayStoreSecret(armoredSecret)
        if (armoredSecret != null && !keepSecret) holdUnprotected(fingerprint, userId.ifBlank { fingerprint.take(16) }, armoredSecret)
        if (keepSecret) materials.storeSecret(fingerprint, armoredSecret!!)
        val parsed = PGPKeyEntity.parseUserID(userId)
        dao.insert(
            PGPKeyEntity(
                id = UUID.randomUUID().toString(),
                fingerprint = fingerprint,
                userID = userId,
                userName = parsed.first,
                userEmail = parsed.second,
                algorithm = algorithm,
                isKeyPair = keepSecret,
                createdAt = createdAt,
                expiresAt = expiresAt,
                armoredPublicKey = armoredPublic
            )
        )
        gate.outcome.inserted = fingerprint
        return ImportResolution.INSERTED
    }

    /**
     * The proof a secret key must give before a held contact becomes a key pair. [check] returns
     * null when the upgrade may go ahead, else the resolution to report (nothing written).
     */
    private inner class UpgradeGate(
        val block: String,
        val passphrase: CharArray?,
        val freshInCall: Set<String>,
        val outcome: UpgradeOutcome
    ) {
        suspend fun check(existing: PGPKeyEntity, secretBytes: ByteArray): ImportResolution? {
            if (existing.fingerprint.uppercase() in freshInCall) return null
            val match = proveSecret(existing, secretBytes, passphrase)
            outcome.match = match
            if (match == SecretKeyCheck.SecretMatch.OK) return null
            if (match == SecretKeyCheck.SecretMatch.NEEDS_PASSPHRASE) {
                val p = PendingSecret(existing.fingerprint, labelOf(existing), block)
                addPending(p)
                outcome.pending = p
                return ImportResolution.NEEDS_PASSPHRASE
            }
            outcome.refusedLabel = labelOf(existing)
            return ImportResolution.FAILED
        }
    }

    /**
     * The re-import and refresh merge, ported from Android 4.6.0
     * (KeyDeduplicationService.resolveDuplicate, items 17.1, 12 and 24).
     *
     * The stored copy is no longer joined with whatever arrived. The result is
     * CertificateMerge's verified union of the two sanitized copies, so a server can neither
     * add a component the owner never bound nor drop one they did:
     *   * public-only keys keep everything stored and gain new subkeys, new User IDs (unless
     *     the user removed them, RemovedUserIdStore) and new signatures;
     *   * the user's own key pairs are authoritative: a fetched copy adds only revocations and
     *     third-party certifications, never User IDs, subkeys, self-signatures or expiry.
     * A fetched copy that would remove or shorten a primary expiry the row already has is
     * refused (the item 24 guard), unless it carries a revocation the row does not have yet:
     * a revocation always lands. Trust, notes, secret material and card backing survive
     * because only armoredPublicKey, expiresAt and the revocation flags change.
     */
    private suspend fun mergeIfNewMaterial(
        existing: PGPKeyEntity,
        incomingRing: PGPPublicKeyRing?
    ): ImportResolution {
        if (incomingRing == null) return ImportResolution.ALREADY_IN_KEYRING
        // The merge runs on the stored OCTETS, not a BouncyCastle ring: a v4 key's algo-35
        // subkey does not survive a BouncyCastle round trip, and must survive a refresh.
        val stored = rawPublicBytes(existing.fingerprint)
        if (stored == null) {
            // D7 Fix: the row exists but holds NO public material yet: a card-backed row from
            // pairing (or the moment after on-card keygen). This IS the arrival of its public
            // certificate, so store it (in its verified form) rather than no-op'ing to
            // ALREADY_IN_KEYRING, which left the card key unusable as a recipient / verify key.
            val clean = runCatching {
                com.pgpony.android.crypto.BcPqcCompat.publicRing(
                    PGPPublicKeyRing(CertificateBindings.sanitized(incomingRing.encoded), BcKeyFingerprintCalculator())
                )
            }.getOrNull() ?: incomingRing
            val armor = crypto.exportArmoredPublicKey(clean)
            materials.storePublic(existing.fingerprint, armor)
            val nowRevoked = runCatching { clean.publicKey.hasRevocation() }.getOrDefault(false)
            dao.update(
                existing.copy(
                    armoredPublicKey = armor,
                    expiresAt = primaryExpiry(clean),
                    isRevoked = existing.isRevoked || nowRevoked,
                    revokedAt = if (!existing.isRevoked && nowRevoked) System.currentTimeMillis() else existing.revokedAt
                )
            )
            return ImportResolution.MERGED_NEW_MATERIAL
        }
        // Composite ML-DSA primaries do not round-trip the BouncyCastle refresh path (Android
        // makes the same exception); they keep what is stored.
        if (CompositeKeyFacade.isCompositePrimary(stored)) return ImportResolution.ALREADY_IN_KEYRING
        if (stored.contentEquals(incomingRing.encoded)) return ImportResolution.ALREADY_IN_KEYRING
        val merged = CertificateMerge.merge(
            stored = stored,
            fetched = incomingRing.encoded,
            isKeyPair = existing.isKeyPair,
            removedUserIds = RemovedUserIdStore.removed(existing.fingerprint)
        )
        if (merged.contentEquals(stored) || merged.contentEquals(CertificateBindings.sanitized(stored))) {
            return ImportResolution.ALREADY_IN_KEYRING
        }
        val mergedRing = runCatching { com.pgpony.android.crypto.BcPqcCompat.publicRing(PGPPublicKeyRing(merged, BcKeyFingerprintCalculator())) }
            .getOrNull() ?: return ImportResolution.ALREADY_IN_KEYRING
        val nowRevoked = runCatching { mergedRing.publicKey.hasRevocation() }.getOrDefault(false)
        val newlyRevoked = nowRevoked && !existing.isRevoked
        // The expiry the fetched copy asserts. Taken from the INCOMING ring's primary, not the
        // union (D4 Fix1): BC's getValidSeconds picks the newest self-sig with a strict > on
        // creation time, so a re-sign in the same second as the original ties and the union can
        // report the stale value.
        val fetchedExpiresAt = primaryExpiry(incomingRing)
        val downgrade = isExpiryDowngrade(existing.expiresAt, fetchedExpiresAt)
        if (downgrade && !newlyRevoked) return ImportResolution.ALREADY_IN_KEYRING
        val expiresAt = if (existing.isKeyPair || downgrade) existing.expiresAt else fetchedExpiresAt
        // Armor the merged octets as they are, so packets BouncyCastle would drop are kept.
        val mergedArmor = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", merged
        )
        materials.storePublic(existing.fingerprint, mergedArmor)
        dao.update(
            existing.copy(
                armoredPublicKey = mergedArmor,
                expiresAt = expiresAt,
                isRevoked = existing.isRevoked || nowRevoked,
                revokedAt = if (newlyRevoked) System.currentTimeMillis() else existing.revokedAt
            )
        )
        return ImportResolution.MERGED_NEW_MATERIAL
    }

    private fun primaryExpiry(ring: PGPPublicKeyRing): Long? = ring.publicKey?.let { k ->
        k.validSeconds.takeIf { it > 0 }?.let { k.creationTime.time + it * 1000L }
    }

    // ── D4 — keyserver support (Android KeyRepository keyserver section, ported) ──

    /**
     * The refresh pipeline's merge step — Android's mergeFetchedPublicMaterial contract on the
     * desktop merge path: byte-identical → unchanged; new material joins the stored ring
     * (trust, notes, secrets, card backing preserved). Returns the post-merge row plus whether
     * material actually changed.
     */
    suspend fun mergeFetchedPublicMaterial(
        existing: PGPKeyEntity,
        fetchedRing: PGPPublicKeyRing?
    ): Pair<PGPKeyEntity, Boolean> {
        val resolution = mergeIfNewMaterial(existing, fetchedRing)
        val row = byFingerprint(existing.fingerprint) ?: existing
        return row to (resolution == ImportResolution.MERGED_NEW_MATERIAL)
    }

    /**
     * Stamp upstream revocation onto [fingerprint]'s row (fetched keyserver copy carried a
     * 0x20 key-revocation signature). CALLER GUARDS the "already revoked locally" case from
     * the PRE-merge row — the desktop merge path may itself have flagged isRevoked from the
     * joined ring, and this stamp records the authoritative revokedAt (signature creation
     * time) + reason on top of that. A locally revoked key never reaches here, so its own
     * stamps survive (the Android contract).
     */
    suspend fun markRevokedFromUpstream(
        fingerprint: String,
        revokedAtMs: Long,
        reason: RevocationReason?
    ): PGPKeyEntity? {
        val entity = byFingerprint(fingerprint) ?: return null
        val updated = entity.copy(
            isRevoked = true,
            revokedAt = revokedAtMs,
            revocationReason = reason
        )
        dao.update(updated)
        return updated
    }

    /** 3.0.0-KS1 — record a publish so the detail screen shows "Last uploaded". */
    /**
     * 3.0.0 (Android 4.6.0 item 9): what goes to the key servers, or why not. A key whose live
     * User IDs carry more than one primary flag, or whose flagged primary is not the one shown
     * here, would publish under a name its owner does not expect; the publish dialog says so and
     * points at Make Primary.
     */
    sealed class PublishPayload {
        data class Ready(val armored: String) : PublishPayload()
        data class NeedsRepair(val flagged: List<String>, val shown: String) : PublishPayload()
        object Unavailable : PublishPayload()
    }

    suspend fun publishPayload(fingerprint: String, shownUserId: String): PublishPayload {
        val armored = exportArmoredPublicKey(fingerprint) ?: return PublishPayload.Unavailable
        // Composite ML-DSA keys are not BouncyCastle rings; there is nothing further to check.
        val primary = loadPublicKeyRing(fingerprint)?.publicKey ?: return PublishPayload.Ready(armored)
        val flagged = com.pgpony.android.crypto.UserIdService.shared.primaryFlaggedLiveUserIds(primary)
        val ok = when (flagged.size) {
            0 -> true
            1 -> flagged[0] == shownUserId
            else -> false
        }
        return if (ok) PublishPayload.Ready(armored) else PublishPayload.NeedsRepair(flagged, shownUserId)
    }

    /** The addresses of the key's certified User IDs, for the per-server confirmation lines. */
    suspend fun publishedAddresses(fingerprint: String): List<String> =
        rawPublicBytes(fingerprint)
            ?.let { CertificateBindings.analyze(it)?.certifiedUserIds }
            ?.map { CertificateBindings.mailboxOf(it) }
            ?.filter { it.contains('@') }
            ?.distinct()
            .orEmpty()

    /** 3.0.0 (Android 4.6.0 item 9): [markKeyServerUploaded] plus the per-server record. */
    suspend fun markKeyServerUploaded(fingerprint: String, serverId: String) {
        com.pgpony.android.data.KeyPublicationStore.record(fingerprint, serverId)
        markKeyServerUploaded(fingerprint)
    }

    suspend fun markKeyServerUploaded(fingerprint: String) {
        byFingerprint(fingerprint)?.let { key ->
            dao.update(
                key.copy(
                    keyServerUploaded = true,
                    lastUploadedAt = System.currentTimeMillis()
                )
            )
        }
    }

    /** 3.0.0-KS1 — record a check/refresh attempt (found or not; the timestamp marks the
     *  attempt) so the detail screen shows "Last checked". */
    suspend fun markKeyServerChecked(fingerprint: String) {
        byFingerprint(fingerprint)?.let { key ->
            dao.update(key.copy(lastCheckedAt = System.currentTimeMillis()))
        }
    }

    // ── D7 — hardware keys (the Android KeyRepository card section, ported) ──

    /**
     * Import (or link) a physical OpenPGP card as a card-backed key — the Android
     * importCardKey port, incl. the 3.1.0 Phase 7 A1 offline-primary rule: the card's slot
     * fingerprints may all be SUBKEYS, so linking scans every stored ring's full key set
     * before creating a fresh card-contact row. An existing row (public cert imported
     * earlier) gets the card fields stamped on; otherwise a public-only card-backed row is
     * inserted (no material writes — the secrets live on the card).
     */
    suspend fun importCardKey(cardInfo: com.pgpony.android.crypto.card.CardInfo): PGPKeyEntity {
        val primaryFp = cardInfo.primaryFingerprint
            ?: throw IllegalStateException(tr("d_repo_err_no_card_keys"))

        val sigFp = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE)
        val decFp = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.DECRYPTION)
        val authFp = cardInfo.fingerprintFor(com.pgpony.android.crypto.card.CardSlot.AUTHENTICATION)

        // 4.0.0 (Android 4.8.0 item 4c): a card whose key sits in Recently Deleted links onto
        // that row, brought back, where it used to get a second row with the same fingerprint.
        reviveBinned(primaryFp)
        val existing = byFingerprint(primaryFp)
            ?: findEntityBySubkeyFingerprint(listOfNotNull(sigFp, decFp, authFp))
        if (existing != null) {
            val linked = existing.copy(
                isCardBacked = true,
                cardSerial = cardInfo.serialHex,
                cardAid = cardInfo.aidHex,
                cardManufacturer = cardInfo.manufacturerName,
                cardSigFingerprint = sigFp,
                cardDecFingerprint = decFp,
                cardAuthFingerprint = authFp
            )
            dao.update(linked)
            return linked
        }

        val algorithm = cardInfo.slotFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE)?.algorithm
            ?: cardInfo.slots.firstOrNull { it.algorithm != null }?.algorithm
            ?: KeyAlgorithm.ED25519_CV25519

        // Deliberately NOT localized: this label and the serial placeholder below are
        // persisted into the entity and travel in backups across devices — see the header note.
        val label = "${cardInfo.manufacturerName} hardware key"
        val entity = PGPKeyEntity(
            id = UUID.randomUUID().toString(),
            fingerprint = primaryFp,
            userID = label,
            userName = label,
            userEmail = "Serial ${cardInfo.serialHex}",
            algorithm = algorithm,
            isKeyPair = false,
            createdAt = cardInfo.slotFor(com.pgpony.android.crypto.card.CardSlot.SIGNATURE)?.generationTime
                ?: System.currentTimeMillis(),
            isCardBacked = true,
            cardSerial = cardInfo.serialHex,
            cardAid = cardInfo.aidHex,
            cardManufacturer = cardInfo.manufacturerName,
            cardSigFingerprint = sigFp,
            cardDecFingerprint = decFp,
            cardAuthFingerprint = authFp
        )
        dao.insert(entity)
        return entity
    }

    /**
     * Persist a key just generated ON a card (the Android importGeneratedCardKey port):
     * parse-validate the assembled transferable public key, create/identify the card-backed
     * row, then fold the real public key + UID onto it through the normal import path.
     */
    suspend fun importGeneratedCardKey(
        publicKeyBinary: ByteArray,
        cardInfo: com.pgpony.android.crypto.card.CardInfo
    ): PGPKeyEntity {
        val parsed = crypto.importKeyData(publicKeyBinary)
        val ring = parsed.publicKeyRing
            ?: throw IllegalStateException(tr("d_repo_err_no_public_ring"))
        val armored = crypto.exportArmoredPublicKey(ring)
        importCardKey(cardInfo)                 // creates/links the card-backed row (placeholder label)
        importArmoredKeyDetailed(armored)       // folds the real public material onto it
        val fp = cardInfo.primaryFingerprint ?: ""
        val row = byFingerprint(fp)
            ?: throw IllegalStateException(tr("d_repo_err_card_row_missing"))
        // The merge path preserves identity fields, so the row still carries importCardKey's
        // "<manufacturer> hardware key" placeholder. Replace it with the generated key's real
        // UID (the software generate path names the row from name <email>; match that).
        val uid = parsed.userID.takeIf { it.isNotBlank() } ?: return row
        val (name, email) = PGPKeyEntity.parseUserID(uid)
        val named = row.copy(userID = uid, userName = name, userEmail = email)
        dao.update(named)
        return named
    }

    /**
     * The stored entity whose public ring contains ANY of [fingerprints] — primary or subkey
     * (the Android findEntityBySubkeyFingerprint). Linear over the keyring; keyrings are small.
     */
    suspend fun findEntityBySubkeyFingerprint(fingerprints: List<String>): PGPKeyEntity? {
        if (fingerprints.isEmpty()) return null
        val wanted = fingerprints.map { it.uppercase() }.toSet()
        for (entity in allKeys()) {
            val ring = loadPublicKeyRing(entity.fingerprint) ?: continue
            val ringFps = ring.publicKeys.asSequence().map {
                org.bouncycastle.util.encoders.Hex.toHexString(it.fingerprint).uppercase()
            }
            if (ringFps.any { it in wanted }) return entity
        }
        return null
    }

    /**
     * Text encrypt with the SIGNATURE LEG on the card (the vendored encrypt's HW Phase 3
     * params). Must run with the card connected — the content signer calls into it.
     */
    fun encryptTextWithCardSigner(
        message: String,
        recipientRings: List<PGPPublicKeyRing>,
        cardSession: com.pgpony.android.crypto.card.OpenPgpCardSession,
        cardPin: ByteArray,
        cardSigningPublicKey: org.bouncycastle.openpgp.PGPPublicKey,
        v4Algo35Recipients: List<V4Algo35Recipient> = emptyList()
    ): String = String(
        crypto.encrypt(
            data = message.toByteArray(Charsets.UTF_8),
            recipientPublicKeys = recipientRings,
            v4Algo35Recipients = v4Algo35Recipients,
            cardSession = cardSession,
            cardPin = cardPin,
            cardSigningPublicKey = cardSigningPublicKey,
            armor = true
        ),
        Charsets.UTF_8
    )

    // ── D3a text-mode crypto (thin wrappers over the vendored engine) ───

    fun encryptText(
        message: String,
        recipientRings: List<PGPPublicKeyRing>,
        signerRing: PGPSecretKeyRing?,
        signerPassphrase: String?
    ): String = crypto.encryptMessage(message, recipientRings, signerRing, signerPassphrase)

    fun encryptTextSymmetric(message: String, passphrase: String): String =
        crypto.encryptSymmetricMessage(message, passphrase)

    /**
     * Decrypt with the held secret rings in DecryptOrder (3.0.0, plan 3.7): [selected] first, its
     * fallbacks, then the rest unless strict. All public rings serve as verification keys.
     */
    suspend fun decryptText(
        armored: String,
        passphrase: String?,
        selected: String? = null
    ): com.pgpony.android.crypto.DecryptResult {
        val k = decryptKeys(selected)
        val opened = DecryptOrder.cascadeKeys(k, passphrase, PassphraseCache::get) { secret, composite, pass ->
            crypto.decryptArmored(armored, secret, pass, k.verificationRings, composite)
        }
        rememberOpened(opened.fingerprint, passphrase)
        return opened.value
    }

    /** Stage 4b: a typed passphrase that opened a message is remembered for its key. */
    fun rememberOpened(fingerprint: String?, typed: String?) {
        if (fingerprint != null && !typed.isNullOrEmpty()) PassphraseCache.put(fingerprint, typed)
    }

    /**
     * The keys a decrypt tries, in order (Android fallbackOrderedKeys, #34): [selected], then
     * its enabled fallbacks, then every other key pair unless the selected key is strict.
     */
    suspend fun decryptKeys(selected: String? = null): DecryptKeys {
        val all = allKeys()
        val available = all.filter { it.isKeyPair }
        val fallbacks = selected?.let { fp -> db.fallbackKeyDao().fallbacksFor(fp).map { it.fallbackFingerprint } }.orEmpty()
        val strict = selected != null && com.pgpony.android.crypto.FallbackPrefs.isStrict(selected)
        val ordered = DecryptOrder.ordered(selected, available, fallbacks, strict)
        val entries = ordered.map { DecryptKeys.Entry(it.fingerprint, secretRingForDecrypt(it), compositeDecryptRing(it)) }
        return DecryptKeys(
            keys = ordered,
            secretRings = entries.mapNotNull { it.secretRing },
            compositeRings = entries.mapNotNull { it.compositeRing },
            verificationRings = all.mapNotNull { loadPublicKeyRing(it.fingerprint) },
            entries = entries
        )
    }

    /**
     * The BouncyCastle ring a decrypt tries for [e] (Android 4.6.0 item 21). A composite ML-DSA
     * key is not a BouncyCastle ring; its ML-KEM subkey goes through [compositeDecryptRing] and
     * its classical encryption subkeys (an RSA or X25519 subkey added for other clients) come
     * as a separate ring here. Before 3.0.0 desktop could not open mail sent to those.
     */
    fun secretRingForDecrypt(e: PGPKeyEntity): PGPSecretKeyRing? =
        loadSecretKeyRing(e.fingerprint)
            ?: if (e.algorithm.isCompositeSign) loadCompositeClassicalDecryptionRing(e.fingerprint) else null

    /**
     * 3.0.0 (plan section 5, Android 4.6.0 item 16): the secret ring holding an SSH
     * authentication subkey: the ordinary ring, or for a composite ML-DSA primary the carrier
     * ring of its classical subkeys.
     */
    fun loadSshAuthSecretRing(fingerprint: String): PGPSecretKeyRing? =
        loadSecretKeyRing(fingerprint) ?: rawSecretBytes(fingerprint)
            ?.takeIf { CompositeKeyFacade.isCompositePrimary(it) && CompositeKeyFacade.hasSecret(it) }
            ?.let { runCatching { CompositeKeyFacade.classicalAuthRing(it) }.getOrNull() }

    /** What Key Detail shows for SSH: the authorized_keys line and its SHA256 fingerprint. */
    data class SshPublicKey(val line: String, val fingerprint: String)

    /**
     * The key's SSH public key (Android KeyDetailViewModel.deriveSshPublicKey): its newest
     * dedicated authentication subkey as an authorized_keys line, the email (else the name) as
     * the comment. Null when it has none.
     */
    suspend fun sshPublicKey(entity: PGPKeyEntity): SshPublicKey? = runCatching {
        val cert = rawPublicBytes(entity.fingerprint) ?: return@runCatching null
        val sub = com.pgpony.android.crypto.ssh.SshAuth.authSubkey(cert, pinnedFingerprint = sshSubkeyPin(entity.fingerprint))
            ?: return@runCatching null
        val m = com.pgpony.android.crypto.ssh.SshAuth.material(sub.publicBody) ?: return@runCatching null
        SshPublicKey(
            com.pgpony.android.crypto.ssh.SshAuth.authorizedKeysLine(m, entity.userEmail.ifBlank { entity.userName }),
            com.pgpony.android.crypto.ssh.SshAuth.sshFingerprint(m)
        )
    }.getOrNull()

    /** One subkey Use for SSH can offer: a usable, dedicated authentication subkey. */
    data class SshSubkeyChoice(val fingerprint: String, val keyIdHex: String, val algorithmLabel: String, val createdAt: Long)

    /**
     * 4.0.0 (Android 4.8.4 item 5, #124, KeyDetailViewModel.refreshSshSubkeys): the authentication
     * subkeys SSH could use for [entity], newest first, so the first is the automatic choice.
     * Empty for a key that is not a software key pair.
     */
    suspend fun sshSubkeyChoices(entity: PGPKeyEntity): List<SshSubkeyChoice> = runCatching {
        if (!entity.isKeyPair || entity.isCardBacked) return@runCatching emptyList()
        val cert = rawPublicBytes(entity.fingerprint) ?: return@runCatching emptyList()
        com.pgpony.android.crypto.ssh.SshAuth.authSubkeyChoices(cert).mapNotNull { sub ->
            val m = com.pgpony.android.crypto.ssh.SshAuth.material(sub.publicBody) ?: return@mapNotNull null
            SshSubkeyChoice(
                sub.fingerprintHex.uppercase(), String.format("%016X", sub.keyId),
                com.pgpony.android.crypto.ssh.SshAuth.algorithmLabel(m), sub.createdAtMs
            )
        }
    }.getOrDefault(emptyList())

    /** The authentication subkey chosen for SSH (vendored AuthSubkeyPins), or null for automatic. */
    fun sshSubkeyPin(fingerprint: String): String? =
        runCatching { com.pgpony.android.crypto.ssh.AuthSubkeyPins.pinnedFor(fingerprint) }.getOrNull()

    /** Choose [subkeyFingerprint] for SSH, or go back to the automatic choice with null. */
    fun setSshSubkey(fingerprint: String, subkeyFingerprint: String?) {
        runCatching { com.pgpony.android.crypto.ssh.AuthSubkeyPins.set(fingerprint, subkeyFingerprint) }
    }

    /** True when the key has Authenticate subkeys but every one can also sign or certify. */
    suspend fun sshOnlyDualUse(entity: PGPKeyEntity): Boolean = runCatching {
        rawPublicBytes(entity.fingerprint)?.let { com.pgpony.android.crypto.ssh.SshAuth.onlyDualUseAuthSubkeys(it) } ?: false
    }.getOrDefault(false)

    /** Android KeyRepository.loadCompositeClassicalDecryptionRing. */
    fun loadCompositeClassicalDecryptionRing(fingerprint: String): PGPSecretKeyRing? =
        rawSecretBytes(fingerprint)
            ?.takeIf { CompositeKeyFacade.isCompositePrimary(it) && CompositeKeyFacade.hasSecret(it) }
            ?.let { runCatching { CompositeKeyFacade.classicalDecryptionRing(it) }.getOrNull() }

    /** Android loadCompositePrivateRing: a composite primary with secret material, or a v4
     *  interop key (decrypt matches its 20-octet algo-35 subkey fingerprint). */
    fun compositeDecryptRing(e: PGPKeyEntity): ByteArray? =
        rawSecretBytes(e.fingerprint)?.takeIf { raw ->
            (CompositeKeyFacade.isCompositePrimary(raw) && CompositeKeyFacade.hasSecret(raw)) ||
                CompositeKeyFacade.hasV4Algo35Subkey(raw)
        }

    /**
     * Android #46: when a decrypt with [selected] failed, say which of the two usual cases it
     * was. The selected key is not a recipient (no recipient key ID is one of its keys, and no
     * recipient is hidden), or it is and the passphrase was wrong. Anything else, or a key
     * whose key IDs cannot be read here (composite, v4 algo-35), keeps [error].
     */
    suspend fun explainDecryptFailure(
        recipientKeyIds: () -> List<Long>,
        selected: String?,
        error: Throwable
    ): Throwable {
        val entity = selected?.let { byFingerprint(it) } ?: return error
        val label = entity.userName.ifBlank { entity.userEmail }.ifBlank { entity.shortFingerprint }
        val recipients = runCatching { recipientKeyIds() }.getOrDefault(emptyList())
        val ring = loadPublicKeyRing(entity.fingerprint)
        if (ring != null && recipients.isNotEmpty() && 0L !in recipients) {
            val ids = ring.publicKeys.asSequence().map { it.keyID }.toSet()
            if (recipients.none { it in ids }) {
                return IllegalStateException(tr("encdec_error_selected_key_not_recipient_format", label), error)
            }
        }
        if (error is com.pgpony.android.crypto.PGPCryptoError.InvalidPassphrase ||
            error is com.pgpony.android.crypto.PGPCryptoError.PassphraseRequired
        ) {
            return IllegalStateException(tr("encdec_error_incorrect_passphrase_for_format", label), error)
        }
        return error
    }

    /**
     * 3.0.0 (plan 3.8): the key that signs when [base] would, after [base]'s signing defaults
     * (SigningDefaults.pick).
     */
    suspend fun signerAfterDefaults(base: PGPKeyEntity, recipients: List<PGPKeyEntity>, signOnly: Boolean): PGPKeyEntity =
        SigningDefaults.pick(base, db.signingDefaultsDao().forKey(base.fingerprint), recipients, signOnly, allKeys())

    /**
     * The keyring row whose primary OR any subkey has the 64-bit key id [keyIdHex] (16 hex).
     * Signatures name the signing subkey, which is usually not the primary.
     */
    suspend fun findByKeyId(keyIdHex: String): PGPKeyEntity? {
        val id = keyIdHex.trim()
        val all = allKeys()
        all.firstOrNull { it.longKeyId.equals(id, ignoreCase = true) }?.let { return it }
        all.firstOrNull { it.fingerprint.endsWith(id, ignoreCase = true) }?.let { return it }
        val wanted = runCatching { java.lang.Long.parseUnsignedLong(id, 16) }.getOrNull() ?: return null
        // A subkey counts only when its certificate validly binds it as a signer (a copy of
        // someone else's subkey attached to another certificate names nobody).
        for (e in all) {
            val ring = loadPublicKeyRing(e.fingerprint) ?: continue
            val key = ring.publicKeys.asSequence().firstOrNull { it.keyID == wanted } ?: continue
            if (com.pgpony.android.crypto.BcPqcCompat.isMasterKey(key)) return e
            val fp = org.bouncycastle.util.encoders.Hex.toHexString(key.fingerprint)
            if (runCatching { CertificateBindings.analyze(ring)?.isValidSignerKey(fp) }.getOrNull() == true) return e
        }
        return null
    }

    // ── Ring loaders (desktop analogs of the Android load*KeyRing) ──────

    suspend fun loadPublicKeyRing(fingerprint: String): PGPPublicKeyRing? =
        exportArmoredPublicKey(fingerprint)
            ?.let { runCatching { crypto.importArmoredKey(it).publicKeyRing }.getOrNull() }

    /**
     * The public key ring to encrypt TO for a recipient (4.4.1, #36; the desktop
     * twin of the Android KeyRepository.loadEncryptionRecipientRing). Normal keys
     * and standalone ML-KEM keys load through loadPublicKeyRing. A composite ML-DSA
     * signing key cannot (BouncyCastle rejects its algo-30/31 primary), yet it
     * carries an ML-KEM encryption subkey; that subkey is lifted out via
     * CompositeKeyFacade and returned as a bare ring. Returns null only when the key
     * truly has no encryption subkey to receive a message.
     */
    suspend fun loadEncryptionRecipientRing(fingerprint: String): PGPPublicKeyRing? {
        loadPublicKeyRing(fingerprint)?.let { return it }
        val raw = rawPublicBytes(fingerprint) ?: return null
        return CompositeKeyFacade.encryptionSubkeyRing(raw)
    }

    internal suspend fun rawPublicBytes(fingerprint: String): ByteArray? {
        val armored = exportArmoredPublicKey(fingerprint) ?: return null
        return runCatching { CompositeSigPacket.dearmor(armored) }.getOrNull()
    }

    /**
     * Parse a composite ML-DSA key's public material (P2a). BouncyCastle cannot load a
     * composite primary, so the key is stored armored and parsed here via CompositeKeyFacade.
     * Null for a non-composite or unreadable key.
     */
    suspend fun loadCompositePublicInfo(fingerprint: String): CompositeKeyFacade.Info? {
        val raw = rawPublicBytes(fingerprint) ?: return null
        return runCatching { CompositeKeyFacade.parse(raw) }.getOrNull()
    }

    /**
     * The stored secret of [fingerprint], its first key only. Versions before 3.0.0 could store
     * a block holding several keys under the first key's fingerprint; the others never leave
     * with it (export, backup, pairing) and are never read as part of it.
     */
    private fun storedSecret(fingerprint: String): String? {
        val armored = materials.loadSecret(fingerprint) ?: return null
        return splitKeys(armored).firstOrNull() ?: armored
    }

    internal fun rawSecretBytes(fingerprint: String): ByteArray? {
        val armored = storedSecret(fingerprint) ?: return null
        return runCatching { CompositeSigPacket.dearmor(armored) }.getOrNull()
    }

    /**
     * Composite ML-DSA key metadata + secret material from the stored SECRET half (P2b).
     * Threads [passphrase] into CompositeKeyFacade.parse: a wrong passphrase propagates (the
     * sign path shows it as an error), a locked key with no passphrase yields Info with a null
     * compositeSecret. Null when there is no stored secret for this key.
     */
    fun loadCompositeKeyInfo(fingerprint: String, passphrase: CharArray? = null): CompositeKeyFacade.Info? {
        val raw = rawSecretBytes(fingerprint) ?: return null
        return CompositeKeyFacade.parse(raw, passphrase)
    }

    /**
     * Raw (still passphrase-protected) secret rings of held composite ML-DSA key pairs (P2d).
     * A composite signing key carries an ML-KEM encryption subkey, so a message can be encrypted
     * to it; the message-decrypt path passes these to PGPCryptoService, which trials the subkey
     * packet-level (BouncyCastle cannot load the composite primary) and unlocks with the passphrase.
     */
    suspend fun compositePrimarySecretRings(): List<ByteArray> =
        allKeys().filter { it.isKeyPair }.mapNotNull { compositeDecryptRing(it) }

    fun loadSecretKeyRing(fingerprint: String): PGPSecretKeyRing? {
        val armored = storedSecret(fingerprint) ?: return null
        runCatching { crypto.importArmoredKey(armored).secretKeyRing }.getOrNull()?.let { return it }
        // Android item 7 (#55): a v4 interop key carries an algo-35 subkey BouncyCastle cannot
        // parse, so the whole ring fails to load. Fall back to the BouncyCastle-parseable base
        // ring (Ed25519 primary + any classical subkey) so signing and classical decrypt still
        // work; the algo-35 subkey is opened through the raw paths (decryptionRawRings).
        val raw = runCatching { CompositeSigPacket.dearmor(armored) }.getOrNull() ?: return null
        if (!CompositeKeyFacade.hasV4Algo35Subkey(raw)) return null
        val base = CompositeKeyFacade.v4Algo35BaseBytes(raw) ?: return null
        return runCatching { PGPSecretKeyRing(base, BcKeyFingerprintCalculator()) }.getOrNull()
    }

    /**
     * 3.0.0: a v4 Ed25519 + algo-35 recipient's encryption material (Android
     * KeyRepository.loadV4Algo35Recipient, 4.5.0 item 14 / 4.6.0 item 17.1). Such a key is not a
     * BouncyCastle ring, so the encrypt paths carry it on the v4Algo35Recipients channel. The
     * newest algo-35 subkey the primary bound with a verified, unrevoked, unexpired binding,
     * under a usable primary. Null when the stored key has no such subkey.
     */
    suspend fun loadV4Algo35Recipient(fingerprint: String): V4Algo35Recipient? {
        val raw = rawPublicBytes(fingerprint) ?: return null
        if (!CompositeKeyFacade.hasV4Algo35Subkey(raw) || CompositeKeyFacade.isCompositePrimary(raw)) return null
        val bindings = CertificateBindings.analyze(raw) ?: return null
        val now = System.currentTimeMillis()
        val subBody = CompositeKeyFacade.v4Algo35SubkeyBodies(raw).lastOrNull { body ->
            if (!bindings.supported) return@lastOrNull true
            val fpHex = org.bouncycastle.util.encoders.Hex.toHexString(CompositeKeyFacade.v4Algo35SubkeyFingerprint(body))
            bindings.isUsableEncryptionKey(fpHex, now)
        } ?: return null
        return V4Algo35Recipient(
            CompositeKeyFacade.v4Algo35PublicMaterial(subBody),
            CompositeKeyFacade.v4Algo35SubkeyFingerprint(subBody)
        )
    }

    /** What an encrypt site gets for its selected recipients (Android ShareRecipients.Loaded). */
    class LoadedRecipients(
        val rings: List<PGPPublicKeyRing>,
        val v4Algo35: List<V4Algo35Recipient>,
        /** Selected fingerprints that gave no encryption key at all. */
        val unusable: List<String>
    ) {
        val isComplete: Boolean get() = unusable.isEmpty()
    }

    /**
     * 3.0.0: the ONE recipient loader every desktop encrypt site uses (GUI text and files,
     * folders, MIME bundles, watch folders, the CLI). A v4 algo-35 key goes on its own channel;
     * everything else loads through loadEncryptionRecipientRing, which also reaches a composite
     * ML-DSA key's ML-KEM subkey. The rule from Android 4.6.1 (#67): a selected recipient that
     * cannot be loaded stops the operation and is named; it is never dropped.
     */
    suspend fun loadRecipients(fingerprints: Collection<String>): LoadedRecipients {
        val rings = mutableListOf<PGPPublicKeyRing>()
        val v4 = mutableListOf<V4Algo35Recipient>()
        val unusable = mutableListOf<String>()
        for (fp in fingerprints) {
            loadV4Algo35Recipient(fp)?.let { v4.add(it); continue }
            val r = loadEncryptionRecipientRing(fp)
            if (r != null) rings.add(r) else unusable.add(fp)
        }
        return LoadedRecipients(rings, v4, unusable)
    }

    /** [loadRecipients], failing closed with an error that names every unusable key. */
    suspend fun requireRecipients(fingerprints: Collection<String>): LoadedRecipients {
        val loaded = loadRecipients(fingerprints)
        if (!loaded.isComplete) {
            val names = loaded.unusable.map { fp ->
                byFingerprint(fp)?.let { it.userID.ifBlank { it.shortFingerprint } } ?: fp.take(16)
            }
            throw RecipientLoadException(names)
        }
        return loaded
    }

    // ── Mutations (D2c — Android KeyRepository update section, ported) ──

    suspend fun setDefaultKey(fingerprint: String) {
        dao.getDefaultKey()?.let { old -> dao.update(old.copy(isDefault = false)) }
        byFingerprint(fingerprint)?.let { key -> dao.update(key.copy(isDefault = true)) }
    }

    suspend fun updateTrustLevel(fingerprint: String, trust: TrustLevel) {
        byFingerprint(fingerprint)?.let { key -> dao.update(key.copy(trustLevel = trust)) }
    }

    suspend fun updateNotes(fingerprint: String, notes: String?) {
        byFingerprint(fingerprint)?.let { key -> dao.update(key.copy(notes = notes)) }
    }

    /**
     * Apply a revocation — the Android applyRevocation sequence: fresh cert with the chosen
     * reason → apply to the public ring → persist ring (material store + entity armor cache) →
     * stamp the entity. Returns the armored cert. Throws RevocationError on crypto failure.
     */
    suspend fun applyRevocation(
        fingerprint: String,
        reason: RevocationReason,
        comment: String?,
        passphrase: String?
    ): String {
        val entity = byFingerprint(fingerprint)
            ?: throw IllegalStateException(tr("d_repo_err_key_not_found", fingerprint))
        if (!entity.isKeyPair) {
            throw RevocationError.UnsupportedKey(
                tr("d_repo_err_revoke_public_only")
            )
        }
        // 4.0.0 (Android 4.8.1 item 2): an ML-DSA key is revoked on its packets.
        if (entity.algorithm.isCompositeSign) {
            var certPacket: ByteArray? = null
            compositeSelfSigEdit(
                entity, passphrase,
                required = { RevocationError.PassphraseRequired() },
                invalid = { RevocationError.InvalidPassphrase() }
            ) { raw, pass ->
                val (ring, cert) = CompositePrimaryKeyGen.revokeKey(raw, reason.rfcCode, comment.orEmpty(), pass)
                certPacket = cert
                ring
            }
            val compositeCert = CompositeSigPacket.armor(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----",
                certPacket ?: ByteArray(0)
            )
            byFingerprint(fingerprint)?.let {
                dao.update(
                    it.copy(
                        isRevoked = true,
                        revokedAt = System.currentTimeMillis(),
                        revocationReason = reason,
                        revocationCertificate = compositeCert
                    )
                )
            }
            return compositeCert
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw RevocationError.UnsupportedKey(tr("d_repo_err_secret_ring_load", fingerprint))
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw RevocationError.UnsupportedKey(tr("d_repo_err_public_ring_load", fingerprint))

        val armoredCert = revocation.generateRevocationCertificate(
            secretKeyRing = secRing, reason = reason, comment = comment, passphrase = passphrase
        )
        val revokedRing = revocation.applyRevocation(pubRing, armoredCert)
        // 3.0.0 (Android 4.6.0 item 19): carry a v4 ML-KEM subkey BouncyCastle cannot see.
        val updatedArmored = storeCarriedPublic(fingerprint, revokedRing.encoded)
        dao.update(
            entity.copy(
                armoredPublicKey = updatedArmored,
                lastLocalEditAt = System.currentTimeMillis(),
                isRevoked = true,
                revokedAt = System.currentTimeMillis(),
                revocationReason = reason,
                revocationCertificate = armoredCert
            )
        )
        return armoredCert
    }

    suspend fun exportRevocationCertificate(fingerprint: String): String? =
        byFingerprint(fingerprint)?.revocationCertificate

    /**
     * Change a software key pair's expiration (null = never) — the Android
     * setKeyExpirationSoftware port: re-sign via the vendored KeyExpirationService, persist
     * both rings, stamp entity.expiresAt. Throws KeyExpirationService.ExpirationError.
     */
    suspend fun setKeyExpirationSoftware(
        fingerprint: String,
        expiresAtEpochSeconds: Long?,
        passphrase: String?
    ) {
        val entity = byFingerprint(fingerprint)
            ?: throw IllegalStateException(tr("d_repo_err_key_not_found", fingerprint))
        if (!entity.isKeyPair) {
            throw KeyExpirationService.ExpirationError.UnsupportedKey(
                tr("d_repo_err_expiry_public_only")
            )
        }
        if (entity.isCardBacked) {
            throw KeyExpirationService.ExpirationError.UnsupportedKey(
                tr("d_repo_err_expiry_card")
            )
        }
        // 4.0.0 (Android 4.8.1 item 1): an ML-DSA key's expiry is set on its packets, since Bouncy
        // Castle cannot load a composite primary. The primary's direct-key signature and each live
        // User ID's certification are replaced; the subkeys keep their own expiry, as on the other
        // keys here.
        if (entity.algorithm.isCompositeSign) {
            val stored = compositeSelfSigEdit(
                entity, passphrase,
                required = { KeyExpirationService.ExpirationError.PassphraseRequired() },
                invalid = { KeyExpirationService.ExpirationError.InvalidPassphrase() }
            ) { raw, pass ->
                CompositePrimaryKeyGen.setExpiry(raw, CompositePrimaryKeyGen.ExpiryTarget.Primary(), expiresAtEpochSeconds, pass)
            }
            byFingerprint(fingerprint)?.let { dao.update(it.copy(expiresAt = compositeExpiresAt(stored))) }
            return
        }
        val secRing = loadSecretKeyRing(fingerprint)
            ?: throw KeyExpirationService.ExpirationError.UnsupportedKey(
                tr("d_repo_err_secret_ring_load", fingerprint)
            )
        val pubRing = loadPublicKeyRing(fingerprint)
            ?: throw KeyExpirationService.ExpirationError.UnsupportedKey(
                tr("d_repo_err_public_ring_load", fingerprint)
            )

        val updated = keyExpiration.setExpirationSoftware(
            secretRing = secRing,
            publicRing = pubRing,
            expiresAtEpochSeconds = expiresAtEpochSeconds,
            passphrase = passphrase
        )
        // 3.0.0 (Android 4.6.0 item 19 follow-up): new bindings for any v4 ML-KEM subkey are made
        // FIRST, so a failure leaves the stored key untouched; then everything is stored with the
        // ML-KEM subkey carried over and its binding replaced.
        val v4Bindings = v4Algo35Bindings(fingerprint, secRing, passphrase, expiresAtEpochSeconds)
        // UpdatedRings.secretRing is nullable (the card path has none); guard like Android's
        // persistExpiration. The software path always produces one. The secret half is written
        // first, so a failure in between never leaves a public key the secret does not match.
        updated.secretRing?.let { storeCarriedSecret(fingerprint, it.encoded) }
        val armor = storeCarriedPublic(fingerprint, updated.publicRing.encoded)
        dao.update(
            entity.copy(
                armoredPublicKey = armor,
                expiresAt = expiresAtEpochSeconds?.let { it * 1000L },
                lastLocalEditAt = System.currentTimeMillis()
            )
        )
        if (v4Bindings.isNotEmpty()) {
            DesktopKeyEdits(this).applyV4Algo35Edits(fingerprint) { raw ->
                v4Bindings.fold(raw) { acc, (body, sig) ->
                    com.pgpony.android.crypto.pqc.V4Algo35Edit.edit(acc, body, replaceBinding = sig)
                }
            }
        }
    }

    /**
     * 4.0.0 (Android 4.8.1, KeyRepository.compositeSelfSigEdit): run a self-signature edit on a
     * composite ML-DSA key pair through CompositePrimaryKeyGen, then store the ring and its public
     * copy and refresh the row's cached armor. The edit leaves the key packets as they are, so a
     * protected key stays protected under its own passphrase. [required] and [invalid] make the
     * caller's own passphrase errors; any other failure of [edit] reaches the caller as it is.
     * Returns the stored secret ring.
     */
    internal suspend fun compositeSelfSigEdit(
        entity: PGPKeyEntity,
        passphrase: String?,
        required: () -> Exception,
        invalid: () -> Exception,
        edit: (ByteArray, CharArray?) -> ByteArray
    ): ByteArray {
        val fp = entity.fingerprint
        val raw = rawSecretBytes(fp) ?: throw IllegalStateException(tr("d_repo_err_secret_ring_load", fp))
        val isProtected = CompositeKeyFacade.isProtected(raw)
        val pass = passphrase?.takeIf { it.isNotEmpty() }?.toCharArray()
        if (isProtected && pass == null) throw required()
        // The passphrase is checked only after a failure, so a good one costs a single unlock.
        fun passphraseOpens(): Boolean =
            runCatching { CompositeKeyFacade.parse(raw, pass).compositeSecret != null }.getOrDefault(false)
        val updated = try {
            edit(raw, if (isProtected) pass else null)
        } catch (e: Exception) {
            if (isProtected && !passphraseOpens()) throw invalid()
            throw e
        }
        // Every new signature must verify: sanitize may drop no more of the edited key than of the
        // key as it was. A wrong passphrase that unlocks to the wrong secret (the old CFB
        // protection has no integrity check) signs with it, and those signatures fail here.
        val before = CompositeKeyFacade.publicRingOf(raw)
        val fresh = CompositeKeyFacade.publicRingOf(updated)
        val dropped = { r: ByteArray -> r.size - CertificateBindings.sanitized(r).size }
        if (dropped(fresh) > dropped(before)) {
            if (isProtected) throw invalid()
            throw IllegalStateException(tr("encdec_verify_composite_invalid"))
        }
        val publicRing = mergedCompositePublic(fp, fresh)
        // The secret half first, so a failure in between never leaves a public key the secret
        // does not match.
        materials.storeSecret(
            fp,
            CompositeSigPacket.armor("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", updated)
        )
        val armor = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", publicRing
        )
        materials.storePublic(fp, armor)
        dao.update((byFingerprint(fp) ?: entity).copy(armoredPublicKey = armor, lastLocalEditAt = System.currentTimeMillis()))
        return updated
    }

    /**
     * 4.0.0 (Android 4.8.1): the public copy to store after an edit to a composite key. The stored
     * copy can hold what the secret ring lacks (a subkey or User ID merged in from another copy,
     * other people's certifications, revocations), so the edited copy [fresh] is merged into it
     * instead of written over it. Not for an edit that takes something out: the merge would put
     * it back.
     */
    internal suspend fun mergedCompositePublic(fingerprint: String, fresh: ByteArray): ByteArray {
        val stored = rawPublicBytes(fingerprint)
        if (stored == null || stored.isEmpty()) return fresh
        val merged = CertificateMerge.merge(stored = fresh, fetched = stored, isKeyPair = true)
        return CompositePrimaryKeyGen.withMissingComponents(merged, stored)
    }

    /** A composite key's own expiry, epoch ms, from its newest direct-key signature. */
    private fun compositeExpiresAt(ring: ByteArray): Long? = runCatching {
        val info = CompositeKeyFacade.parse(ring)
        info.expirationSeconds?.let { info.creationTimeMillis + it * 1000L }
    }.getOrNull()

    private suspend fun v4Algo35Bindings(
        fingerprint: String,
        secRing: PGPSecretKeyRing,
        passphrase: String?,
        expiresAtEpochSeconds: Long?
    ): List<Pair<ByteArray, ByteArray>> {
        val raw = rawPublicBytes(fingerprint) ?: return emptyList()
        val bodies = com.pgpony.android.crypto.pqc.V4Algo35Edit.publicBodies(raw)
        if (bodies.isEmpty()) return emptyList()
        val priv = try {
            SecretKeyUnlock.extract(secRing.secretKey, (passphrase ?: "").toCharArray())
                ?: throw KeyExpirationService.ExpirationError.UnsupportedKey(tr("d_repo_err_secret_ring_load", fingerprint))
        } catch (e: org.bouncycastle.openpgp.PGPException) {
            throw if (passphrase.isNullOrEmpty()) KeyExpirationService.ExpirationError.PassphraseRequired()
            else KeyExpirationService.ExpirationError.InvalidPassphrase()
        }
        return bodies.map { body ->
            body to com.pgpony.android.crypto.pqc.V4Algo35Edit.binding(secRing, priv, body, expiresAtEpochSeconds)
        }
    }

    /** Store edited public octets armored as-is, carrying a v4 ML-KEM subkey. Returns the armor. */
    private suspend fun storeCarriedPublic(fingerprint: String, bytes: ByteArray): String {
        val armor = CompositeSigPacket.armor(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----",
            com.pgpony.android.crypto.pqc.V4Algo35Carry.carry(rawPublicBytes(fingerprint), bytes)
        )
        materials.storePublic(fingerprint, armor)
        return armor
    }

    private fun storeCarriedSecret(fingerprint: String, bytes: ByteArray) {
        materials.storeSecret(
            fingerprint,
            CompositeSigPacket.armor(
                "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----",
                com.pgpony.android.crypto.pqc.V4Algo35Carry.carry(rawSecretBytes(fingerprint), bytes)
            )
        )
    }

    // ── Export / delete ─────────────────────────────────────────────────

    suspend fun exportArmoredPublicKey(fingerprint: String): String? =
        materials.loadPublic(fingerprint) ?: byFingerprint(fingerprint)?.armoredPublicKey

    /** The user-facing export variant (armor Comment header per settings) — Android's
     *  ForSharing path, reused for copy/share/save surfaces. */
    suspend fun exportArmoredPublicKeyForSharing(fingerprint: String): String? {
        val armor = exportArmoredPublicKey(fingerprint) ?: return null
        // A composite or v4 algo-35 key would lose packets in a BouncyCastle round trip; share
        // the stored armor as it is.
        val raw = runCatching { CompositeSigPacket.dearmor(armor) }.getOrNull()
        if (raw != null && (CompositeKeyFacade.isCompositePrimary(raw) || CompositeKeyFacade.hasV4Algo35Subkey(raw))) {
            return armor
        }
        val ring = runCatching { crypto.importArmoredKey(armor).publicKeyRing }.getOrNull()
            ?: return armor
        return runCatching { crypto.exportArmoredPublicKeyForSharing(ring) }.getOrDefault(armor)
    }

    fun exportArmoredPrivateKey(fingerprint: String): String? = storedSecret(fingerprint)

    /**
     * 4.0.0 (Android 4.8.5 item 3, KeyRepository.canExportSubkeysOnly): can this key pair be
     * exported with only its subkeys' secrets? See the vendored SubkeysOnlyExport for which keys
     * can: a v4 or v6 primary that is not ML-DSA and holds its secret here, with at least one
     * subkey that holds its secret here too.
     */
    fun canExportSubkeysOnly(fingerprint: String): Boolean = runCatching {
        val binary = rawSecretBytes(fingerprint) ?: return@runCatching false
        com.pgpony.android.crypto.SubkeysOnlyExport.canExport(binary)
    }.getOrDefault(false)

    /**
     * 4.0.0 (Android 4.8.5 item 3, KeyRepository.exportArmoredSubkeysOnly): the secret key export
     * with the primary key's secret left out, as `gpg --export-secret-subkeys` writes it. The
     * export is made as usual first (as stored, or for GnuPG with [gpgCompat]), then the
     * primary's secret is replaced by a GNU stub; each subkey keeps the protection it has. Null
     * when the key cannot be exported this way.
     */
    fun exportArmoredSubkeysOnly(fingerprint: String, exportPassphrase: String?, gpgCompat: Boolean): String? {
        val armored = (
            if (gpgCompat) exportArmoredPrivateKeyGpgCompat(fingerprint, exportPassphrase)
            else exportArmoredPrivateKey(fingerprint)
        ) ?: return null
        val binary = runCatching { CompositeSigPacket.dearmor(armored) }.getOrNull() ?: return null
        val stubbed = com.pgpony.android.crypto.SubkeysOnlyExport.stubPrimary(binary) ?: return null
        return CompositeSigPacket.armor(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", stubbed
        )
    }

    /** issue #2 symptom D: export a composite secret in GnuPG's native format
     *  so gpg 2.5.x / GPG4WIN can import it. [exportPassphrase] both unlocks a
     *  protected source and, when non-blank, AES-128-OCB protects the export. */
    fun exportArmoredPrivateKeyGpgCompat(fingerprint: String, exportPassphrase: String?): String? {
        val armor = storedSecret(fingerprint) ?: return null
        val ring = runCatching { crypto.importArmoredKey(armor).secretKeyRing }.getOrNull() ?: return null
        val source = if (crypto.isPassphraseProtected(ring)) exportPassphrase else null
        val protect = exportPassphrase?.takeIf { it.isNotBlank() }
        return runCatching { crypto.exportArmoredPrivateKeyGpgCompat(ring, source, protect) }.getOrNull()
    }

    // ── Key detail (D2b read view) ──────────────────────────────────────

    data class SubkeyInfo(
        val isPrimary: Boolean,
        val keyIdHex: String,
        val fingerprintHex: String,
        val algorithmLabel: String,
        val capabilitiesLabel: String,
        val createdAtMs: Long,
        val expiresAtMs: Long?
    )

    /**
     * Parse the stored public armor into per-key rows (primary first) using the same vendored
     * helpers Android's key detail relies on: detectAlgorithm, SubkeyCapability (self-sig key
     * flags with heuristic fallback), fingerprintHex.
     */
    suspend fun subkeyInfos(fingerprint: String): List<SubkeyInfo> {
        val armor = exportArmoredPublicKey(fingerprint) ?: return emptyList()
        val ring = runCatching { crypto.importArmoredKey(armor).publicKeyRing }.getOrNull()
            ?: return emptyList()
        val infos = mutableListOf<SubkeyInfo>()
        // 4.0.0 (Android 4.8.1 item 6, #120): a subkey's expiry from its newest verified binding.
        val report = rawPublicBytes(fingerprint)?.let { runCatching { CertificateBindings.analyze(it) }.getOrNull() }
        for (pubKey in ring.publicKeys) {
            val algo = crypto.detectAlgorithm(pubKey)
            val isPrimaryKey = com.pgpony.android.crypto.BcPqcCompat.isMasterKey(pubKey)
            val capsBits = SubkeyCapability.fromPgpPublicKey(pubKey, algo, isPrimaryKey)
            val createdMs = pubKey.creationTime.time
            val bcExpiresMs = pubKey.validSeconds.takeIf { it > 0 }?.let { createdMs + it * 1000L }
            val expiresMs = if (isPrimaryKey) bcExpiresMs
            else com.pgpony.android.crypto.SubkeyAdmission.shownExpiry(report, crypto.fingerprintHex(pubKey), bcExpiresMs)
            infos += SubkeyInfo(
                isPrimary = com.pgpony.android.crypto.BcPqcCompat.isMasterKey(pubKey),
                keyIdHex = String.format("%016X", pubKey.keyID),
                fingerprintHex = crypto.fingerprintHex(pubKey),
                algorithmLabel = algo.displayName,
                capabilitiesLabel = SubkeyCapability.displayString(capsBits),
                createdAtMs = createdMs,
                expiresAtMs = expiresMs
            )
        }
        return infos.sortedByDescending { it.isPrimary }
    }

    suspend fun deleteByFingerprint(fingerprint: String) {
        byFingerprint(fingerprint)?.let { dao.delete(it) }
        // The material is shared by every row with this fingerprint; a binned row keeps it.
        if (byFingerprintAnyState(fingerprint) == null) materials.delete(fingerprint)
    }

    // ── D1 → D2a store migration ────────────────────────────────────────

    /**
     * One-shot import of the D1 bootstrap store (keyring.json: metadata + full armored blocks).
     * Once imported the file is overwritten and deleted, so this never runs twice and no copy of
     * the armored secret keys stays beside the database. An entry that did not import (it failed,
     * or its secret waits for a passphrase) is kept in the file, alone, and tried again at the
     * next start, so a key is never lost with the file. Versions before 3.0.0 renamed it to
     * keyring.json.migrated and kept it; such a file is removed here too. Returns null when
     * there was nothing to migrate.
     */
    suspend fun migrateLegacyJson(file: Path): ImportReport? {
        OwnerOnlyPaths.wipe(file.resolveSibling(file.fileName.toString() + ".migrated"))
        if (!Files.exists(file)) return null
        val entries = runCatching {
            Json { ignoreUnknownKeys = true }
                .decodeFromString<List<LegacyJsonKey>>(Files.readString(file))
        }.getOrElse { return null }
        if (entries.isEmpty()) {
            OwnerOnlyPaths.wipe(file)
            return null
        }
        val inserted = HashSet<String>()
        val left = ArrayList<LegacyJsonKey>()
        var report = ImportReport(0, 0, 0, 0)
        for (entry in entries) {
            val r = importBlocks(splitKeys(entry.armored), inserted)
            if (r.failed > 0 || r.pending.isNotEmpty()) left += entry
            report = ImportReport(
                report.inserted + r.inserted, report.upgraded + r.upgraded, report.already + r.already,
                report.failed + r.failed, report.merged + r.merged,
                report.pending + r.pending, report.refused + r.refused
            )
        }
        if (left.isEmpty()) {
            OwnerOnlyPaths.wipe(file)
        } else {
            OwnerOnlyPaths.writeAtomically(
                file,
                Json.encodeToString(kotlinx.serialization.builtins.ListSerializer(LegacyJsonKey.serializer()), left)
                    .toByteArray(Charsets.UTF_8)
            )
        }
        return report
    }

    @Serializable
    private data class LegacyJsonKey(val fingerprint: String, val armored: String)

    companion object {
        private const val TAG_SECRET_KEY = 5
        private const val TAG_PUBLIC_KEY = 6
        private const val TAG_TRUST = 12

        /** Android KeyDeduplicationService.isExpiryDowngrade (item 24): a fetched copy that
         *  removes (null) or shortens a primary expiry the row already has. */
        internal fun isExpiryDowngrade(existingExpiresAtMs: Long?, fetchedExpiresAtMs: Long?): Boolean {
            val existing = existingExpiresAtMs ?: return false
            return fetchedExpiresAtMs == null || fetchedExpiresAtMs < existing
        }

        /**
         * #13: armor as Windows tools save it. A GnuPG text export written out in text
         * mode on Windows ends its lines in CR CR LF, and BouncyCastle's ArmoredInputStream
         * rejects that ("invalid armor") as soon as the block carries an armor header such as
         * "Version: GnuPG v1". Without a header the same text parses, which is why deleting the
         * header line looked like the fix. A leading UTF-8 BOM makes it read nothing at all.
         * Neither is part of the armored data, so line endings become LF and the BOM is dropped
         * before any parser sees the text.
         */
        internal fun normalizeArmor(text: String): String {
            val noBom = text.removePrefix("\uFEFF")
            if (noBom.indexOf('\r') < 0) return noBom
            return noBom.replace(CR_RUN_LF, "\n").replace('\r', '\n')
        }

        private val CR_RUN_LF = Regex("\r+\n")

        /** [normalizeArmor] for file bytes. Input that does not start out armored is returned as is. */
        internal fun normalizeArmorBytes(data: ByteArray): ByteArray {
            val head = data.take(64).toByteArray().toString(Charsets.ISO_8859_1)
            if (!head.contains("-----BEGIN PGP")) return data
            val text = data.toString(Charsets.UTF_8)
            val normalized = normalizeArmor(text)
            return if (normalized == text) data else normalized.toByteArray(Charsets.UTF_8)
        }

        /** Split concatenated armored blocks; tolerant of surrounding prose (e.g. email bodies). */
        fun splitArmoredBlocks(text: String): List<String> {
            val begin = Regex("-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----")
            val blocks = mutableListOf<String>()
            var searchFrom = 0
            while (true) {
                val start = begin.find(text, searchFrom) ?: break
                val endMarker = "-----END PGP ${start.groupValues[1]} KEY BLOCK-----"
                val end = text.indexOf(endMarker, start.range.first)
                if (end < 0) break
                blocks += text.substring(start.range.first, end + endMarker.length)
                searchFrom = end + endMarker.length
            }
            return blocks
        }
    }
}
