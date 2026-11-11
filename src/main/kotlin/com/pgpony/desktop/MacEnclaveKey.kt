// MacEnclaveKey.kt
// PGPony Desktop 4.0.0 (plan section 1): P-256 keys held by the Mac's Secure Enclave, through
// Security.framework. Nothing to install: JNA calls the system frameworks.
//
// How a key is held (decided Nov 10: the keychain, as the plan first said):
//   * The Secure Enclave makes the key. macOS keeps it, wrapped so that only this Mac's Enclave
//     can use it, as a permanent item in the data protection keychain, found again by its
//     application tag (the name the store gives it).
//   * The data protection keychain is only open to an app signed with an application identifier
//     and a keychain access group that a provisioning profile authorises. So permanent keys
//     work from the signed release build and from nothing else: a dev build and `gradlew test`
//     get errSecMissingEntitlement (-34018). isAvailable() says so before anything is tried.
//   * A key that is NOT permanent needs no entitlement. The Enclave makes it, it lives as long
//     as its handle and is stored nowhere. The tests use that (generateEphemeral) to run the
//     real Enclave from a dev build, so everything here but the keychain calls is checked by
//     `gradlew test -DrunTpm=true` on a Mac.
//
// An Enclave key can both sign and do key agreement, but the store keeps two keys per OpenPGP
// key as on Windows, and each is held to its one use here.
//
// Three facts this file depends on, from Apple's documentation:
//   * kSecKeyAlgorithmECDSASignatureDigestX962SHA256 signs a 32 octet digest as given and
//     returns the signature as DER, which is turned into r then s here.
//   * kSecKeyAlgorithmECDHKeyExchangeStandard returns the shared X coordinate with no KDF.
//   * SecKeyCopyExternalRepresentation of a P-256 public key is 04, X, Y: the point as is.
//
// Keys are made with kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: usable once the user has
// logged in after a restart, including while the screen is locked (the ssh-agent keeps working),
// and never part of a backup or another Mac. No Touch ID or password prompt yet, as on Windows
// and Linux: that is the optional PIN stage.

package com.pgpony.desktop

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.NativeLibrary
import com.sun.jna.Pointer
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence

/** CoreFoundation, the calls used here. CFIndex is a Long on every Mac this runs on. */
@Suppress("FunctionName")
private interface CoreFoundationLib : Library {
    fun CFRelease(cf: Pointer)
    fun CFDataCreate(allocator: Pointer?, bytes: ByteArray, length: Long): Pointer?
    fun CFDataGetLength(data: Pointer): Long
    fun CFDataGetBytePtr(data: Pointer): Pointer?
    fun CFStringCreateWithCString(allocator: Pointer?, cStr: String, encoding: Int): Pointer?
    fun CFNumberCreate(allocator: Pointer?, type: Long, value: IntByReference): Pointer?
    fun CFDictionaryCreateMutable(allocator: Pointer?, capacity: Long, keyCallBacks: Pointer, valueCallBacks: Pointer): Pointer?
    fun CFDictionarySetValue(dict: Pointer, key: Pointer, value: Pointer)
    fun CFErrorGetCode(error: Pointer): Long
}

/** Security.framework, the calls used here. OSStatus is an Int: zero is success. */
@Suppress("FunctionName")
private interface SecurityLib : Library {
    fun SecKeyCreateRandomKey(parameters: Pointer, error: PointerByReference): Pointer?
    fun SecKeyCopyPublicKey(key: Pointer): Pointer?
    fun SecKeyCopyExternalRepresentation(key: Pointer, error: PointerByReference): Pointer?
    fun SecKeyCreateWithData(keyData: Pointer, attributes: Pointer, error: PointerByReference): Pointer?
    fun SecKeyCreateSignature(key: Pointer, algorithm: Pointer, dataToSign: Pointer, error: PointerByReference): Pointer?
    fun SecKeyCopyKeyExchangeResult(privateKey: Pointer, algorithm: Pointer, publicKey: Pointer, parameters: Pointer, error: PointerByReference): Pointer?
    fun SecAccessControlCreateWithFlags(allocator: Pointer?, protection: Pointer, flags: Long, error: PointerByReference): Pointer?
    fun SecItemCopyMatching(query: Pointer, result: PointerByReference): Int
    fun SecItemDelete(query: Pointer): Int
    fun SecTaskCreateFromSelf(allocator: Pointer?): Pointer?
    fun SecTaskCopyValueForEntitlement(task: Pointer, entitlement: Pointer, error: PointerByReference?): Pointer?
}

object MacEnclave {

    private const val ENTITLEMENT = "keychain-access-groups"

    private const val CF_STRING_ENCODING_UTF8 = 0x08000100
    private const val CF_NUMBER_SINT32 = 3L
    private const val ACCESS_CONTROL_PRIVATE_KEY_USAGE = 1L shl 30

    private const val ERR_SEC_ITEM_NOT_FOUND = -25300
    private const val ERR_SEC_MISSING_ENTITLEMENT = -34018
    private const val ERR_SEC_USER_CANCELED = -128
    private const val ERR_SEC_AUTH_FAILED = -25293
    private const val ERR_SEC_INTERACTION_NOT_ALLOWED = -25308
    private const val ERR_SEC_DUPLICATE_ITEM = -25299

    /** True on macOS. Whether keys can be kept is only known by asking: see [isAvailable]. */
    fun isSupported(): Boolean = System.getProperty("os.name").orEmpty().startsWith("Mac", ignoreCase = true)

    private val cf: CoreFoundationLib by lazy { Native.load("CoreFoundation", CoreFoundationLib::class.java) }
    private val sec: SecurityLib by lazy { Native.load("Security", SecurityLib::class.java) }
    private val cfSymbols: NativeLibrary by lazy { NativeLibrary.getInstance("CoreFoundation") }
    private val secSymbols: NativeLibrary by lazy { NativeLibrary.getInstance("Security") }

    /**
     * True when this process is signed with a keychain access group, which permanent Enclave
     * keys need. False for a dev build, a test run and an unsigned dmg.
     */
    fun isEntitled(): Boolean = entitled

    private val entitled: Boolean by lazy {
        if (!isSupported()) return@lazy false
        runCatching {
            CfScope().use { scope ->
                val task = scope.own(sec.SecTaskCreateFromSelf(null)) ?: return@use false
                val value = sec.SecTaskCopyValueForEntitlement(task, scope.string(ENTITLEMENT), null)
                if (value != null) cf.CFRelease(value)
                value != null
            }
        }.getOrDefault(false)
    }

    /** True when this Mac has a Secure Enclave that makes a key (Apple silicon, or Intel with a T2 chip). */
    fun hasEnclave(): Boolean = enclave

    private val enclave: Boolean by lazy {
        if (!isSupported()) return@lazy false
        runCatching { generateEphemeral(PlatformKeyUse.SIGN).close() }.isSuccess
    }

    /** True when keys can be made and kept: a Secure Enclave, and a build signed for the keychain. */
    fun isAvailable(): Boolean = isSupported() && isEntitled() && hasEnclave()

    /**
     * Makes a new key in the Secure Enclave, kept in the keychain under [name]. Fails with
     * PlatformKeyException when [name] is taken: a key is never replaced without being asked.
     */
    fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey {
        requireEntitled()
        if (exists(name)) throw PlatformKeyException("a key with this name is already in the keychain")
        CfScope().use { scope ->
            val key = scope.own(createKey(scope, permanentName = name))
            return MacEnclaveKey(name, use, publicPoint(scope, key))
        }
    }

    /** The key kept under [name]. PlatformKeyException.KeyMissing when the keychain has none. */
    fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey =
        withKey(name) { scope, key -> MacEnclaveKey(name, use, publicPoint(scope, key)) }

    /** True when a key is kept under [name]. */
    fun exists(name: String): Boolean = try {
        withKey(name) { _, _ -> }
        true
    } catch (e: PlatformKeyException.KeyMissing) {
        false
    }

    /** Deletes the key under [name] from the keychain. A name with no key is not an error. */
    fun delete(name: String) {
        requireEntitled()
        CfScope().use { scope ->
            val status = sec.SecItemDelete(query(scope, name, returnRef = false))
            if (status != 0 && status != ERR_SEC_ITEM_NOT_FOUND) throw failure(status, "delete the key")
        }
    }

    internal fun sign(name: String, digest: ByteArray): ByteArray = withKey(name) { scope, key -> signWith(scope, key, digest) }

    internal fun agree(name: String, peerPoint: ByteArray): ByteArray = withKey(name) { scope, key -> agreeWith(scope, key, peerPoint) }

    /**
     * A key the Enclave makes and nothing stores: gone when closed. Needs no entitlement, so the
     * tests and [hasEnclave] can run the real chip from any build. Never used for a user's key.
     */
    internal fun generateEphemeral(use: PlatformKeyUse): EphemeralEnclaveKey {
        if (!isSupported()) throw PlatformKeyException.Unavailable("Secure Enclave keys need macOS")
        CfScope().use { scope ->
            val key = createKey(scope, permanentName = null)
            return try {
                EphemeralEnclaveKey(key, use, publicPoint(scope, key))
            } catch (e: Throwable) {
                cf.CFRelease(key)
                throw e
            }
        }
    }

    internal fun release(key: Pointer) = cf.CFRelease(key)

    // ── the Enclave's operations, on a key handle ──

    private fun createKey(scope: CfScope, permanentName: String?): Pointer {
        val error = PointerByReference()
        val access = scope.own(
            sec.SecAccessControlCreateWithFlags(
                null, secConstant("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"), ACCESS_CONTROL_PRIVATE_KEY_USAGE, error
            )
        ) ?: throw failure(errorCode(error), "set up the key's protection")

        val privateAttrs = scope.dictionary(
            secConstant("kSecAttrIsPermanent") to if (permanentName != null) cfConstant("kCFBooleanTrue") else cfConstant("kCFBooleanFalse"),
            secConstant("kSecAttrAccessControl") to access
        )
        if (permanentName != null) {
            cf.CFDictionarySetValue(privateAttrs, secConstant("kSecAttrApplicationTag"), scope.data(permanentName.toByteArray(Charsets.UTF_8)))
            cf.CFDictionarySetValue(privateAttrs, secConstant("kSecAttrLabel"), scope.string(permanentName))
        }
        val parameters = scope.dictionary(
            secConstant("kSecAttrKeyType") to secConstant("kSecAttrKeyTypeECSECPrimeRandom"),
            secConstant("kSecAttrKeySizeInBits") to scope.number(256),
            secConstant("kSecAttrTokenID") to secConstant("kSecAttrTokenIDSecureEnclave"),
            secConstant("kSecPrivateKeyAttrs") to privateAttrs
        )
        if (permanentName != null) {
            cf.CFDictionarySetValue(parameters, secConstant("kSecUseDataProtectionKeychain"), cfConstant("kCFBooleanTrue"))
        }
        return sec.SecKeyCreateRandomKey(parameters, error) ?: throw failure(errorCode(error), "make the key")
    }

    internal fun publicPoint(scope: CfScope, key: Pointer): ByteArray {
        val public = scope.own(sec.SecKeyCopyPublicKey(key)) ?: throw PlatformKeyException("the Secure Enclave key has no public key")
        val error = PointerByReference()
        val data = scope.own(sec.SecKeyCopyExternalRepresentation(public, error)) ?: throw failure(errorCode(error), "read the public key")
        return P256.requirePoint(bytes(data))
    }

    internal fun signWith(scope: CfScope, key: Pointer, digest: ByteArray): ByteArray {
        require(digest.size == P256.COORDINATE_LENGTH) { "a SHA-256 digest is 32 octets" }
        val error = PointerByReference()
        val signature = scope.own(
            sec.SecKeyCreateSignature(key, secConstant("kSecKeyAlgorithmECDSASignatureDigestX962SHA256"), scope.data(digest), error)
        ) ?: throw failure(errorCode(error), "sign")
        return derToRaw(bytes(signature))
    }

    internal fun agreeWith(scope: CfScope, key: Pointer, peerPoint: ByteArray): ByteArray {
        P256.requirePoint(peerPoint)
        val error = PointerByReference()
        val peerAttrs = scope.dictionary(
            secConstant("kSecAttrKeyType") to secConstant("kSecAttrKeyTypeECSECPrimeRandom"),
            secConstant("kSecAttrKeyClass") to secConstant("kSecAttrKeyClassPublic"),
            secConstant("kSecAttrKeySizeInBits") to scope.number(256)
        )
        val peer = scope.own(sec.SecKeyCreateWithData(scope.data(peerPoint), peerAttrs, error))
            ?: throw PlatformKeyException("the sender's public key is not a point on P-256 (status ${errorCode(error)})")
        val secret = scope.own(
            sec.SecKeyCopyKeyExchangeResult(key, secConstant("kSecKeyAlgorithmECDHKeyExchangeStandard"), peer, scope.dictionary(), error)
        ) ?: throw failure(errorCode(error), "do the key agreement")
        return P256.fixed(bytes(secret))
    }

    /** A DER ECDSA signature, SEQUENCE { INTEGER r, INTEGER s }, as r then s, 32 octets each. */
    internal fun derToRaw(der: ByteArray): ByteArray {
        val sequence = try {
            ASN1Sequence.getInstance(der)
        } catch (e: Exception) {
            throw PlatformKeyException("the Secure Enclave returned a signature that is not DER", e)
        }
        if (sequence.size() != 2) throw PlatformKeyException("the Secure Enclave returned a signature of ${sequence.size()} parts")
        return try {
            val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).positiveValue
            val s = ASN1Integer.getInstance(sequence.getObjectAt(1)).positiveValue
            P256.fixed(r.toByteArray()) + P256.fixed(s.toByteArray())
        } catch (e: IllegalArgumentException) {
            throw PlatformKeyException("the Secure Enclave returned a signature that is not for P-256", e)
        }
    }

    // ── the keychain ──

    private fun requireEntitled() {
        if (!isSupported()) throw PlatformKeyException.Unavailable("Secure Enclave keys need macOS")
        if (!isEntitled()) throw PlatformKeyException.Unavailable(NOT_SIGNED)
    }

    private fun query(scope: CfScope, name: String, returnRef: Boolean): Pointer {
        val query = scope.dictionary(
            secConstant("kSecClass") to secConstant("kSecClassKey"),
            secConstant("kSecAttrKeyClass") to secConstant("kSecAttrKeyClassPrivate"),
            secConstant("kSecAttrKeyType") to secConstant("kSecAttrKeyTypeECSECPrimeRandom"),
            secConstant("kSecAttrApplicationTag") to scope.data(name.toByteArray(Charsets.UTF_8)),
            secConstant("kSecUseDataProtectionKeychain") to cfConstant("kCFBooleanTrue")
        )
        if (returnRef) cf.CFDictionarySetValue(query, secConstant("kSecReturnRef"), cfConstant("kCFBooleanTrue"))
        return query
    }

    private fun <T> withKey(name: String, block: (scope: CfScope, key: Pointer) -> T): T {
        requireEntitled()
        return CfScope().use { scope ->
            val result = PointerByReference()
            val status = sec.SecItemCopyMatching(query(scope, name, returnRef = true), result)
            if (status != 0) throw failure(status, "find the key")
            val key = scope.own(result.value) ?: throw PlatformKeyException.KeyMissing("the keychain returned no key")
            block(scope, key)
        }
    }

    // ── CoreFoundation plumbing ──

    /** Everything made inside one call, released together when it ends. */
    internal class CfScope : AutoCloseable {
        private val owned = ArrayList<Pointer>()

        fun <T : Pointer?> own(ref: T): T {
            if (ref != null) owned += ref
            return ref
        }

        fun data(bytes: ByteArray): Pointer =
            own(cf.CFDataCreate(null, bytes, bytes.size.toLong())) ?: throw PlatformKeyException("out of memory")

        fun string(text: String): Pointer =
            own(cf.CFStringCreateWithCString(null, text, CF_STRING_ENCODING_UTF8)) ?: throw PlatformKeyException("out of memory")

        fun number(value: Int): Pointer =
            own(cf.CFNumberCreate(null, CF_NUMBER_SINT32, IntByReference(value))) ?: throw PlatformKeyException("out of memory")

        fun dictionary(vararg entries: Pair<Pointer, Pointer>): Pointer {
            val dict = own(
                cf.CFDictionaryCreateMutable(
                    null, 0,
                    cfSymbols.getGlobalVariableAddress("kCFTypeDictionaryKeyCallBacks"),
                    cfSymbols.getGlobalVariableAddress("kCFTypeDictionaryValueCallBacks")
                )
            ) ?: throw PlatformKeyException("out of memory")
            entries.forEach { (key, value) -> cf.CFDictionarySetValue(dict, key, value) }
            return dict
        }

        override fun close() {
            owned.asReversed().forEach { cf.CFRelease(it) }
            owned.clear()
        }
    }

    private fun bytes(data: Pointer): ByteArray {
        val length = cf.CFDataGetLength(data).toInt()
        if (length == 0) return ByteArray(0)
        return cf.CFDataGetBytePtr(data)?.getByteArray(0, length) ?: ByteArray(0)
    }

    /** A constant the frameworks export as a pointer (kSecAttrKeyType, kCFBooleanTrue). */
    private fun secConstant(name: String): Pointer = secSymbols.getGlobalVariableAddress(name).getPointer(0)
    private fun cfConstant(name: String): Pointer = cfSymbols.getGlobalVariableAddress(name).getPointer(0)

    /** Takes the code out of a CFError the framework handed back, and releases it. */
    private fun errorCode(error: PointerByReference): Int {
        val ref = error.value ?: return 0
        val code = cf.CFErrorGetCode(ref).toInt()
        cf.CFRelease(ref)
        return code
    }

    private const val NOT_SIGNED =
        "keys in the Secure Enclave need the signed PGPony app: this copy is not signed for the keychain"

    private fun failure(status: Int, doing: String): PlatformKeyException {
        val message = "the Secure Enclave could not $doing (status $status)"
        return when (status) {
            ERR_SEC_ITEM_NOT_FOUND -> PlatformKeyException.KeyMissing(message)
            ERR_SEC_MISSING_ENTITLEMENT -> PlatformKeyException.Unavailable("$NOT_SIGNED (status $status)")
            ERR_SEC_USER_CANCELED, ERR_SEC_AUTH_FAILED, ERR_SEC_INTERACTION_NOT_ALLOWED -> PlatformKeyException.NotAuthorized(message)
            ERR_SEC_DUPLICATE_ITEM -> PlatformKeyException("a key with this name is already in the keychain (status $status)")
            else -> PlatformKeyException(message)
        }
    }
}

/** One key in the keychain, by its name. Found again for each operation, so a deleted key is missing, not stale. */
private class MacEnclaveKey(
    private val name: String,
    private val use: PlatformKeyUse,
    override val publicPoint: ByteArray
) : PlatformPrivateKey {

    override fun sign(digest: ByteArray): ByteArray {
        if (use != PlatformKeyUse.SIGN) throw PlatformKeyException("this Secure Enclave key does key agreement, it does not sign")
        return MacEnclave.sign(name, digest)
    }

    override fun agree(peerPoint: ByteArray): ByteArray {
        if (use != PlatformKeyUse.AGREE) throw PlatformKeyException("this Secure Enclave key signs, it does not do key agreement")
        return MacEnclave.agree(name, peerPoint)
    }
}

/** A key the Enclave holds only while this object is open. For the tests and the Enclave check. */
internal class EphemeralEnclaveKey(
    private val key: Pointer,
    private val use: PlatformKeyUse,
    override val publicPoint: ByteArray
) : PlatformPrivateKey, AutoCloseable {

    private var open = true

    override fun sign(digest: ByteArray): ByteArray {
        if (use != PlatformKeyUse.SIGN) throw PlatformKeyException("this Secure Enclave key does key agreement, it does not sign")
        check(open) { "the key was closed" }
        return MacEnclave.CfScope().use { scope -> MacEnclave.signWith(scope, key, digest) }
    }

    override fun agree(peerPoint: ByteArray): ByteArray {
        if (use != PlatformKeyUse.AGREE) throw PlatformKeyException("this Secure Enclave key signs, it does not do key agreement")
        check(open) { "the key was closed" }
        return MacEnclave.CfScope().use { scope -> MacEnclave.agreeWith(scope, key, peerPoint) }
    }

    override fun close() {
        if (open) {
            open = false
            MacEnclave.release(key)
        }
    }
}

/** The Mac's Secure Enclave (the binding above). */
object MacEnclaveProvider : PlatformKeyProvider {
    override val id = "mac-enclave"
    override val chipName = "Secure Enclave"
    override fun isAvailable(): Boolean = MacEnclave.isAvailable()
    override fun generate(name: String, use: PlatformKeyUse): PlatformPrivateKey = MacEnclave.generate(name, use)
    override fun open(name: String, use: PlatformKeyUse): PlatformPrivateKey = MacEnclave.open(name, use)
    override fun delete(name: String) = MacEnclave.delete(name)
}
