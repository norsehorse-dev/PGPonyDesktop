// MacKeychainKeyStore.kt
// PGPony Desktop 4.0.0 (plan section 2): the key that seals the key files, held by the macOS
// Keychain as a generic password item. JNA on Security.framework, nothing to install.
//
// The item goes in the login keychain, the file-based one. That needs no entitlement, so it works
// from a dev build, a test run and the signed app alike (unlike the Secure Enclave keys of
// section 1, which need the data protection keychain). macOS ties a new item to the app that made
// it: that app reads it without a prompt, and any other program is asked first.
//
// Not decided here: whether the `pgpony` command and the git shim inside the signed app count as
// the same app to the Keychain, or get a prompt of their own. That is checked by hand in a signed
// build before the switch in OsKeyStores goes on.

package com.pgpony.desktop

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.NativeLibrary
import com.sun.jna.Pointer
import com.sun.jna.ptr.PointerByReference
import java.io.IOException

/** CoreFoundation, the three calls this file adds to what MacEnclave.CfScope already wraps. */
@Suppress("FunctionName")
private interface KeychainCfLib : Library {
    fun CFDataGetLength(data: Pointer): Long
    fun CFDataGetBytePtr(data: Pointer): Pointer?
}

/** Security.framework, the keychain item calls. OSStatus is an Int: zero is success. */
@Suppress("FunctionName")
private interface KeychainSecLib : Library {
    fun SecItemAdd(attributes: Pointer, result: PointerByReference?): Int
    fun SecItemCopyMatching(query: Pointer, result: PointerByReference): Int
    fun SecItemDelete(query: Pointer): Int
}

class MacKeychainKeyStore(
    private val service: String = SERVICE,
    private val account: String = ACCOUNT
) : OsKeyStore {

    override val name: String = "Keychain"

    override fun load(): ByteArray? = MacEnclave.CfScope().use { scope ->
        val query = scope.dictionary(
            secConstant("kSecClass") to secConstant("kSecClassGenericPassword"),
            secConstant("kSecAttrService") to scope.string(service),
            secConstant("kSecAttrAccount") to scope.string(account),
            secConstant("kSecReturnData") to cfConstant("kCFBooleanTrue"),
            secConstant("kSecMatchLimit") to secConstant("kSecMatchLimitOne")
        )
        val found = PointerByReference()
        when (val status = sec.SecItemCopyMatching(query, found)) {
            0 -> bytes(scope.own(found.value) ?: throw failure(status, "read the key"))
            ERR_SEC_ITEM_NOT_FOUND -> null
            else -> throw failure(status, "read the key")
        }
    }

    override fun storeIfAbsent(key: ByteArray): ByteArray {
        val status = MacEnclave.CfScope().use { scope ->
            val item = scope.dictionary(
                secConstant("kSecClass") to secConstant("kSecClassGenericPassword"),
                secConstant("kSecAttrService") to scope.string(service),
                secConstant("kSecAttrAccount") to scope.string(account),
                secConstant("kSecAttrLabel") to scope.string(LABEL),
                secConstant("kSecValueData") to scope.data(key)
            )
            sec.SecItemAdd(item, null)
        }
        // A duplicate means another copy of the app stored a key first: that one is kept.
        if (status != 0 && status != ERR_SEC_DUPLICATE_ITEM) throw failure(status, "store the key")
        return load() ?: throw IOException("Keychain: the key was stored and cannot be read back")
    }

    override fun delete() {
        val status = MacEnclave.CfScope().use { scope ->
            sec.SecItemDelete(
                scope.dictionary(
                    secConstant("kSecClass") to secConstant("kSecClassGenericPassword"),
                    secConstant("kSecAttrService") to scope.string(service),
                    secConstant("kSecAttrAccount") to scope.string(account)
                )
            )
        }
        if (status != 0 && status != ERR_SEC_ITEM_NOT_FOUND) throw failure(status, "delete the key")
    }

    private fun bytes(data: Pointer): ByteArray {
        val length = cf.CFDataGetLength(data).toInt()
        if (length == 0) return ByteArray(0)
        val start = cf.CFDataGetBytePtr(data) ?: throw IOException("Keychain: the item has no data")
        return start.getByteArray(0, length)
    }

    private fun failure(status: Int, what: String): IOException = IOException(
        when (status) {
            ERR_SEC_INTERACTION_NOT_ALLOWED, ERR_SEC_AUTH_FAILED ->
                "Keychain: could not $what because the login keychain is locked (OSStatus $status)"
            ERR_SEC_USER_CANCELED -> "Keychain: could not $what because access was not allowed (OSStatus $status)"
            else -> "Keychain: could not $what (OSStatus $status)"
        }
    )

    companion object {
        /** The item's service and account. One item per macOS user. */
        const val SERVICE = "app.pgpony.desktop.keyfiles"
        const val ACCOUNT = "key-file-wrap"
        /** What Keychain Access shows as the item's name. */
        private const val LABEL = "PGPony key file protection"

        private const val ERR_SEC_ITEM_NOT_FOUND = -25300
        private const val ERR_SEC_DUPLICATE_ITEM = -25299
        private const val ERR_SEC_INTERACTION_NOT_ALLOWED = -25308
        private const val ERR_SEC_AUTH_FAILED = -25293
        private const val ERR_SEC_USER_CANCELED = -128

        fun isSupported(): Boolean = MacEnclave.isSupported()

        private val cf: KeychainCfLib by lazy { Native.load("CoreFoundation", KeychainCfLib::class.java) }
        private val sec: KeychainSecLib by lazy { Native.load("Security", KeychainSecLib::class.java) }
        private val cfSymbols: NativeLibrary by lazy { NativeLibrary.getInstance("CoreFoundation") }
        private val secSymbols: NativeLibrary by lazy { NativeLibrary.getInstance("Security") }

        /** A constant the frameworks export as a pointer (kSecClass, kCFBooleanTrue). */
        private fun secConstant(name: String): Pointer = secSymbols.getGlobalVariableAddress(name).getPointer(0)
        private fun cfConstant(name: String): Pointer = cfSymbols.getGlobalVariableAddress(name).getPointer(0)
    }
}
