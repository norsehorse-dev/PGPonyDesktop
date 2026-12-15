// KeyFileWrapTest.kt
// PGPony Desktop 4.0.0 (plan section 2): key files sealed with a key the operating system holds.
// A fake stands in for the OS key store, so these run everywhere: the file format, the name bound
// into each file, the migration of plain files, a migration cut short, a key that is gone, and
// the order of a wipe (the key first, then the files).

package com.pgpony.desktop

import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class KeyFileWrapTest {

    /** The OS key store, in memory. [onDelete] runs just before the key goes. */
    private class FakeOsKeyStore : OsKeyStore {
        var key: ByteArray? = null
        var broken = false
        var deletes = 0
        var onDelete: () -> Unit = {}
        override val name = "Fake"
        override fun load(): ByteArray? {
            if (broken) throw IllegalStateException("no store")
            return key?.copyOf()
        }
        override fun storeIfAbsent(key: ByteArray): ByteArray {
            if (broken) throw IllegalStateException("no store")
            if (this.key == null) this.key = key.copyOf()
            return this.key!!.copyOf()
        }
        override fun delete() {
            onDelete()
            deletes++
            key = null
        }
    }

    private val fpA = "AAAA000000000000000000000000000000000001"
    private val fpB = "BBBB000000000000000000000000000000000002"
    private val pubA = "public half of A\n"
    private val secA = "secret half of A\n"

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
    }

    @AfterTest
    fun unhook() = SettingsStores.uninstall()

    private fun keysDir(): Path = Files.createTempDirectory("pgpony-wrap-test").resolve("keys")
    private fun pub(dir: Path, fp: String): Path = dir.resolve("${fp.lowercase()}.pub.asc")
    private fun sec(dir: Path, fp: String): Path = dir.resolve("${fp.lowercase()}.sec.asc")
    private fun sealed(file: Path) = KeyFileWrap.isWrapped(Files.readAllBytes(file))

    @Test
    fun filesAreSealedOnDiskAndReadBackWhole() {
        val dir = keysDir()
        val os = FakeOsKeyStore()
        val store = KeyMaterialStore(dir, wrap = KeyFileWrap(os))
        assertTrue(store.sealsFiles)
        assertEquals("Fake", store.sealedBy)
        assertNull(store.wrapProblem)
        assertFalse(store.wrapRefused)
        assertEquals(KeyFileWrap.KEY_BYTES, os.key?.size, "the first start makes the key")
        store.storePublic(fpA, pubA)
        store.storeSecret(fpA, secA)

        assertTrue(sealed(pub(dir, fpA)))
        assertTrue(sealed(sec(dir, fpA)))
        assertFalse(String(Files.readAllBytes(sec(dir, fpA)), Charsets.ISO_8859_1).contains("secret half"))
        assertEquals(pubA, store.loadPublic(fpA))
        assertEquals(secA, store.loadSecret(fpA))

        // A second copy of the app on the same folder and the same OS key reads them too.
        val again = KeyMaterialStore(dir, wrap = KeyFileWrap(os))
        assertEquals(secA, again.loadSecret(fpA))
        assertTrue(again.hasSecret(fpA))
    }

    @Test
    fun twoCopiesStartingTogetherShareOneKey() {
        val os = FakeOsKeyStore()
        val first = KeyFileWrap(os)
        val second = KeyFileWrap(os)
        first.createKey()
        second.createKey()
        val made = first.wrap("x.sec.asc", secA.toByteArray())
        assertEquals(secA, String(second.unwrap("x.sec.asc", made)))
    }

    @Test
    fun aSealedFileOpensOnlyUnderItsOwnNameAndUnchanged() {
        val dir = keysDir()
        val store = KeyMaterialStore(dir, wrap = KeyFileWrap(FakeOsKeyStore()))
        store.storeSecret(fpA, secA)

        // Copied to another key's name: the name is part of what was sealed.
        Files.copy(sec(dir, fpA), sec(dir, fpB))
        val renamed = assertFailsWith<KeyFileWrapException> { store.loadSecret(fpB) }
        assertEquals(KeyFileWrapException.Reason.DAMAGED, renamed.reason)

        // One octet changed.
        val bytes = Files.readAllBytes(sec(dir, fpA))
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        Files.write(sec(dir, fpA), bytes)
        val changed = assertFailsWith<KeyFileWrapException> { store.loadSecret(fpA) }
        assertEquals(KeyFileWrapException.Reason.DAMAGED, changed.reason)

        // Cut short.
        Files.write(sec(dir, fpA), bytes.copyOf(12))
        assertFailsWith<KeyFileWrapException> { store.loadSecret(fpA) }
    }

    @Test
    fun plainFilesFromBeforeTheUpdateAreSealedWhenTheStoreOpens() {
        val dir = keysDir()
        val plain = KeyMaterialStore(dir)
        assertFalse(plain.sealsFiles)
        plain.storePublic(fpA, pubA)
        plain.storeSecret(fpA, secA)
        plain.storePublic(fpB, "public half of B\n")
        assertFalse(sealed(sec(dir, fpA)))

        val store = KeyMaterialStore(dir, wrap = KeyFileWrap(FakeOsKeyStore()))
        assertTrue(sealed(pub(dir, fpA)))
        assertTrue(sealed(sec(dir, fpA)))
        assertTrue(sealed(pub(dir, fpB)))
        assertEquals(pubA, store.loadPublic(fpA))
        assertEquals(secA, store.loadSecret(fpA))
        assertEquals("public half of B\n", store.loadPublic(fpB))
        Files.newDirectoryStream(dir).use { stream ->
            assertTrue(stream.none { it.fileName.toString().endsWith(".tmp") }, "no temporary file is left")
        }
    }

    @Test
    fun aMigrationCutShortLeavesEveryFileReadable() {
        val dir = keysDir()
        val os = FakeOsKeyStore()
        val store = KeyMaterialStore(dir, wrap = KeyFileWrap(os))
        store.storeSecret(fpA, secA)
        // What a crash between two files leaves: one sealed, one still plain.
        Files.write(sec(dir, fpB), "secret half of B\n".toByteArray())
        assertTrue(sealed(sec(dir, fpA)))
        assertFalse(sealed(sec(dir, fpB)))

        assertEquals(secA, store.loadSecret(fpA))
        assertEquals("secret half of B\n", store.loadSecret(fpB))
        assertTrue(sealed(sec(dir, fpB)), "a plain file met later is sealed when it is read")
        assertEquals("secret half of B\n", store.loadSecret(fpB))
    }

    @Test
    fun filesWhoseKeyIsGoneSayWhyAndNoNewKeyIsMade() {
        val dir = keysDir()
        KeyMaterialStore(dir, wrap = KeyFileWrap(FakeOsKeyStore())).storeSecret(fpA, secA)

        // The same files under an OS that holds no key: another account or another computer.
        val elsewhere = FakeOsKeyStore()
        val store = KeyMaterialStore(dir, wrap = KeyFileWrap(elsewhere))
        assertFalse(store.sealsFiles)
        assertNull(store.sealedBy)
        assertEquals(KeyFileWrapException.Reason.KEY_MISSING, store.wrapProblem, "said once, when the store opens")
        assertNull(elsewhere.key, "a new key would open none of the files, so none is made")
        val read = assertFailsWith<KeyFileWrapException> { store.loadSecret(fpA) }
        assertEquals(KeyFileWrapException.Reason.KEY_MISSING, read.reason)
        val write = assertFailsWith<KeyFileWrapException> { store.storePublic(fpB, "public half of B\n") }
        assertEquals(KeyFileWrapException.Reason.KEY_MISSING, write.reason)
        assertFalse(Files.exists(pub(dir, fpB)), "no plain file is written beside sealed ones")

        // Under a different key the file is there and does not open.
        val other = FakeOsKeyStore().apply { key = ByteArray(KeyFileWrap.KEY_BYTES) { 7 } }
        val wrong = assertFailsWith<KeyFileWrapException> { KeyMaterialStore(dir, wrap = KeyFileWrap(other)).loadSecret(fpA) }
        assertEquals(KeyFileWrapException.Reason.DAMAGED, wrong.reason)

        // With no OS key store at all in this run, a sealed file is named as such.
        val plain = KeyMaterialStore(dir)
        assertEquals(KeyFileWrapException.Reason.NOT_AVAILABLE, plain.wrapProblem)
        val none = assertFailsWith<KeyFileWrapException> { plain.loadSecret(fpA) }
        assertEquals(KeyFileWrapException.Reason.NOT_AVAILABLE, none.reason)

        // A store that is there and does not answer: the same, and the files are not given up on.
        val silent = KeyMaterialStore(dir, wrap = KeyFileWrap(FakeOsKeyStore().apply { broken = true }))
        assertEquals(KeyFileWrapException.Reason.NOT_AVAILABLE, silent.wrapProblem)
        assertFalse(silent.wrapRefused)
    }

    @Test
    fun aStoreThatRefusesKeepsTheFilesPlain() {
        val dir = keysDir()
        val os = FakeOsKeyStore().apply { broken = true }
        val store = KeyMaterialStore(dir, wrap = KeyFileWrap(os))
        assertFalse(store.sealsFiles)
        assertTrue(store.wrapRefused, "About says the files are not sealed")
        assertNull(store.wrapProblem)
        store.storeSecret(fpA, secA)
        assertFalse(sealed(sec(dir, fpA)))
        assertEquals(secA, store.loadSecret(fpA))
    }

    @Test
    fun unsealMakesEveryFilePlainAndOnlyThenLetsTheKeyGo() {
        val dir = keysDir()
        val os = FakeOsKeyStore()
        val store = KeyMaterialStore(dir, wrap = KeyFileWrap(os))
        store.storePublic(fpA, pubA)
        store.storeSecret(fpA, secA)
        store.storeSecret(fpB, "secret half of B\n")
        Files.write(dir.resolve("cccc.pub.asc"), "plain already\n".toByteArray())
        val files = KeyFileUnseal.filesIn(dir, dir.resolve("no-such-folder"))
        assertEquals(4, files.size)

        // One file that does not open: it is reported and left alone, the rest become plain,
        // and the key stays even though forgetting it was asked for.
        val damaged = sec(dir, fpB)
        val sealedBytes = Files.readAllBytes(damaged)
        val broken = sealedBytes.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        Files.write(damaged, broken)
        val first = KeyFileUnseal.run(KeyFileWrap(os), files, forgetKey = true)
        assertEquals(2, first.unsealed)
        assertEquals(1, first.alreadyPlain)
        assertEquals(listOf(damaged.fileName.toString()), first.failed)
        assertFalse(first.keyRemoved)
        assertNotNull(os.key)
        assertTrue(Files.readAllBytes(damaged).contentEquals(broken), "a file that does not open is not touched")
        assertEquals(secA, String(Files.readAllBytes(sec(dir, fpA))))

        // The file put right, and the run repeated: everything is plain, and now the key goes.
        Files.write(damaged, sealedBytes)
        val second = KeyFileUnseal.run(KeyFileWrap(os), files, forgetKey = true)
        assertEquals(1, second.unsealed)
        assertEquals(3, second.alreadyPlain)
        assertTrue(second.failed.isEmpty())
        assertTrue(second.keyRemoved)
        assertNull(os.key)

        // A copy that does not seal (3.1.1, a development run) reads the folder again.
        val plain = KeyMaterialStore(dir)
        assertNull(plain.wrapProblem)
        assertEquals(pubA, plain.loadPublic(fpA))
        assertEquals(secA, plain.loadSecret(fpA))
        assertEquals("secret half of B\n", plain.loadSecret(fpB))

        // Without the flag the key is kept.
        val keep = FakeOsKeyStore()
        val other = keysDir()
        KeyMaterialStore(other, wrap = KeyFileWrap(keep)).storeSecret(fpA, secA)
        val kept = KeyFileUnseal.run(KeyFileWrap(keep), KeyFileUnseal.filesIn(other, other), forgetKey = false)
        assertEquals(1, kept.unsealed)
        assertFalse(kept.keyRemoved)
        assertNotNull(keep.key)
    }

    @Test
    fun theMessagesAreSentencesAndADevelopmentRunDoesNotSeal() {
        for (reason in KeyFileWrapException.Reason.entries) {
            val message = KeyFileWrapException(reason).message.orEmpty()
            assertTrue(message.length > 40 && !message.startsWith("d_"), "a sentence, not a key: $message")
            assertFalse(tr(keyFileWrapHelpKey(reason)).startsWith("d_"))
        }
        // A test run is not the packaged app, so unless the switch is set nothing here seals.
        if (System.getProperty(OsKeyStores.SWITCH) == null) {
            assertFalse(OsKeyStores.sealsByDefault())
            assertNull(OsKeyStores.current())
            assertNull(KeyFileWrap.default())
        }
    }

    @Test
    fun clearAllDataDestroysTheKeyBeforeAnyFileAndOldFilesOpenNothing() = runBlocking {
        val dir = Files.createTempDirectory("pgpony-wrap-wipe")
        val keys = dir.resolve("keys")
        val os = FakeOsKeyStore()
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(keys, wrap = KeyFileWrap(os)))
        val edits = DesktopKeyEdits(repo)
        val k = repo.generateKey("Wipe", "wipe@pgpony.app", KeyAlgorithm.ED25519_CV25519, "test-passphrase")
        val secret = sec(keys, k.fingerprint)
        assertTrue(sealed(secret))
        val image = Files.readAllBytes(secret)

        val secretThereWhenKeyWent = ArrayList<Boolean>()
        os.onDelete = { secretThereWhenKeyWent += Files.exists(secret) }
        ClearAllData.dataDirOverride = dir
        ClearAllData.prefsRootOverride = MemoryPreferences()
        try {
            ClearAllData.run(edits)
        } finally {
            ClearAllData.dataDirOverride = null
            ClearAllData.prefsRootOverride = null
        }
        db.close()

        assertTrue(os.deletes >= 1)
        assertNull(os.key)
        assertEquals(true, secretThereWhenKeyWent.firstOrNull(), "the secret key file was still on disk when the key went")
        assertFalse(Files.exists(keys))

        // The old file, brought back from a disk image, opens nothing: the OS key that sealed it
        // is gone and the fresh store has a new one.
        val fresh = KeyMaterialStore(keys, wrap = KeyFileWrap(os))
        assertNotNull(os.key)
        Files.write(secret, image)
        val old = assertFailsWith<KeyFileWrapException> { fresh.loadSecret(k.fingerprint) }
        assertEquals(KeyFileWrapException.Reason.DAMAGED, old.reason)
    }
}
