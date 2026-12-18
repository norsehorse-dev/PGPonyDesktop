// SshSubkeyChoiceDesktopTest.kt
// PGPony Desktop 4.0.0 (plan 8.10 group B, Android 4.8.4 item 5, #124): Use for SSH. A key pair
// with several authentication subkeys serves the newest unless its owner chooses one; the agent
// and Copy SSH public key follow the choice, and the choice goes when the key is purged.

package com.pgpony.desktop

import com.pgpony.android.crypto.AddSubkeyChoice
import com.pgpony.android.crypto.ClassicalSubkeyGen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.ssh.AuthSubkeyPins
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SshSubkeyChoiceDesktopTest {

    private val pass = "test-passphrase"
    private val dir = Files.createTempDirectory("pgpony-ssh-choice-test")

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
        PassphraseCache.clearAll()
        AuthSubkeyPins.dirOverride = dir.toFile()
    }

    @AfterTest
    fun unhook() {
        AuthSubkeyPins.dirOverride = null
        PassphraseCache.clearAll()
        SettingsStores.uninstall()
    }

    @Test
    fun theChosenSubkeyIsTheOneSshUsesUntilTheChoiceIsCleared() = runBlocking {
        val db = Db.open(dir.resolve("pgpony.db"))
        val repo = DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
        val edits = DesktopKeyEdits(repo)
        val k = repo.generateKey("Ssh", "ssh@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val auth = AddSubkeyChoice.Classical(ClassicalSubkeyGen.ClassicalSubkeyType.ED25519_AUTH)
        edits.addSubkey(k.fingerprint, auth, null, pass)
        Thread.sleep(1100)
        edits.addSubkey(k.fingerprint, auth, null, pass)
        val key = repo.byFingerprint(k.fingerprint)!!

        val choices = repo.sshSubkeyChoices(key)
        assertEquals(2, choices.size)
        assertTrue(choices[0].createdAt > choices[1].createdAt, "newest first, so the first is the automatic choice")
        val newest = choices[0]
        val older = choices[1]
        assertNull(repo.sshSubkeyPin(key.fingerprint))
        val automaticLine = repo.sshPublicKey(key)!!.line
        assertEquals(newest.keyIdHex, String.format("%016X", SshAgentKeys.identityFor(repo, key)!!.keyId))

        repo.setSshSubkey(key.fingerprint, older.fingerprint)
        assertEquals(older.fingerprint, repo.sshSubkeyPin(key.fingerprint))
        assertNotEquals(automaticLine, repo.sshPublicKey(key)!!.line, "Copy SSH public key gives the chosen subkey")
        assertEquals(older.keyIdHex, String.format("%016X", SshAgentKeys.identityFor(repo, key)!!.keyId), "the agent serves it")

        repo.setSshSubkey(key.fingerprint, null)
        assertEquals(automaticLine, repo.sshPublicKey(key)!!.line, "automatic again")

        // A choice that no longer applies falls back by itself: the chosen subkey is removed.
        repo.setSshSubkey(key.fingerprint, older.fingerprint)
        edits.removeSubkey(key.fingerprint, older.fingerprint)
        val after = repo.byFingerprint(k.fingerprint)!!
        assertEquals(automaticLine, repo.sshPublicKey(after)!!.line)
        assertEquals(older.fingerprint, repo.sshSubkeyPin(key.fingerprint), "the choice is still recorded, so Key Detail can say so")

        // Purging the key forgets the choice.
        edits.softDelete(after.fingerprint)
        edits.purge(edits.deletedKeys().single())
        assertNull(repo.sshSubkeyPin(key.fingerprint))
        db.close()
    }
}
