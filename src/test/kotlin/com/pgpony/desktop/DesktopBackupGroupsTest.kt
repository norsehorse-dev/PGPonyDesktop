// DesktopBackupGroupsTest.kt
// PGPony Desktop 4.0.0 (plan 8.1 item 2, Android 4.8.0 item 4n): recipient groups in the backup.
// The desktop has no screen for groups yet. It keeps the ones a phone backup brings and writes
// them into its own backups, so a backup that passes through a desktop does not lose them.

package com.pgpony.desktop

import com.pgpony.android.backup.CrockfordBase32
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.data.PGPDatabase
import com.pgpony.android.data.groups.RecipientGroupStore
import com.pgpony.android.data.groups.RecipientGroups
import com.pgpony.android.data.settings.SettingsStores
import kotlinx.coroutines.runBlocking
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DesktopBackupGroupsTest {

    private val pass = "test-passphrase"

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
        PassphraseCache.clearAll()
    }

    @AfterTest
    fun unhook() {
        PassphraseCache.clearAll()
        SettingsStores.uninstall()
    }

    private fun temp(): Pair<PGPDatabase, DesktopKeyRepository> {
        val dir = Files.createTempDirectory("pgpony-backup-groups-test")
        val db = Db.open(dir.resolve("pgpony.db"))
        return db to DesktopKeyRepository(db, KeyMaterialStore(dir.resolve("keys")))
    }

    private fun groups(db: PGPDatabase) = RecipientGroupStore(db.recipientGroupDao())

    @Test
    fun groupsTravelThroughABackupAndBackOutAgain() = runBlocking {
        val (dbA, repoA) = temp()
        val (dbB, repoB) = temp()
        val (dbC, repoC) = temp()
        val one = repoA.generateKey("One", "one@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val two = repoA.generateKey("Two", "two@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val members = setOf(one.fingerprint, two.fingerprint).map(RecipientGroups::normalize).toSet()
        groups(dbA).create("Family", members)

        val recovery = CrockfordBase32.generate()
        val fromA = DesktopBackupService(repoA).exportBackup(recovery.canonical)

        val report = DesktopBackupService(repoB).restoreBackup(fromA, recovery.canonical)
        assertEquals(2, report.added.size)
        assertEquals(listOf("Family"), report.groupsAdded)
        val inB = groups(dbB).all().single()
        assertEquals("Family", inB.name)
        assertEquals(members, inB.members.map(RecipientGroups::normalize).toSet(), "both members came with their keys")

        val again = DesktopBackupService(repoB).restoreBackup(fromA, recovery.canonical)
        assertTrue(again.groupsAdded.isEmpty() && again.groupsMerged.isEmpty(), "a second restore changes no group")
        assertEquals(1, groups(dbB).all().size)

        // The desktop writes the group into its own backup: the third keyring gets it from B.
        val fromB = DesktopBackupService(repoB).exportBackup(recovery.canonical)
        val third = DesktopBackupService(repoC).restoreBackup(fromB, recovery.canonical)
        assertEquals(listOf("Family"), third.groupsAdded)
        assertEquals(members, groups(dbC).all().single().members.map(RecipientGroups::normalize).toSet())

        // A key deleted for good leaves the group; Clear All Data takes the groups with it.
        val edits = DesktopKeyEdits(repoC)
        edits.softDelete(one.fingerprint)
        edits.purge(edits.deletedKeys().single())
        assertEquals(
            setOf(RecipientGroups.normalize(two.fingerprint)),
            groups(dbC).all().single().members.map(RecipientGroups::normalize).toSet()
        )
        edits.purgeEverything()
        assertTrue(groups(dbC).all().isEmpty())
        dbA.close(); dbB.close(); dbC.close()
    }

    @Test
    fun aBackupWithoutGroupsRestoresAsBefore() = runBlocking {
        val (dbA, repoA) = temp()
        val (dbB, repoB) = temp()
        repoA.generateKey("Solo", "solo@pgpony.app", KeyAlgorithm.ED25519_CV25519, pass)
        val recovery = CrockfordBase32.generate()
        val bytes = DesktopBackupService(repoA).exportBackup(recovery.canonical)
        val report = DesktopBackupService(repoB).restoreBackup(bytes, recovery.canonical)
        assertEquals(1, report.added.size)
        assertTrue(report.groupsAdded.isEmpty() && report.groupsMerged.isEmpty())
        assertTrue(groups(dbB).all().isEmpty())
        dbA.close(); dbB.close()
    }
}
