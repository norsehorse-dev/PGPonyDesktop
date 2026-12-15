// DbMigrations.kt
// PGPony Desktop — issue #3: 2.0.0 -> 2.1.0 upgrade crash
// ("A migration from 7 to 9 was required but not found").
//
// Desktop 2.0.0 created its database at schema v7. 2.1.0 vendored the Android 4.3.0 data
// layer, which bumped @Database(version = 9) by adding the fallback-keys / signing-defaults
// tables (7 -> 8) and the recycle-bin columns deletedAt / lastBackedUpAt on pgp_keys (8 -> 9).
// The Android migrations in data/RoomMigrations.kt use migrate(db: SupportSQLiteDatabase), the
// Android-only Room API, so they cannot run under the desktop's KMP Room (which calls
// migrate(connection: SQLiteConnection)). Db.kt therefore registered no migrations, and a fresh
// v9 install worked while any existing v7 database failed to open.
//
// These KMP-form migrations run the identical SQL as the Android originals, so an existing v7
// desktop database upgrades cleanly to v9. Every desktop database ever created is v7 (see Db.kt),
// so the 7 -> 8 -> 9 pair is the whole chain the desktop can encounter.

package com.pgpony.desktop

import androidx.room.migration.Migration
import androidx.sqlite.SQLITE_DATA_BLOB
import androidx.sqlite.SQLITE_DATA_FLOAT
import androidx.sqlite.SQLITE_DATA_INTEGER
import androidx.sqlite.SQLITE_DATA_NULL
import androidx.sqlite.SQLiteConnection
import androidx.sqlite.execSQL
import com.pgpony.android.data.DuplicateKeyRows
import com.pgpony.android.data.groups.RecipientGroupSchema

val DESKTOP_MIGRATION_7_8 = object : Migration(7, 8) {
    override fun migrate(connection: SQLiteConnection) {
        connection.execSQL(
            "CREATE TABLE IF NOT EXISTS `fallback_keys` (" +
                "`primaryFingerprint` TEXT NOT NULL, " +
                "`fallbackFingerprint` TEXT NOT NULL, " +
                "`position` INTEGER NOT NULL, " +
                "PRIMARY KEY(`primaryFingerprint`, `fallbackFingerprint`))"
        )
        connection.execSQL(
            "CREATE TABLE IF NOT EXISTS `signing_defaults` (" +
                "`fingerprint` TEXT NOT NULL, " +
                "`pqcSignerFingerprint` TEXT, " +
                "`classicalSignerFingerprint` TEXT, " +
                "`signOnlySignerFingerprint` TEXT, " +
                "PRIMARY KEY(`fingerprint`))"
        )
    }
}

val DESKTOP_MIGRATION_8_9 = object : Migration(8, 9) {
    override fun migrate(connection: SQLiteConnection) {
        connection.execSQL("ALTER TABLE `pgp_keys` ADD COLUMN `deletedAt` INTEGER")
        connection.execSQL("ALTER TABLE `pgp_keys` ADD COLUMN `lastBackedUpAt` INTEGER")
    }
}

// 3.0.0: Android 4.6.0 took the schema from 9 to 12. Same KMP-form twins of the Android
// migrations in data/RoomMigrations.kt, running the identical SQL.

/** 9 -> 10: Autocrypt-origin marker. Desktop has no Autocrypt, so the UPDATE matches no rows,
 *  but it runs as written so the schema stays the Android one. */
val DESKTOP_MIGRATION_9_10 = object : Migration(9, 10) {
    override fun migrate(connection: SQLiteConnection) {
        connection.execSQL("ALTER TABLE `pgp_keys` ADD COLUMN `autocryptImportedAt` INTEGER")
        connection.execSQL(
            """
            UPDATE `pgp_keys` SET `autocryptImportedAt` = ${System.currentTimeMillis()}
            WHERE `isKeyPair` = 0 AND `isCardBacked` = 0 AND (
                lower(`fingerprint`) IN (SELECT lower(`autocryptKeyFingerprint`) FROM `autocrypt_peers`
                                         WHERE `autocryptKeyFingerprint` IS NOT NULL)
                OR lower(`fingerprint`) IN (SELECT lower(`gossipKeyFingerprint`) FROM `autocrypt_peers`
                                            WHERE `gossipKeyFingerprint` IS NOT NULL)
            )
            """.trimIndent()
        )
    }
}

/** 10 -> 11: lastLocalEditAt, which drives the "published copy is out of date" marker. */
val DESKTOP_MIGRATION_10_11 = object : Migration(10, 11) {
    override fun migrate(connection: SQLiteConnection) {
        connection.execSQL("ALTER TABLE `pgp_keys` ADD COLUMN `lastLocalEditAt` INTEGER")
    }
}

/** 11 -> 12: per-grant scopes on allowed_api_clients. The table is part of the shared schema
 *  and unused on desktop (no OpenPGP provider). */
val DESKTOP_MIGRATION_11_12 = object : Migration(11, 12) {
    override fun migrate(connection: SQLiteConnection) {
        connection.execSQL("ALTER TABLE `allowed_api_clients` ADD COLUMN `scopes` INTEGER NOT NULL DEFAULT 1")
        connection.execSQL("ALTER TABLE `allowed_api_clients` ADD COLUMN `sshKeyFingerprint` TEXT")
    }
}

// 4.0.0: Android 4.8.0 took the schema from 12 to 14. KMP-form twins again.

/**
 * 12 -> 13 (Android 4.8.0 item 4c): one row per fingerprint. Every group of pgp_keys rows that share
 * a fingerprint is collapsed into one, then the unique index PGPKeyEntity declares is added. Which
 * row stays and what it takes from the others is the vendored DuplicateKeyRows, the same code the
 * Android migration runs. The rows of a group share their key files (KeyMaterialStore names them by
 * the lowercase fingerprint), so only rows are deleted and no key material moves. The index comes
 * after the collapse: CREATE UNIQUE INDEX fails on a table that still holds a duplicate.
 */
val DESKTOP_MIGRATION_12_13 = object : Migration(12, 13) {
    override fun migrate(connection: SQLiteConnection) {
        collapseDuplicateKeyRows(connection)
        connection.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_pgp_keys_fingerprint` ON `pgp_keys` (`fingerprint`)")
    }
}

/** 13 -> 14 (Android 4.8.0 item 4n): the recipient group tables. Nothing on pgp_keys changes. */
val DESKTOP_MIGRATION_13_14 = object : Migration(13, 14) {
    override fun migrate(connection: SQLiteConnection) {
        RecipientGroupSchema.MIGRATION_13_14.forEach { connection.execSQL(it) }
    }
}

/** The twin of Android's collapseDuplicateKeyRows in data/RoomMigrations.kt. Returns the rows removed. */
internal fun collapseDuplicateKeyRows(connection: SQLiteConnection): Int {
    val rows = ArrayList<Map<String, Any?>>()
    val select = connection.prepare("SELECT * FROM `pgp_keys`")
    try {
        val columns = select.getColumnCount()
        while (select.step()) {
            val row = HashMap<String, Any?>(columns)
            for (i in 0 until columns) {
                row[select.getColumnName(i)] = when (select.getColumnType(i)) {
                    SQLITE_DATA_NULL -> null
                    SQLITE_DATA_INTEGER -> select.getLong(i)
                    SQLITE_DATA_FLOAT -> select.getDouble(i)
                    SQLITE_DATA_BLOB -> select.getBlob(i)
                    else -> select.getText(i)
                }
            }
            rows.add(row)
        }
    } finally {
        select.close()
    }

    var removed = 0
    for (group in DuplicateKeyRows.groups(rows)) {
        val plan = DuplicateKeyRows.plan(group)
        for (id in plan.deleteIds) {
            val delete = connection.prepare("DELETE FROM `pgp_keys` WHERE `id` = ?")
            try {
                delete.bindText(1, id)
                delete.step()
            } finally {
                delete.close()
            }
            removed++
        }
        if (plan.changes.isNotEmpty()) {
            val changes = plan.changes.entries.toList()
            val assignments = changes.joinToString(", ") { "`${it.key}` = ?" }
            val update = connection.prepare("UPDATE `pgp_keys` SET $assignments WHERE `id` = ?")
            try {
                changes.forEachIndexed { n, (_, value) ->
                    val index = n + 1
                    when (value) {
                        null -> update.bindNull(index)
                        is Long -> update.bindLong(index, value)
                        is Int -> update.bindLong(index, value.toLong())
                        is Double -> update.bindDouble(index, value)
                        is ByteArray -> update.bindBlob(index, value)
                        else -> update.bindText(index, value.toString())
                    }
                }
                update.bindText(changes.size + 1, plan.keeperId)
                update.step()
            } finally {
                update.close()
            }
        }
    }
    return removed
}
