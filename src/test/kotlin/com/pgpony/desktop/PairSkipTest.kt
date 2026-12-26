// PairSkipTest.kt
// PGPony Desktop 4.0.0 (plan 8.1 item 3, Android 4.8.0 RC10): a Skip in pairing. The desktop
// sent a skip as a failure with a reason text, and showed a skip it received as a failed import.

package com.pgpony.desktop

import com.pgpony.android.data.settings.SettingsStores
import com.pgpony.android.pair.PairResult
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PairSkipTest {

    @BeforeTest
    fun hooks() {
        val node = MemoryPreferences()
        SettingsStores.install { _, _ -> DesktopPrefsSettings(node) }
    }

    @AfterTest
    fun unhook() = SettingsStores.uninstall()

    @Test
    fun aSkipIsSentWithTheMemberAndTheReasonText() {
        val sent = pairSkipResult(7)
        assertTrue(sent.skipped)
        assertTrue(!sent.ok)
        val json = sent.toJson()
        assertEquals(true, json["skipped"]?.jsonPrimitive?.booleanOrNull, "Android 4.8 reads the member")
        assertTrue(com.pgpony.android.pair.PairSkip.isSkip(sent.error), "older readers know the reason text")
        assertTrue(PairResult.fromJson(json).skipped, "and it reads back as a skip")
    }

    @Test
    fun aSkipThatComesBackReadsAsSkipped() {
        val skipped = tr("d_pair_skipped", "key.asc")
        // From Android 4.8 and desktop 4.0.0: the member.
        assertEquals(skipped, pairResultLine("key.asc", PairResult(1, false, "anything", skipped = true)))
        // From Android 4.7.x and desktop 3.x: only the text, in the sender's language.
        assertEquals(skipped, pairResultLine("key.asc", PairResult(1, false, "skipped by the other user")))
        assertEquals(skipped, pairResultLine("key.asc", PairResult(1, false, "Von der anderen Person \u00FCbersprungen")))
        // A failure is still a failure, and a success a success.
        assertEquals(tr("d_pair_result_failed", "key.asc", "no room"), pairResultLine("key.asc", PairResult(1, false, "no room")))
        assertEquals(tr("d_pair_sent_ok", "key.asc"), pairResultLine("key.asc", PairResult(1, true)))
    }
}
