// PassphraseFieldTest.kt
// PGPony Desktop 4.0.0 (Android 4.8.0 items #105 and 4d): what Enter does in a passphrase field.

package com.pgpony.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PassphraseFieldTest {

    @Test
    fun enterRunsOnlyWithSomethingTypedAndAnAction() {
        assertTrue(enterRuns("x", hasAction = true))
        assertFalse(enterRuns("", hasAction = true))
        assertFalse(enterRuns("x", hasAction = false))
    }

    @Test
    fun anEnterActionRunsWhatTheButtonBoundLast() {
        val enter = EnterAction()
        var ran = 0
        enter.run()
        assertEquals(0, ran, "nothing bound yet")

        val onClick = enter.bind(enabled = true) { ran++ }
        enter.run()
        assertEquals(1, ran)
        onClick()
        assertEquals(2, ran, "the button gets the same action back")

        // The button was composed again while disabled (busy, or the form incomplete).
        enter.bind(enabled = false) { ran++ }
        enter.run()
        assertEquals(2, ran, "Enter does nothing while the button is disabled")

        enter.bind(enabled = true) { ran += 10 }
        enter.run()
        assertEquals(12, ran, "the newest binding wins")
    }
}
