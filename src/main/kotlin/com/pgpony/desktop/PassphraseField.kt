// PassphraseField.kt
// PGPony Desktop 4.0.0 (Android 4.8.0 items #105 and 4d): the one field every passphrase is
// typed into.
//
//   * Show or hide: an eye button at the end of the field. It starts hidden every time the
//     field appears. Card PIN and app lock PIN fields pass showToggle = false, as on Android.
//   * Enter runs the default action of the form the field sits in, once something is typed.
//     The caller decides what that is and whether it may run (nothing in flight, the form
//     complete). A field with no action leaves Enter alone.
//
// EnterAction covers the common layout where the button that owns the action is declared after
// the field: the button binds its action as it is composed, and the field runs whatever is
// bound when Enter is pressed.

package com.pgpony.desktop

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation

/**
 * The action Enter runs in a passphrase field, bound by a button declared after the field.
 * `onClick = enter.bind(enabled) { ... }` on the button, `onEnter = enter::run` on the field.
 */
class EnterAction {
    private var bound: () -> Unit = {}

    /** Binds [action], run only while [enabled], and hands [action] back for the button. */
    fun bind(enabled: Boolean, action: () -> Unit): () -> Unit {
        bound = { if (enabled) action() }
        return action
    }

    fun run() = bound()
}

@Composable
fun rememberEnterAction(): EnterAction = remember { EnterAction() }

/** True when [typed] is not empty and Enter should run the field's action. */
internal fun enterRuns(typed: String, hasAction: Boolean): Boolean = hasAction && typed.isNotEmpty()

@Composable
fun PassphraseField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier.fillMaxWidth(),
    enabled: Boolean = true,
    isError: Boolean = false,
    supportingText: (@Composable () -> Unit)? = null,
    showToggle: Boolean = true,
    shape: Shape = OutlinedTextFieldDefaults.shape,
    onEnter: (() -> Unit)? = null
) {
    var shown by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        enabled = enabled,
        isError = isError,
        supportingText = supportingText,
        shape = shape,
        visualTransformation = if (shown && showToggle) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = if (!showToggle) null else {
            {
                // Tab moves from the field to the next control, not to the eye.
                IconButton(onClick = { shown = !shown }, modifier = Modifier.focusProperties { canFocus = false }) {
                    Icon(
                        if (shown) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = tr(if (shown) "encrypt_password_hide" else "encrypt_password_show")
                    )
                }
            }
        },
        modifier = modifier.onPreviewKeyEvent {
            val enter = it.type == KeyEventType.KeyDown && (it.key == Key.Enter || it.key == Key.NumPadEnter)
            if (enter && enterRuns(value, onEnter != null)) { onEnter?.invoke(); true } else false
        }
    )
}
