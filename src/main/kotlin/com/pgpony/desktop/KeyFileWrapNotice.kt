// KeyFileWrapNotice.kt
// PGPony Desktop 4.0.0 (plan section 2): what the user is told, once at start, when the key files
// are sealed and cannot be opened: the key that sealed them is gone, or the OS key store does not
// answer. The same sentences are the message of KeyFileWrapException, so the command line and any
// failed operation say them too.

package com.pgpony.desktop

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier

/** The help line under a problem: what to do about it. */
internal fun keyFileWrapHelpKey(problem: KeyFileWrapException.Reason): String = when (problem) {
    KeyFileWrapException.Reason.NOT_AVAILABLE -> "d_keywrap_help_unavailable"
    KeyFileWrapException.Reason.KEY_MISSING, KeyFileWrapException.Reason.DAMAGED -> "d_keywrap_help_missing"
}

@Composable
fun KeyFileWrapNotice(state: DesktopState) {
    val problem = state.repository.materials.wrapProblem
    var dismissed by remember { mutableStateOf(false) }
    if (problem != null && !dismissed) {
        BrandDialog(
            onDismissRequest = { dismissed = true },
            title = tr("d_keywrap_problem_title"),
            confirmButton = { TextButton(onClick = { dismissed = true }) { Text(tr("common_button_close")) } },
            content = {
                Column {
                    Text(tr(problem.stringKey), style = MaterialTheme.typography.bodyMedium)
                    Spacer(Modifier.height(Spacing.Medium))
                    Text(
                        tr(keyFileWrapHelpKey(problem)),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        )
    }
}
