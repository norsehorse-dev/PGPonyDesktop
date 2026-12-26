// KeyDetailParts.kt
// PGPony Desktop 4.0.0 (plan 8.11, stage 4): the small pieces the Key Detail pane, its manage
// sections and the keyring list rows share, so the same thing is drawn the same way in all
// three. They were private copies in each file until the review of the redesign.

package com.pgpony.desktop

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** The heading of a group on a tab: larger and heavier than the rows under it. */
@Composable
internal fun KeySectionLabel(text: String) = Text(
    text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
    modifier = Modifier.padding(bottom = 4.dp)
)

/**
 * A state that needs attention (revoked, expired), as an icon and a word in the error colour.
 * [small] is for the keyring list rows, whose line is a size smaller.
 */
@Composable
internal fun KeyStatusWord(text: String, small: Boolean = false) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            Icons.Filled.ErrorOutline, contentDescription = null,
            tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(if (small) 12.dp else 16.dp)
        )
        Spacer(Modifier.width(4.dp))
        Text(
            text,
            style = if (small) MaterialTheme.typography.bodySmall else MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error
        )
    }
}

/** The hairline under a row. */
@Composable
internal fun KeyHairline() = HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

/** The gap and hairline between two groups on a tab. */
@Composable
internal fun KeyGroupDivider() {
    Spacer(Modifier.height(16.dp))
    KeyHairline()
    Spacer(Modifier.height(16.dp))
}
