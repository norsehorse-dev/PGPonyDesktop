// KeyringScreen.kt
// PGPony Desktop — D2a keyring: Room-backed rows (the vendored PGPKeyEntity, so fingerprint
// formatting / v6 key-ID handling / expiry all come from the same code Android ships), import
// from file or pasted armor, copy-public-to-clipboard, delete with confirmation. Key detail,
// keygen, and full export flows are D2b.
//
// D11b — localized. SortMode carries KEY NAMES, not labels: an enum entry is a compile-time
// constant, so it cannot hold a translated string (the Destination pattern in Gui.kt). The two
// AWT file pickers take their title as a parameter because the create = { } lambda runs
// outside composition. The armor header in the paste placeholder is protocol framing, not
// copy, and stays in English.
//
// 3.0.5: the list is split into My Keys and Public Keys, as the phone apps split it (a tester's
// request). The rule, search and per-section sort live in KeyringSections.kt; this file draws
// both sections through one builder, keySection(), the way Android's KeyringScreen does.

package com.pgpony.desktop

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.awt.AwtWindow
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.pgpony.android.data.PGPKeyEntity
import kotlinx.coroutines.launch
import java.awt.FileDialog
import java.awt.Frame
import java.io.File
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

@Composable
fun KeyringScreen(state: DesktopState) {
    var showFilePicker by remember { mutableStateOf(false) }
    var showPasteDialog by remember { mutableStateOf(false) }
    var showGenerate by remember { mutableStateOf(false) }
    var showServerSearch by remember { mutableStateOf(false) }
    var showQrImport by remember { mutableStateOf(false) }
    var showLinkImport by remember { mutableStateOf(false) }
    var showGnupgImport by remember { mutableStateOf(false) }
    var showPair by remember { mutableStateOf(false) }
    // 3.0.0 (plan 6.5, 6.6): pasted, QR and linked keys are previewed before anything is stored.
    var preview by remember { mutableStateOf<Pair<String, String?>?>(null) }
    var detailKey by remember { mutableStateOf<PGPKeyEntity?>(null) }
    var confirmDelete by remember { mutableStateOf<PGPKeyEntity?>(null) }
    var showRecentlyDeleted by remember { mutableStateOf(false) }
    var publishNewKey by remember { mutableStateOf<PGPKeyEntity?>(null) }
    var sameIdentityEmail by remember { mutableStateOf<String?>(null) }
    val sameIdentityCounts = remember(state.keys) {
        state.keys.filter { it.userEmail.isNotBlank() }
            .groupingBy { it.userEmail.trim().lowercase() }.eachCount()
    }
    var query by remember { mutableStateOf("") }
    var sortMode by remember { mutableStateOf(SortMode.RECENT) }
    var sortMenuOpen by remember { mutableStateOf(false) }
    // 3.0.5: collapsed sections, remembered across launches (KeyringSectionPrefs).
    var collapsedSections by remember { mutableStateOf(KeyringSectionPrefs.collapsed()) }
    var importMenuOpen by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    // D9 — the menu bar's "New key…" opens the generator here.
    androidx.compose.runtime.LaunchedEffect(state.uiRequest) {
        if (state.uiRequest == UiRequest.NEW_KEY) { showGenerate = true; state.consumeUiRequest() }
        if (state.uiRequest == UiRequest.PAIR) { showPair = true; state.consumeUiRequest() }
        // 3.0.0: File > Import in the menu bar opens the same dialogs as the Import menu here.
        when (state.uiRequest) {
            UiRequest.IMPORT_FILE -> { showFilePicker = true; state.consumeUiRequest() }
            UiRequest.IMPORT_PASTE -> { showPasteDialog = true; state.consumeUiRequest() }
            UiRequest.IMPORT_LINK -> { showLinkImport = true; state.consumeUiRequest() }
            UiRequest.IMPORT_QR -> { showQrImport = true; state.consumeUiRequest() }
            UiRequest.SEARCH_SERVERS -> { showServerSearch = true; state.consumeUiRequest() }
            UiRequest.IMPORT_GNUPG -> { showGnupgImport = true; state.consumeUiRequest() }
            else -> {}
        }
    }

    // D2c — client-side search + sort over the Room rows. Manual drag-reorder (the Android
    // MANUAL sort mode) is deferred until the reorderable dependency is proven on desktop.
    // 3.0.5: search covers both sections and the sort applies within each (KeyringSections).
    val sections = remember(state.keys, query, sortMode, state.platformFingerprints) {
        KeyringSections.split(state.keys, query, sortMode, state.platformFingerprints)
    }
    val matchCount = sections.values.sumOf { it.size }

    Column(modifier = Modifier.fillMaxSize().padding(Spacing.Section)) {

        // D12 batch 2 — the shared masthead. The weighted-spacer-plus-WrapRow arrangement that
        // batch 1 worked out here now lives inside ScreenHeader, so every screen inherits it:
        // while the five labels fit, the spacer pushes them to the right edge; in German and
        // Japanese, where they don't, the WrapRow claims the remaining width, the spacer
        // collapses, and the group takes a second line instead of the last button being crushed.
        ScreenHeader(
            title = tr("keyring_title"),
            subtitle = trQuantity("d_keyring_key_count", state.keys.size)
        ) {
            // 3.0.0: every way a key comes in sits in one Import menu (the same items as File >
            // Import in the menu bar), so the header keeps three buttons in every language.
            // Boxed with its menu for the same reason as the sort button below.
            Box {
                OutlinedButton(onClick = { importMenuOpen = true }) {
                    Text(tr("d_keyring_import_menu"))
                    Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                }
                DropdownMenu(expanded = importMenuOpen, onDismissRequest = { importMenuOpen = false }) {
                    DropdownMenuItem(text = { Text(tr("d_keyring_import_file")) }, onClick = { importMenuOpen = false; showFilePicker = true })
                    DropdownMenuItem(text = { Text(tr("d_keyring_paste_armor")) }, onClick = { importMenuOpen = false; showPasteDialog = true })
                    DropdownMenuItem(text = { Text(tr("d_keyring_import_link")) }, onClick = { importMenuOpen = false; showLinkImport = true })
                    DropdownMenuItem(text = { Text(tr("d_keyring_import_qr")) }, onClick = { importMenuOpen = false; showQrImport = true })
                    DropdownMenuItem(text = { Text(tr("d_keyring_search_servers")) }, onClick = { importMenuOpen = false; showServerSearch = true })
                    HorizontalDivider()
                    DropdownMenuItem(text = { Text(tr("d_gnupg_import_button")) }, onClick = { importMenuOpen = false; showGnupgImport = true })
                }
            }
            OutlinedButton(onClick = { showPair = true }) { Text(tr("d_pair_button")) }
            BrandButton(onClick = { showGenerate = true }) { Text(tr("d_menu_new_key")) }
        }

        Spacer(Modifier.height(Spacing.Large))
        WrapRow(horizontalSpacing = Spacing.Medium, verticalSpacing = Spacing.Small) {
            OutlinedTextField(
                value = query, onValueChange = { query = it },
                placeholder = { Text(tr("d_keyring_search_placeholder")) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true,
                shape = RoundedCornerShape(Radius.Small),
                modifier = Modifier.width(340.dp)
            )
            // The sort button and its menu are boxed together: WrapRow packs every direct child
            // as its own item, and a DropdownMenu measures to nothing, so a bare popup sibling
            // would consume a slot and desynchronise the gaps (batch 1, PassScreen).
            Box {
                OutlinedButton(
                    onClick = { sortMenuOpen = true },
                    shape = RoundedCornerShape(Radius.Small)
                ) {
                    Text(tr("d_keyring_sort_label", tr(sortMode.labelKey)))
                }
                DropdownMenu(expanded = sortMenuOpen, onDismissRequest = { sortMenuOpen = false }) {
                    SortMode.entries.forEach { mode ->
                        DropdownMenuItem(
                            text = { Text(tr(mode.labelKey)) },
                            onClick = { sortMode = mode; sortMenuOpen = false }
                        )
                    }
                }
            }
            // 3.0.0: Recently Deleted belongs to the list, not to the import actions.
            if (state.deletedKeys.isNotEmpty()) {
                TextButton(onClick = { showRecentlyDeleted = true }) {
                    Text(tr("d_keyring_recently_deleted_button", state.deletedKeys.size))
                }
            }
            if (query.isNotBlank()) {
                Text(
                    trQuantity("d_keyring_match_count", matchCount),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        state.status?.let {
            Spacer(Modifier.height(Spacing.Medium))
            StatusStrip(it)
        }

        Spacer(Modifier.height(Spacing.Large))

        // 4.0.0 (plan 8.11, stage 1): the selected key's details open in a pane beside the list
        // (they were a dialog over it). The list narrows to a column while the pane is open.
        val openKey = detailKey?.let { picked -> state.keys.firstOrNull { it.id == picked.id } }
        Row(Modifier.fillMaxSize()) {
        Box(if (openKey != null) Modifier.width(340.dp).fillMaxHeight() else Modifier.fillMaxSize()) {
        when {
            // fillMaxSize here, not inside EmptyState: this column has a bounded height, so the
            // state can be centred in whatever the list would have occupied. The scrolling
            // screens can't do that and pass nothing.
            state.keys.isEmpty() -> EmptyState(
                icon = Icons.Filled.VpnKey,
                title = tr("d_keyring_empty_title"),
                message = tr("d_keyring_empty_body"),
                modifier = Modifier.fillMaxSize()
            ) {
                BrandButton(onClick = { showGenerate = true }) { Text(tr("d_menu_new_key")) }
                OutlinedButton(onClick = { showFilePicker = true }) { Text(tr("d_keyring_import_file")) }
            }

            // Before D12 a search that matched nothing showed an empty list and no explanation,
            // which is indistinguishable from an empty keyring. The query is echoed back because
            // the usual cause is a typo in it.
            matchCount == 0 -> EmptyState(
                icon = Icons.Filled.Search,
                title = tr("d_keyring_no_matches_title"),
                message = tr("d_keyring_no_matches_body", query.trim()),
                modifier = Modifier.fillMaxSize()
            ) {
                OutlinedButton(onClick = { query = "" }) { Text(tr("d_keyring_clear_search")) }
            }

            else -> {
                val keyRow: @Composable (PGPKeyEntity) -> Unit = { key ->
                    KeyCard(
                        key = key,
                        inChip = state.isPlatformKey(key),
                        // 3.0.0 (Android 4.6.0 item 20): how many keys share this address.
                        sameIdentity = sameIdentityCounts[key.userEmail.trim().lowercase()] ?: 1,
                        onSameIdentity = { sameIdentityEmail = key.userEmail },
                        selected = openKey?.id == key.id,
                        compact = openKey != null,
                        onOpen = { detailKey = if (openKey?.id == key.id) null else key },
                        onCopyPublic = {
                            scope.launch {
                                val armor = state.publicArmorFor(key)
                                if (armor != null) {
                                    clipboard.setText(AnnotatedString(armor))
                                    state.status =
                                        tr("d_keydetail_status_pub_copied", key.shortFingerprint)
                                } else {
                                    state.status =
                                        tr("d_keyring_err_no_public_armor_for", key.shortFingerprint)
                                }
                            }
                        },
                        onDelete = { confirmDelete = key }
                    )
                }
                // 3.0.5: each heading in its own colour, as on Android (primary for My Keys,
                // tertiary for Public Keys). Read here: a LazyListScope builder is not a
                // composable and cannot reach MaterialTheme.
                val titleColors = mapOf(
                    KeySection.MINE to MaterialTheme.colorScheme.primary,
                    KeySection.PUBLIC to MaterialTheme.colorScheme.tertiary
                )
                val searching = query.isNotBlank()
                LazyColumn(verticalArrangement = Arrangement.spacedBy(Spacing.Medium)) {
                    KeySection.entries.forEachIndexed { index, section ->
                        keySection(
                            section = section,
                            keys = sections.getValue(section),
                            titleColor = titleColors.getValue(section),
                            topPadding = if (index == 0) 0.dp else Spacing.Large,
                            collapsed = KeyringSectionPrefs.isCollapsed(section, collapsedSections, query),
                            searching = searching,
                            onToggleCollapse = { collapsedSections = KeyringSectionPrefs.toggle(section) },
                            row = keyRow
                        )
                    }
                }
            }
        }
        }
        if (openKey != null) {
            Spacer(Modifier.width(Spacing.Large))
            VerticalDivider()
            Spacer(Modifier.width(Spacing.Large))
            KeyDetailPane(
                state = state, key = openKey, onDismiss = { detailKey = null },
                modifier = Modifier.weight(1f).fillMaxHeight()
            )
        }
        }
    }

    val keyFileDialogTitle = tr("d_keyring_import_file_dialog")
    if (showFilePicker) {
        KeyFileDialog(keyFileDialogTitle) { file ->
            showFilePicker = false
            file?.let { picked ->
                val bytes = picked.readBytes()
                // 4.0.0 (item 47): your own key pair, exported again under a new passphrase, opens
                // the preview so its secret keys can be used; every other file imports directly.
                scope.launch {
                    val text = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        state.repository.replaceableSecretsText(bytes)
                    }
                    if (text != null) preview = text to null else state.importBytes(bytes)
                }
            }
        }
    }

    if (showPasteDialog) {
        PasteArmorDialog(
            onDismiss = { showPasteDialog = false },
            onImport = { text ->
                showPasteDialog = false
                preview = text to null
            }
        )
    }

    if (showLinkImport) {
        ImportLinkDialog(onDismiss = { showLinkImport = false }) { armored, finalUrl ->
            showLinkImport = false
            preview = armored to finalUrl
        }
    }

    preview?.let { (text, link) ->
        ImportPreviewDialog(state, text, link) { preview = null }
    }

    if (showServerSearch) {
        SearchKeyServersDialog(state) { showServerSearch = false }
    }

    // 3.0.0 (stage 5b): public keys, trust and, through gpg, secret keys from a GnuPG home.
    if (showGnupgImport) {
        GnupgImportDialog(state) { showGnupgImport = false }
    }

    // 3.0.0 (F1): pair with another computer and move keys or a backup across.
    if (showPair) {
        PairDialog(state) { showPair = false }
    }

    val qrDialogTitle = tr("d_keyring_qr_dialog")
    if (showQrImport) {
        // Pick image files (screenshots, photo exports) and decode a key QR out of them. 3.0.0
        // (stage 4c): a split key's parts can be in several images, or several in one image;
        // every QR in every chosen image goes to QrCode.importFrom.
        QrImageDialog(qrDialogTitle) { files ->
            showQrImport = false
            if (files.isNotEmpty()) {
                when (val result = QrCode.importFrom(files.flatMap { QrCode.decodeAllFromImage(it) })) {
                    is QrCode.Import.Key -> preview = result.armored to null
                    is QrCode.Import.Partial ->
                        state.status = tr("qr_scan_progress_format", result.have, result.total)
                    QrCode.Import.Mixed -> state.status = tr("qr_scan_restarted")
                    QrCode.Import.NotAKey -> state.status = tr("d_keyring_qr_not_a_key")
                    QrCode.Import.Empty ->
                        state.status = tr("d_keyring_qr_none_found", files.joinToString { it.name })
                }
            }
        }
    }

    if (showGenerate) {
        GenerateKeyDialog(
            busy = state.busy,
            platformChip = state.platformChip,
            onDismiss = { showGenerate = false },
            onGenerate = { request ->
                state.generate(request) { entity ->
                    showGenerate = false
                    // Android 4.5.0 item 8: offer to publish, online only, and only a key with an
                    // address (key servers find keys by email).
                    if (KeygenPrefs.offerPublish() && !com.pgpony.android.network.OfflineMode.enabled &&
                        entity.userEmail.isNotBlank()
                    ) publishNewKey = entity
                }
            }
        )
    }

    publishNewKey?.let { key ->
        PublishKeyDialog(state, key) { publishNewKey = null }
    }

    if (showRecentlyDeleted) RecentlyDeletedDialog(state) { showRecentlyDeleted = false }

    sameIdentityEmail?.let { email ->
        val matches = state.keys.filter { it.userEmail.trim().equals(email.trim(), ignoreCase = true) }
        BrandDialog(
            onDismissRequest = { sameIdentityEmail = null },
            title = trQuantity("keyring_same_identity_title", matches.size, email),
            content = {
                Column {
                    Text(tr("keyring_same_identity_body"))
                    Spacer(Modifier.height(Spacing.Medium))
                    matches.forEach { k ->
                        TextButton(onClick = { sameIdentityEmail = null; detailKey = k }) {
                            Column {
                                Text(k.userID.ifBlank { k.shortFingerprint })
                                Text(
                                    k.formattedFingerprint + tr("d_list_separator") + tr(
                                        "keyring_same_identity_created_format",
                                        DATE_FORMAT.format(Instant.ofEpochMilli(k.createdAt).atZone(ZoneId.systemDefault()))
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { sameIdentityEmail = null }) { Text(tr("common_button_close")) } }
        )
    }

    confirmDelete?.let { key ->
        // 3.0.0 (plan 3.1 / 3.2): delete moves the key to Recently Deleted. A key pair gets the
        // Android safeguards: the backup state, and "revoke instead", since a revocation
        // certificate cannot be made once the key is gone. The typed word applies when
        // Protect destructive actions is on.
        val body = if (key.isKeyPair) tr("key_delete_sheet_body", DesktopKeyEdits.RETENTION_DAYS)
        else tr(
            "keyring_delete_dialog_body_format",
            key.userID.ifBlank { tr("d_keydetail_no_user_id") }, key.shortFingerprint, DesktopKeyEdits.RETENTION_DAYS
        )
        DestructiveConfirmDialog(
            title = if (key.isKeyPair) tr("key_delete_sheet_title") else tr("keyring_delete_dialog_title"),
            body = (if (key.isKeyPair) key.userID.ifBlank { key.shortFingerprint } + "\n\n" else "") + body,
            confirmLabel = if (key.isKeyPair) tr("key_delete_confirm_button") else tr("keyring_delete_dialog_confirm"),
            onConfirm = { state.delete(key); confirmDelete = null },
            onDismiss = { confirmDelete = null },
            extra = {
                if (key.isKeyPair) {
                    Spacer(Modifier.height(Spacing.Small))
                    Text(
                        key.lastBackedUpAt?.let {
                            tr("key_delete_backed_up_on", DATE_FORMAT.format(Instant.ofEpochMilli(it).atZone(ZoneId.systemDefault())))
                        } ?: tr("key_delete_never_backed_up"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (!key.isRevoked) {
                        Spacer(Modifier.height(Spacing.Small))
                        Text(tr("key_delete_revoke_instead_note"), style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = { confirmDelete = null; detailKey = key }) {
                            Text(tr("key_delete_revoke_instead_button"))
                        }
                    }
                }
            }
        )
    }
}

/**
 * One row of the keyring.
 *
 * D12 — the badges and the title share a [WrapRow] rather than a bare `Row`. A key whose user ID
 * is a long name plus a long address used to push its own badges off the right edge; now the
 * badge group drops to a second line and stays readable. The avatar tile on the left is the one
 * place the gradient appears in the list: filled for a key pair, washed for a public key, which
 * makes "do I hold the secret half" answerable without reading a word.
 */
@Composable
private fun KeyCard(
    key: PGPKeyEntity,
    // 4.0.0 (plan section 1): the secret half is held by this computer's chip.
    inChip: Boolean,
    sameIdentity: Int,
    onSameIdentity: () -> Unit,
    // 4.0.0 (plan 8.11): this key's details are open in the pane beside the list.
    selected: Boolean = false,
    // 4.0.0 (plan 8.11, stage 2): the list is a narrow column beside the pane, so the row
    // shows the Key ID alone; the fingerprint and dates are in the pane.
    compact: Boolean = false,
    onOpen: () -> Unit,
    onCopyPublic: () -> Unit,
    onDelete: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(Radius.Medium),
        border = if (selected) androidx.compose.foundation.BorderStroke(2.dp, MaterialTheme.colorScheme.primary) else null,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        modifier = Modifier.fillMaxWidth().clickable(onClick = onOpen)
    ) {
        Row(modifier = Modifier.padding(Spacing.Large)) {
            KeyAvatar(isKeyPair = key.isKeyPair || inChip, isCardBacked = key.isCardBacked)
            Spacer(Modifier.width(Spacing.Medium))
            Column(Modifier.weight(1f)) {
                WrapRow(horizontalSpacing = Spacing.Small, verticalSpacing = Spacing.Tight) {
                    Text(
                        key.userID.ifBlank { tr("d_keydetail_no_user_id") },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    // 4.0.0 (plan 8.11, stage 3b): the chip badge stays a badge until there is a
                    // sentence-case string for it; the rest are plain words on the line below.
                    if (inChip) BrandBadge(tr("d_platform_badge"), BadgeTone.Brand)
                    if (sameIdentity > 1) {
                        Box(Modifier.clickable(onClick = onSameIdentity)) {
                            BrandBadge(trQuantity("key_card_same_identity_count", sameIdentity))
                        }
                    }
                }
                // What the key is, in plain words (the pane's header line says the same). These
                // were capsules in capitals. Only Revoked and Expired carry a colour.
                Spacer(Modifier.height(Spacing.Tight))
                WrapRow(horizontalSpacing = Spacing.Small, verticalSpacing = Spacing.Tight) {
                    Text(
                        listOfNotNull(
                            key.algorithm.displayName,
                            if (key.isKeyPair) tr("key_card_key_pair_cd") else null,
                            // 1.1.0 field report: card-backed rows must be identifiable from the list.
                            if (key.isCardBacked) tr("decrypt_card_key_indicator") else null,
                            if (key.isDefault) tr("settings_key_default_label") else null
                        ).joinToString(" \u00B7 "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (key.isRevoked) {
                        Text(tr("key_detail_revoked_label"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    if (key.isExpired) {
                        Text(tr("key_card_expired_badge"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
                // 3.0.0 (Android 4.6.0 item 1): the key's note as a label on its row.
                key.notes?.takeIf { it.isNotBlank() }?.let { note ->
                    Spacer(Modifier.height(Spacing.Tight))
                    Text(
                        note.lineSequence().first().take(120),
                        style = MaterialTheme.typography.bodySmall,
                        color = Brand.Accent
                    )
                }
                Spacer(Modifier.height(Spacing.Small))
                if (compact) {
                    Text(
                        key.longKeyId,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                Text(
                    key.formattedFingerprint,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(Spacing.Tight))
                val created = DATE_FORMAT.format(Instant.ofEpochMilli(key.createdAt).atZone(ZoneId.systemDefault()))
                val expires = key.expiresAt?.let {
                    tr(
                        "d_keyring_meta_expires",
                        DATE_FORMAT.format(Instant.ofEpochMilli(it).atZone(ZoneId.systemDefault()))
                    )
                } ?: ""
                Text(
                    tr("d_keyring_meta_line", created, expires, key.longKeyId),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                }
            }
            Row {
                // Copy public key is on the pane's Sharing tab while the pane is open.
                if (!compact) IconButton(onClick = onCopyPublic) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = tr("d_keyring_cd_copy_public"))
                }
                // 3.0.0 (plan 3.2): Hide destructive actions removes delete from the app.
                if (!DestructiveGuard.hidden()) {
                    IconButton(onClick = onDelete) {
                        Icon(Icons.Filled.Delete, contentDescription = tr("d_keyring_cd_delete"))
                    }
                }
            }
        }
    }
}

/**
 * 3.0.5: one section of the key list, drawn the same way for My Keys and Public Keys (Android's
 * keySection()). The heading shows the count and collapses the section; a collapsed section draws
 * its heading only. Unlike Android, an empty section keeps its heading and says why it is empty:
 * on a wide window a lone section would otherwise read as the whole keyring. While a search is
 * active every section is expanded and the heading does not toggle, so a click cannot change the
 * remembered state out of sight.
 */
private fun LazyListScope.keySection(
    section: KeySection,
    keys: List<PGPKeyEntity>,
    titleColor: Color,
    topPadding: Dp,
    collapsed: Boolean,
    searching: Boolean,
    onToggleCollapse: () -> Unit,
    row: @Composable (PGPKeyEntity) -> Unit
) {
    item(key = "section_" + section.prefName) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = topPadding)
                .clip(RoundedCornerShape(Radius.Small))
                .clickable(enabled = !searching, onClick = onToggleCollapse)
                .padding(vertical = Spacing.Tight),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (collapsed) Icons.Filled.ChevronRight else Icons.Filled.ExpandMore,
                contentDescription = tr(if (collapsed) "help_row_expand_cd" else "help_row_collapse_cd"),
                tint = titleColor,
                modifier = Modifier.size(18.dp)
            )
            Spacer(Modifier.width(Spacing.Tight))
            Text(
                tr(section.titleKey) + " (" + keys.size + ")",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = titleColor
            )
        }
    }
    if (collapsed) return
    if (keys.isEmpty()) {
        item(key = "section_" + section.prefName + "_empty") {
            Text(
                if (searching) tr("d_keyring_section_no_matches") else tr(section.emptyKey),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 22.dp, bottom = Spacing.Small)
            )
        }
        return
    }
    items(keys, key = { it.id }) { key -> row(key) }
}

/**
 * The 44dp brand tile at the head of a [KeyCard]. Filled for a key pair, washed for a public key.
 * 3.0.5: a card-linked key shows the card icon the Hardware Keys tab uses, filled like a key pair
 * since the user signs and decrypts with it. Decorative: the Card badge on the row carries the text.
 */
@Composable
private fun KeyAvatar(isKeyPair: Boolean, isCardBacked: Boolean) {
    val filled = isKeyPair || isCardBacked
    Box(
        Modifier
            .size(44.dp)
            .clip(RoundedCornerShape(Radius.Medium))
            .background(if (filled) Brand.gradient() else Brand.gradientWash(0.18f)),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            if (isCardBacked) Icons.Filled.CreditCard else Icons.Filled.VpnKey,
            contentDescription = null,
            tint = if (filled) Color.White else Brand.Accent,
            modifier = Modifier.size(22.dp)
        )
    }
}

/** Native file picker (AWT FileDialog) — the JetBrains-documented AwtWindow pattern. */
@Composable
private fun KeyFileDialog(title: String, onResult: (File?) -> Unit) = AwtWindow(
    create = {
        object : FileDialog(null as Frame?, title, LOAD) {
            override fun setVisible(visible: Boolean) {
                super.setVisible(visible)
                if (visible) {
                    onResult(file?.let { File(directory, it) })
                }
            }
        }
    },
    dispose = FileDialog::dispose
)

/** D9: image picker for QR import. 3.0.0: several images at once, for a split key's parts. */
@Composable
private fun QrImageDialog(title: String, onResult: (List<File>) -> Unit) = AwtWindow(
    create = {
        object : FileDialog(null as Frame?, title, LOAD) {
            init {
                isMultipleMode = true
            }

            override fun setVisible(visible: Boolean) {
                super.setVisible(visible)
                if (visible) onResult(files?.toList().orEmpty())
            }
        }
    },
    dispose = FileDialog::dispose
)

@Composable
private fun PasteArmorDialog(onDismiss: () -> Unit, onImport: (String) -> Unit) {
    var text by remember { mutableStateOf("") }
    BrandDialog(
        onDismissRequest = onDismiss,
        title = tr("import_paste_label"),
        content = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                modifier = Modifier.fillMaxWidth().height(220.dp),
                placeholder = { Text("-----BEGIN PGP PUBLIC KEY BLOCK-----") }
            )
        },
        confirmButton = {
            TextButton(onClick = { onImport(text) }, enabled = text.contains("-----BEGIN PGP")) {
                Text(tr("d_common_import"))
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(tr("common_button_cancel")) } }
    )
}

/** D2c sort modes — the Android SortMode set minus MANUAL (drag-reorder deferred). */
enum class SortMode(val labelKey: String) {
    RECENT("d_keyring_sort_recent"),
    NAME("d_keyring_sort_name"),
    ALGORITHM("d_keyring_sort_algorithm")
}

private val DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd")
