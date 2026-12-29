// KeyDetailDialog.kt
// PGPony Desktop — key detail. D2b: identity, subkeys (vendored SubkeyCapability /
// detectAlgorithm), exports. D2c: mutations — trust level, notes, default signing key,
// expiration editing (vendored KeyExpirationService re-sign), and the Danger Zone revoke flow
// (vendored RevocationService; post-revocation cert export).
// D11b/D11c: localized. Android keys are reused where the English differs only
// stylistically; desktop d_ keys are minted where reuse would be a content regression
// (notably the compact export/danger button rows, whose labels are bare nouns against
// Android's phone-sized sentences). TrustLevel.displayName and RevocationReason's
// displayName/description stay untouched: DesktopBackupService matches displayName as a
// backup wire value, so the enum -> key mapping lives in this file instead (bottom).
// 3.0.0 stage 2: the key management sections moved to KeyDetailManage.kt; this file adds the
// last-backed-up line and the Encrypt to / Decrypt with shortcuts.
// The "YYYY-MM-DD" token in the expiry label stays literal in every locale — the field is
// parsed with DateTimeFormatter.ofPattern("yyyy-MM-dd") and accepts nothing else.

package com.pgpony.desktop

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.SkipNext
import androidx.compose.material.icons.filled.SkipPrevious
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.RadioButton
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.awt.AwtWindow
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.pgpony.android.data.PGPKeyEntity
import com.pgpony.android.data.RevocationReason
import com.pgpony.android.data.TrustLevel
import com.pgpony.android.network.OfflineMode
import kotlinx.coroutines.launch
import java.awt.FileDialog
import java.awt.Frame
import java.io.File
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

@Composable
fun KeyDetailPane(state: DesktopState, key: PGPKeyEntity, onDismiss: () -> Unit, modifier: Modifier = Modifier) {
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    // Keyed by the key: the row of the key shown before must not stand in for this one's.
    var subkeys by remember(key.fingerprint) { mutableStateOf<List<DesktopKeyRepository.SubkeyInfo>>(emptyList()) }
    // What the manage sections last loaded, kept across tabs so a tab is not blank while it reloads.
    val manageHolder = remember(key.fingerprint) { ManageHolder() }
    var saveTarget by remember { mutableStateOf<SaveTarget?>(null) }
    // Kept while another key is picked, so comparing the same tab of two keys is one click.
    var selectedTab by remember { mutableStateOf(DetailTab.DETAILS) }
    // 4.0.0 (Android 4.8.5 item 3): Subkeys only, for the two secret key exports.
    var subkeysOnly by remember(key.fingerprint) { mutableStateOf(false) }
    var subkeysOnlyAvailable by remember(key.fingerprint) { mutableStateOf(false) }
    LaunchedEffect(key.fingerprint, key.armoredPublicKey, key.lastLocalEditAt) {
        subkeysOnlyAvailable = key.isKeyPair && !key.isCardBacked &&
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                state.repository.canExportSubkeysOnly(key.fingerprint)
            }
        if (!subkeysOnlyAvailable) subkeysOnly = false
    }
    var showNotes by remember { mutableStateOf(false) }
    var showExpiration by remember { mutableStateOf(false) }
    var showRevoke by remember { mutableStateOf(false) }
    var showPublish by remember { mutableStateOf(false) }
    var showQr by remember { mutableStateOf(false) }

    LaunchedEffect(key.fingerprint, key.armoredPublicKey) {
        // 4.0.0 (plan section 2): a key file that cannot be opened shows no subkeys, and the pane stays.
        subkeys = try {
            state.repository.subkeyInfos(key.fingerprint)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            emptyList()
        }
    }

    // 4.0.0 (plan 8.11): Key Detail is a pane beside the keyring list, not a dialog. The 540 dp
    // dialog had become one long column of every section; the pane takes the height of the
    // window and puts the sections in tabs.
    Column(modifier = modifier) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                key.userID.ifBlank { tr("d_keydetail_no_user_id") },
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.weight(1f)
            )
            IconButton(onClick = onDismiss) {
                Icon(Icons.Filled.Close, contentDescription = tr("common_button_close"))
            }
        }
        Spacer(Modifier.height(8.dp))
        // Above the tabs: what the key is, and the two things most often done with it.
                // 4.0.0 (plan 8.11, stage 3): what the key is, in plain words. These were filled
                // capsules in capitals; only a state that needs attention gets a colour and an icon.
                WrapRow {
                    Text(
                        listOfNotNull(
                            key.algorithm.displayName,
                            // A key on a security key is a key pair, however its row is stored.
                            if (key.isKeyPair || key.isCardBacked) tr("key_card_key_pair_cd") else tr("key_detail_type_public_key"),
                            if (key.isCardBacked) tr("decrypt_card_key_indicator") else null,
                            if (key.isDefault) tr("settings_key_default_label") else null
                        ).joinToString(" \u00B7 "),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (key.isRevoked) KeyStatusWord(tr("key_detail_revoked_label"))
                    if (key.isExpired) KeyStatusWord(tr("key_card_expired_badge"))
                }

                // 3.0.0 (Android 4.6.0 item 11): edited since it was published.
                if (key.isKeyPair && key.hasUnpublishedChanges && !OfflineMode.enabled) {
                    Spacer(Modifier.height(8.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            tr("key_detail_unpublished_changes_body"), style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { showPublish = true }) { Text(tr("key_detail_unpublished_changes_action")) }
                    }
                }

                Spacer(Modifier.height(8.dp))
                WrapRow {
                    if (!key.isRevoked) {
                        OutlinedButton(onClick = {
                            state.openCrypto(CryptoPreset(encryptTo = key.fingerprint))
                            onDismiss()
                        }) { Text(tr("import_button_encrypt_to_key")) }
                    }
                    if (key.isKeyPair) {
                        OutlinedButton(onClick = {
                            state.openCrypto(CryptoPreset(decryptWith = key.fingerprint))
                            onDismiss()
                        }) { Text(tr("d_keydetail_decrypt_with")) }
                    }
                }


        // 4.0.0 (plan 8.11, stage 2): the sections in tabs. The labels are strings every
        // translation already has. Security is left out for a key with nothing to show there.
        val tabs = buildList {
            add(DetailTab.DETAILS)
            add(DetailTab.USER_IDS)
            add(DetailTab.SUBKEYS)
            add(DetailTab.SHARING)
            if (key.isKeyPair || key.revocationCertificate != null) add(DetailTab.SECURITY)
        }
        val tab = selectedTab.takeIf { it in tabs } ?: DetailTab.DETAILS
        Spacer(Modifier.height(8.dp))
        ScrollableTabRow(
            selectedTabIndex = tabs.indexOf(tab),
            edgePadding = 0.dp,
            containerColor = androidx.compose.ui.graphics.Color.Transparent,
            // The row's own hairline stops where the tabs do; the one below spans the pane.
            divider = {}
        ) {
            tabs.forEach { t ->
                Tab(
                    selected = t == tab,
                    onClick = { selectedTab = t },
                    // Only the open tab carries the accent.
                    selectedContentColor = MaterialTheme.colorScheme.primary,
                    unselectedContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    text = { Text(tr(t.labelKey), maxLines = 1) }
                )
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        // Keyed by tab, so each tab starts at its top.
        androidx.compose.runtime.key(tab) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(top = 12.dp)
            ) {
                when (tab) {
                    DetailTab.DETAILS -> {
                        DetailRow(
                            tr("key_detail_section_fingerprint"),
                            stacked = true,
                            trailing = {
                                IconButton(onClick = {
                                    clipboard.setText(AnnotatedString(key.fingerprint.uppercase()))
                                    state.status = tr("d_keydetail_status_fingerprint_copied")
                                }) { Icon(Icons.Filled.ContentCopy, contentDescription = tr("d_keydetail_copy_fingerprint")) }
                            }
                        ) {
                            Text(key.formattedFingerprint, style = MaterialTheme.typography.bodyLarge, fontFamily = FontFamily.Monospace)
                        }
                        DetailRow(tr("d_keydetail_key_id")) {
                            // In groups of four, as the Subkeys tab shows the same ID.
                            Text(
                                key.longKeyId.uppercase().chunked(4).joinToString(" "),
                                style = MaterialTheme.typography.bodyLarge, fontFamily = FontFamily.Monospace
                            )
                        }
                        DetailRow(tr("key_detail_detail_created")) {
                            Text(dateOf(key.createdAt), style = MaterialTheme.typography.bodyLarge)
                        }
                        DetailRow(
                            tr("key_detail_detail_expires"),
                            trailing = if (key.isKeyPair && !key.isCardBacked && !key.isRevoked) {
                                { TextButton(onClick = { showExpiration = true }) { Text(tr("d_common_edit_ellipsis")) } }
                            } else null
                        ) {
                            Text(
                                key.expiresAt?.let { dateOf(it) } ?: tr("key_detail_detail_expires_never"),
                                style = MaterialTheme.typography.bodyLarge,
                                color = if (key.isExpired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                            )
                        }
                        if (key.isKeyPair) {
                            DetailRow(tr("d_keydetail_last_backed_up")) {
                                Text(
                                    key.lastBackedUpAt?.let { dateOf(it) } ?: tr("key_detail_timestamp_never"),
                                    style = MaterialTheme.typography.bodyLarge
                                )
                            }
                        }
                        // 3.1.0: Android 4.7.0 adds Don't use (item 10), which asks before encrypting
                        // to the key or signing with it. The desktop does not ask yet, so the choice is
                        // offered only to a key that already carries it (from a phone backup or pairing).
                        DetailRow(tr("key_detail_trust_level_label")) {
                            var trustMenuOpen by remember { mutableStateOf(false) }
                            Box {
                                OutlinedButton(onClick = { trustMenuOpen = true }) {
                                    Text(trustName(key.trustLevel))
                                    Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                                }
                                DropdownMenu(expanded = trustMenuOpen, onDismissRequest = { trustMenuOpen = false }) {
                                    TrustLevel.entries.filter { it != TrustLevel.DONT_USE || key.trustLevel == it }.forEach { trust ->
                                        DropdownMenuItem(
                                            text = { Text(trustName(trust)) },
                                            onClick = { trustMenuOpen = false; state.setTrust(key, trust) }
                                        )
                                    }
                                }
                            }
                        }
                        if (key.isKeyPair && !key.isRevoked && !key.isDefault) {
                            DetailRow(tr("settings_key_default_label")) {
                                TextButton(onClick = { state.makeDefault(key) }) { Text(tr("d_keydetail_make_default_signing")) }
                            }
                        }
                        DetailRow(
                            tr("key_detail_section_notes"),
                            last = true,
                            trailing = {
                                TextButton(onClick = { showNotes = true }) {
                                    Text(if (key.notes.isNullOrBlank()) tr("d_common_add_ellipsis") else tr("d_common_edit_ellipsis"))
                                }
                            }
                        ) {
                            Text(key.notes?.takeIf { it.isNotBlank() } ?: "", style = MaterialTheme.typography.bodyLarge)
                        }
                    }
                    DetailTab.USER_IDS -> KeyManageSections(state, key, subkeys.firstOrNull { it.isPrimary }, ManagePart.USER_IDS, manageHolder)
                    DetailTab.SUBKEYS -> KeyManageSections(state, key, subkeys.firstOrNull { it.isPrimary }, ManagePart.SUBKEYS, manageHolder)
                    DetailTab.SHARING -> {
                // D12 — this is the row the German build clipped: four buttons whose English
                // labels just fit, so "QR anzeigen…" was squeezed into a sliver and wrapped one
                // letter per line. WrapRow measures each button at its natural width and moves
                // the overflow onto a second line, which also retires the fixed 8.dp Spacers.
                WrapRow {
                    BrandButton(onClick = {
                        scope.launch {
                            val armor = state.repository.exportArmoredPublicKeyForSharing(key.fingerprint)
                            if (armor != null) {
                                clipboard.setText(AnnotatedString(armor))
                                state.status = tr("d_keydetail_status_pub_copied", key.shortFingerprint)
                            } else state.status = tr("d_keydetail_err_no_public_armor")
                        }
                    }) { Text(tr("d_keydetail_copy_public")) }
                    OutlinedButton(onClick = { saveTarget = SaveTarget.PUBLIC }) {
                        Text(tr("d_keydetail_export_public"))
                    }
                    OutlinedButton(onClick = { showQr = true }) { Text(tr("d_keydetail_show_qr")) }
                }
                if (key.isKeyPair) {
                    KeyGroupDivider()
                    WrapRow {
                        OutlinedButton(onClick = { saveTarget = SaveTarget.SECRET }) {
                            Text(tr("d_keydetail_export_secret"))
                        }
                        OutlinedButton(onClick = { saveTarget = SaveTarget.SECRET_GPG }) {
                            Text(tr("d_keydetail_export_secret_gpg"))
                        }
                    }
                }
                if (subkeysOnlyAvailable) {
                    // Android's switch on its export sheet: it applies to both secret exports.
                    Row(verticalAlignment = Alignment.Top) {
                        Checkbox(checked = subkeysOnly, onCheckedChange = { subkeysOnly = it })
                        Column(Modifier.padding(top = 12.dp)) {
                            Text(tr("export_private_subkeys_only_label"), style = MaterialTheme.typography.bodyLarge)
                            Text(
                                tr("export_private_subkeys_only_caption"),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                if (key.isKeyPair) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        tr("d_keydetail_secret_export_note"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                // ── Key servers (D4) ────────────────────────────────────
                KeyGroupDivider()
                KeySectionLabel(tr("settings_section_keyservers"))
                DetailRow(tr("key_detail_last_uploaded_label")) {
                    Text(
                        key.lastUploadedAt?.let { dateOf(it) } ?: tr("key_detail_timestamp_never"),
                        style = MaterialTheme.typography.bodyLarge
                    )
                }
                DetailRow(tr("key_detail_last_checked_label")) {
                    Text(
                        key.lastCheckedAt?.let { dateOf(it) } ?: tr("key_detail_timestamp_never"),
                        style = MaterialTheme.typography.bodyLarge
                    )
                }
                Spacer(Modifier.height(12.dp))
                // 3.0.0 (Android 4.6.0 item 10): no key-server actions while offline.
                if (!OfflineMode.enabled) WrapRow {
                    OutlinedButton(
                        onClick = { state.refreshKeyFromServers(key) },
                        enabled = !state.busy
                    ) { Text(tr("d_keydetail_refresh_servers")) }
                    if (!key.isRevoked) {
                        // Android 4.6.0 item 9: stays after the first upload, as an update.
                        OutlinedButton(
                            onClick = { showPublish = true },
                            enabled = !state.busy
                        ) { Text(if (key.keyServerUploaded) tr("publish_title_update") else tr("d_keyservers_publish")) }
                    }
                }

                    }
                    DetailTab.SECURITY -> {
                KeyManageSections(state, key, subkeys.firstOrNull { it.isPrimary }, ManagePart.SECURITY, manageHolder)
                // ── Danger zone (D2c) ───────────────────────────────────
                // Drawn only when it has something in it, and with a divider above only when the
                // sections above drew something (they draw nothing for a key that is not a key pair).
                val canRevoke = key.isKeyPair && !key.isRevoked
                if (canRevoke || key.revocationCertificate != null) {
                if (key.isKeyPair) KeyGroupDivider()
                KeySectionLabel(tr("d_keydetail_danger_zone"))
                Spacer(Modifier.height(4.dp))
                WrapRow {
                    if (key.isKeyPair && !key.isRevoked) {
                        OutlinedButton(onClick = { showRevoke = true }) {
                            Text(tr("key_detail_action_revoke_key"), color = MaterialTheme.colorScheme.error)
                        }
                    }
                    if (key.revocationCertificate != null) {
                        OutlinedButton(onClick = { saveTarget = SaveTarget.REVOCATION_CERT }) {
                            Text(tr("key_detail_action_export_revocation_cert"))
                        }
                    }
                }
                }
                    }
                }
            }
        }
    }

    if (showNotes) {
        NotesDialog(
            initial = key.notes.orEmpty(),
            onDismiss = { showNotes = false },
            onSave = { text ->
                showNotes = false
                state.setNotes(key, text.ifBlank { null })
            }
        )
    }

    if (showExpiration) {
        ExpirationDialog(
            current = key.expiresAt,
            onDismiss = { showExpiration = false },
            onSave = { epochSeconds, passphrase ->
                showExpiration = false
                state.setExpiration(key, epochSeconds, passphrase)
            }
        )
    }

    if (showPublish) {
        PublishKeyDialog(state, key) { showPublish = false }
    }

    if (showQr) {
        PublicKeyQrDialog(state, key) { showQr = false }
    }

    if (showRevoke) {
        RevokeDialog(
            key = key,
            busy = state.busy,
            onDismiss = { showRevoke = false },
            onRevoke = { reason, comment, passphrase ->
                state.revoke(key, reason, comment, passphrase) { showRevoke = false }
            }
        )
    }

    saveTarget?.let { target ->
        val stub = subkeysOnly && subkeysOnlyAvailable
        val suggested = when (target) {
            SaveTarget.PUBLIC -> "${key.shortFingerprint.lowercase()}-public.asc"
            SaveTarget.SECRET -> "${key.shortFingerprint.lowercase()}-SECRET${if (stub) "-subkeys" else ""}.asc"
            SaveTarget.SECRET_GPG -> "${key.shortFingerprint.lowercase()}-SECRET${if (stub) "-subkeys" else ""}-gnupg.asc"
            SaveTarget.REVOCATION_CERT -> "${key.shortFingerprint.lowercase()}-revocation.asc"
        }
        SaveFileDialog(suggested) { file ->
            saveTarget = null
            if (file != null) scope.launch {
                val armor = when (target) {
                    SaveTarget.PUBLIC -> state.repository.exportArmoredPublicKeyForSharing(key.fingerprint)
                    SaveTarget.SECRET ->
                        if (stub) state.repository.exportArmoredSubkeysOnly(key.fingerprint, null, gpgCompat = false)
                        else state.repository.exportArmoredPrivateKey(key.fingerprint)
                    SaveTarget.SECRET_GPG ->
                        if (stub) state.repository.exportArmoredSubkeysOnly(key.fingerprint, null, gpgCompat = true)
                        else state.repository.exportArmoredPrivateKeyGpgCompat(key.fingerprint, null)
                    SaveTarget.REVOCATION_CERT -> state.repository.exportRevocationCertificate(key.fingerprint)
                }
                if (armor != null) {
                    // Secret keys and revocation certificates are written owner-only (0600 where
                    // the file system has POSIX permissions), as the CLI writes them.
                    if (target == SaveTarget.PUBLIC) file.writeText(armor)
                    else OwnerOnlyFile.write(file.toPath(), armor)
                    state.status = tr("d_keydetail_status_exported", file.name)
                } else state.status = tr("d_keydetail_status_nothing_to_export")
            }
        }
    }
}

private enum class SaveTarget { PUBLIC, SECRET, SECRET_GPG, REVOCATION_CERT }

/** 4.0.0 (plan 8.11, stage 2): the tabs of the Key Detail pane, each named by a string all languages have. */
private enum class DetailTab(val labelKey: String) {
    DETAILS("key_detail_section_details"),
    USER_IDS("key_detail_userids_title"),
    SUBKEYS("key_detail_subkeys_title"),
    SHARING("settings_section_sharing"),
    SECURITY("settings_section_security")
}

/**
 * D9: the public key as a QR for scan-to-import on another device, with a Save PNG option.
 * 3.0.0 (stage 4c, Android 4.4.1 audit item 10): a key too large for one symbol shows as an
 * animated sequence of framed symbols (the 4.5.1 density), rotating every half second like
 * Android's, with pause and step. Only past QrChunking.MAX_FRAMES does it say to share the .asc.
 */
@Composable
private fun PublicKeyQrDialog(state: DesktopState, key: PGPKeyEntity, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var frames by remember { mutableStateOf<List<ByteArray>>(emptyList()) }
    var tooLarge by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(true) }
    var saveQr by remember { mutableStateOf(false) }
    var index by remember { mutableStateOf(0) }
    var playing by remember { mutableStateOf(true) }

    LaunchedEffect(key.fingerprint) {
        val armor = state.repository.exportArmoredPublicKeyForSharing(key.fingerprint)
        if (armor == null) { loading = false; return@LaunchedEffect }
        val encoded = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) { QrCode.encodeFrames(armor) }
        frames = encoded.orEmpty()
        tooLarge = encoded == null
        loading = false
    }
    val bitmaps = remember(frames) {
        frames.map { org.jetbrains.skia.Image.makeFromEncoded(it).toComposeImageBitmap() }
    }
    val count = bitmaps.size
    LaunchedEffect(count, playing) {
        while (playing && count > 1) {
            kotlinx.coroutines.delay(QR_FRAME_INTERVAL_MS)
            index = (index + 1) % count
        }
    }

    BrandDialog(
        onDismissRequest = onDismiss,
        title = tr("d_keydetail_qr_title"),
        content = {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxWidth()
            ) {
                when {
                    loading -> Text(tr("d_common_rendering"), style = MaterialTheme.typography.bodyMedium)
                    count > 0 -> {
                        val shown = index.coerceIn(0, count - 1)
                        Image(
                            bitmap = bitmaps[shown],
                            contentDescription = tr("exchange_qr_cd"),
                            modifier = Modifier.size(320.dp)
                        )
                        if (count > 1) {
                            Spacer(Modifier.height(4.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(onClick = { playing = false; index = (shown - 1 + count) % count }) {
                                    Icon(Icons.Filled.SkipPrevious, contentDescription = tr("qr_part_previous"))
                                }
                                IconButton(onClick = { playing = !playing }) {
                                    if (playing) Icon(Icons.Filled.Pause, contentDescription = tr("qr_autorotate_pause_cd"))
                                    else Icon(Icons.Filled.PlayArrow, contentDescription = tr("qr_autorotate_play_cd"))
                                }
                                IconButton(onClick = { playing = false; index = (shown + 1) % count }) {
                                    Icon(Icons.Filled.SkipNext, contentDescription = tr("qr_part_next"))
                                }
                            }
                            Text(tr("qr_part_of_format", shown + 1, count), style = MaterialTheme.typography.labelLarge)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                tr("qr_multipart_hint"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(
                            tr("d_keydetail_qr_hint", key.userID.ifBlank { key.shortFingerprint }),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    tooLarge -> Text(
                        tr("d_keydetail_qr_too_large"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error
                    )
                    else -> Text(
                        tr("d_keydetail_qr_no_material"),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        },
        confirmButton = {
            if (count > 0) TextButton(onClick = { playing = false; saveQr = true }) { Text(tr("d_keydetail_qr_save_png")) }
            else TextButton(onClick = onDismiss) { Text(tr("common_button_close")) }
        },
        dismissButton = { if (count > 0) TextButton(onClick = onDismiss) { Text(tr("common_button_close")) } }
    )

    if (saveQr) {
        // A split key saves the part on screen, named for its place in the sequence.
        val shown = index.coerceIn(0, (count - 1).coerceAtLeast(0))
        val suffix = if (count > 1) "-qr-${shown + 1}of$count" else "-qr"
        SaveFileDialog("${key.shortFingerprint.lowercase()}$suffix.png") { file ->
            saveQr = false
            val bytes = frames.getOrNull(shown)
            if (file != null && bytes != null) scope.launch {
                file.writeBytes(bytes)
                state.status = tr("d_keydetail_status_qr_saved", file.name)
            }
        }
    }
}

/** Android QrAnimation.FRAME_INTERVAL_MS: both platforms rotate at the same pace. */
private const val QR_FRAME_INTERVAL_MS = 500L

// ── Mutation sub-dialogs ───────────────────────────────────────────────

@Composable
private fun NotesDialog(initial: String, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    var text by remember { mutableStateOf(initial) }
    BrandDialog(
        onDismissRequest = onDismiss,
        title = tr("key_detail_section_notes"),
        content = {
            OutlinedTextField(
                value = text, onValueChange = { text = it },
                modifier = Modifier.fillMaxWidth().height(140.dp)
            )
        },
        confirmButton = { TextButton(onClick = { onSave(text) }) { Text(tr("common_button_save")) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(tr("common_button_cancel")) } }
    )
}

@Composable
private fun ExpirationDialog(
    current: Long?,
    onDismiss: () -> Unit,
    onSave: (epochSeconds: Long?, passphrase: String?) -> Unit
) {
    var never by remember { mutableStateOf(current == null) }
    val saveEnter = rememberEnterAction()
    var dateText by remember {
        mutableStateOf(
            current?.let { DATE_FORMAT.format(Instant.ofEpochMilli(it).atZone(ZoneId.systemDefault())) }
                ?: DATE_FORMAT.format(LocalDate.now().plusYears(2))
        )
    }
    var passphrase by remember { mutableStateOf("") }
    val parsedDate = runCatching { LocalDate.parse(dateText, DATE_FORMAT) }.getOrNull()
    val valid = never || (parsedDate != null && parsedDate.isAfter(LocalDate.now()))

    BrandDialog(
        onDismissRequest = onDismiss,
        title = tr("key_detail_expiry_sheet_title"),
        content = {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = never, onCheckedChange = { never = it })
                    Text(tr("d_keydetail_expiry_never"))
                }
                if (!never) {
                    OutlinedTextField(
                        value = dateText, onValueChange = { dateText = it },
                        label = { Text(tr("d_keydetail_expiry_date_label")) }, singleLine = true,
                        isError = parsedDate == null || !parsedDate.isAfter(LocalDate.now()),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Spacer(Modifier.height(8.dp))
                PassphraseField(
                    value = passphrase, onValueChange = { passphrase = it },
                    label = tr("key_detail_expiry_passphrase_label"),
                    onEnter = saveEnter::run
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    tr("d_keydetail_expiry_note"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = valid,
                onClick = saveEnter.bind(valid) {
                    val epochSeconds = if (never) null
                    else parsedDate!!.atStartOfDay(ZoneId.systemDefault()).toEpochSecond()
                    onSave(epochSeconds, passphrase.ifBlank { null })
                }
            ) { Text(tr("common_button_save")) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(tr("common_button_cancel")) } }
    )
}

@Composable
private fun RevokeDialog(
    key: PGPKeyEntity,
    busy: Boolean,
    onDismiss: () -> Unit,
    onRevoke: (RevocationReason, String?, String?) -> Unit
) {
    var reason by remember { mutableStateOf(RevocationReason.NO_REASON) }
    var comment by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var confirmed by remember { mutableStateOf(false) }

    BrandDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = tr("d_keydetail_revoke_title", key.userID.ifBlank { key.shortFingerprint }),
        destructive = true,
        content = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 460.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                Text(
                    tr("d_keydetail_revoke_warning"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
                Spacer(Modifier.height(8.dp))
                RevocationReason.entries.forEach { r ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = reason == r, onClick = { reason = r }, enabled = !busy)
                        Column {
                            Text(reasonName(r), style = MaterialTheme.typography.bodyMedium)
                            Text(
                                reasonDescription(r),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = comment, onValueChange = { comment = it },
                    label = { Text(tr("revoke_sheet_comment_label")) }, singleLine = true,
                    enabled = !busy, modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                PassphraseField(
                    value = passphrase, onValueChange = { passphrase = it },
                    label = tr("key_detail_expiry_passphrase_label"),
                    enabled = !busy
                )
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = confirmed, onCheckedChange = { confirmed = it }, enabled = !busy)
                    Text(tr("d_keydetail_revoke_ack"))
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = confirmed && !busy,
                onClick = { onRevoke(reason, comment.ifBlank { null }, passphrase.ifBlank { null }) }
            ) {
                Text(
                    if (busy) tr("d_common_working") else tr("revoke_sheet_confirm"),
                    color = MaterialTheme.colorScheme.error
                )
            }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text(tr("common_button_cancel")) } }
    )
}

// ── Shared bits ────────────────────────────────────────────────────────

/**
 * 4.0.0 (plan 8.11, stage 3): one row of the Details list. The label sits in a fixed column so
 * the values line up; [stacked] puts the value under the label for one too wide to sit beside
 * it (the fingerprint). A hairline separates the rows; [last] leaves it off.
 */
@Composable
private fun DetailRow(
    label: String,
    stacked: Boolean = false,
    last: Boolean = false,
    trailing: (@Composable () -> Unit)? = null,
    value: @Composable () -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(vertical = 4.dp)
    ) {
        if (stacked) {
            Column(Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(4.dp))
                value()
            }
        } else {
            Text(
                label, style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.width(144.dp)
            )
            Box(Modifier.weight(1f)) { value() }
        }
        trailing?.invoke()
    }
    if (!last) KeyHairline()
}

/** Native save dialog (AWT FileDialog, SAVE mode) — same AwtWindow pattern as the picker. */
@Composable
private fun SaveFileDialog(suggestedName: String, onResult: (File?) -> Unit) {
    // Read in composable scope: the AwtWindow create lambda runs off-composition, so a
    // tr() call inside it would not resubscribe when the language changes.
    val title = tr("d_keydetail_save_dialog_title")
    AwtWindow(
        create = {
            object : FileDialog(null as Frame?, title, SAVE) {
                init { file = suggestedName }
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
}

private val DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd")
private fun dateOf(epochMs: Long): String =
    DATE_FORMAT.format(Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()))

// ── Vendored enum -> string key mapping ────────────────────────────────
//
// TrustLevel.displayName is a BACKUP WIRE VALUE (DesktopBackupService matches on it), and
// RevocationReason's displayName/description live in vendored source that must never be
// hand-edited. So the localization happens here, at the UI boundary. Each branch spells out a
// complete tr() call with an inline string literal — never a returned key name — so I18nTest's
// source scan covers all fourteen inherited Android keys.

// Not private: Gui.kt's status line needs the same enum -> key mapping (a status message
// must not leak the backup wire value either).
internal fun trustName(trust: TrustLevel): String = when (trust) {
    TrustLevel.UNKNOWN -> tr("trust_level_unknown_name")
    TrustLevel.UNVERIFIED -> tr("trust_level_unverified_name")
    TrustLevel.VERIFIED -> tr("trust_level_verified_name")
    TrustLevel.ULTIMATE -> tr("trust_level_ultimate_name")
    TrustLevel.DONT_USE -> tr("trust_level_dont_use_name")
}

internal fun reasonName(reason: RevocationReason): String = when (reason) {
    RevocationReason.NO_REASON -> tr("revocation_reason_no_reason_name")
    RevocationReason.SUPERSEDED -> tr("revocation_reason_superseded_name")
    RevocationReason.COMPROMISED -> tr("revocation_reason_compromised_name")
    RevocationReason.RETIRED -> tr("revocation_reason_retired_name")
    RevocationReason.USER_ID_INVALID -> tr("revocation_reason_user_id_invalid_name")
}

internal fun reasonDescription(reason: RevocationReason): String = when (reason) {
    RevocationReason.NO_REASON -> tr("revocation_reason_no_reason_description")
    RevocationReason.SUPERSEDED -> tr("revocation_reason_superseded_description")
    RevocationReason.COMPROMISED -> tr("revocation_reason_compromised_description")
    RevocationReason.RETIRED -> tr("revocation_reason_retired_description")
    RevocationReason.USER_ID_INVALID -> tr("revocation_reason_user_id_invalid_description")
}
