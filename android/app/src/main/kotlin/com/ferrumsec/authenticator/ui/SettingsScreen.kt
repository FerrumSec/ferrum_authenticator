package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.AppViewModel
import com.ferrumsec.authenticator.AppearanceMode
import com.ferrumsec.authenticator.AutoLockTiming
import com.ferrumsec.authenticator.ClipboardClearOptions
import com.ferrumsec.authenticator.VaultKeyStore
import com.ferrumsec.authenticator.ui.theme.FerrumColors

/**
 * The PRD's Settings screen (Quar design file artboard `s9`, "9 Settings"), read via
 * `get_scene_context` rather than guessed: a SECURITY card (App lock, Auto-lock, Hide codes until
 * tapped, Clear clipboard, Appearance), a BACKUP card (Export backup, Import), an ABOUT card (Why
 * this app is offline, Open-source licences, Version, Source code), and a footer line. Two rows in
 * the real scene graph carry *different* text than their own node names suggest — a leftover from
 * an earlier design-file edit, per this sprint's brief, not a mistake in reading it: the row
 * literally named "Clear clipboard" with text "Appearance"/"System" is the Appearance row, and the
 * row literally named "Open-source licences" with text "Source code" is a separate Source code
 * row. Both are reproduced here by their actual *text*, not their stale node names.
 *
 * Per S4's scope, only the SECURITY card's four settings rows were wired (FR-ST-1: lock timing,
 * hidden codes, clipboard expiry, appearance, "each taking effect without a restart" — all four
 * read/write [AppViewModel.settingsRepository], a `mutableStateOf`-backed `SharedPreferences`
 * wrapper, so every change recomposes immediately). S5 wires the BACKUP card's two rows to the
 * real Export/Import screens; the ABOUT card's rows stay inert (an About screen is still out of
 * scope — S7).
 */
@Composable
fun SettingsScreen(
    viewModel: AppViewModel,
    onExport: () -> Unit,
    onImport: () -> Unit,
    onDone: () -> Unit,
    onAbout: () -> Unit,
    onOfflineExplanation: () -> Unit,
    onClockDriftHelp: () -> Unit,
) {
    val settings = viewModel.settingsRepository
    var showAutoLockPicker by remember { mutableStateOf(false) }
    var showClipboardPicker by remember { mutableStateOf(false) }
    var showAppearancePicker by remember { mutableStateOf(false) }

    // Real bug a direct user report found: hardcoded "Face ID" here too, copied from the Quar
    // design file's iOS-only copy — wrong on this Samsung device (fingerprint, not Face ID). See
    // VaultKeyStore.biometricLabel's own doc comment for how the real modality is derived.
    val appLockLabel = remember(viewModel) {
        if (viewModel.vaultKeyStore.biometricStrongAvailable()) {
            viewModel.vaultKeyStore.biometricLabel()
        } else {
            "Device passcode"
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 20.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Settings",
                    color = FerrumColors.TextPrimary,
                    fontSize = 30.sp,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = "Done",
                    color = FerrumColors.Accent,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.clickable(onClick = onDone),
                )
            }

            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(
                    horizontal = 20.dp,
                    vertical = 4.dp,
                ),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                item {
                    SettingsSection(title = "SECURITY") {
                        SettingsRow(label = "App lock", value = appLockLabel)
                        SettingsDivider()
                        SettingsRow(
                            label = "Auto-lock",
                            value = settings.autoLockTiming.label,
                            onClick = { showAutoLockPicker = true },
                        )
                        SettingsDivider()
                        SettingsToggleRow(
                            label = "Hide codes until tapped",
                            checked = settings.hideCodesUntilTapped,
                            onCheckedChange = { settings.setHideCodesUntilTapped(it) },
                        )
                        SettingsDivider()
                        SettingsRow(
                            label = "Clear clipboard",
                            value = ClipboardClearOptions.firstOrNull { it.seconds == settings.clipboardClearSeconds }
                                ?.label ?: "After ${settings.clipboardClearSeconds} s",
                            onClick = { showClipboardPicker = true },
                        )
                        SettingsDivider()
                        SettingsRow(
                            label = "Appearance",
                            value = settings.appearanceMode.label,
                            onClick = { showAppearancePicker = true },
                        )
                    }
                }

                item {
                    val lastExport = settings.lastExportTimestamp
                    val exportStatus = if (lastExport == null) {
                        "Not yet backed up"
                    } else {
                        val formatted = remember(lastExport) {
                            java.text.SimpleDateFormat("MMM d, yyyy", java.util.Locale.getDefault())
                                .format(java.util.Date(lastExport * 1000L))
                        }
                        "Last backed up $formatted"
                    }
                    SettingsSection(title = "BACKUP") {
                        SettingsRow(label = "Export backup", value = exportStatus, chevron = true, onClick = onExport)
                        SettingsDivider()
                        SettingsRow(label = "Import", chevron = true, onClick = onImport)
                    }
                }

                item {
                    // FR-CD-5: a row the Quar design file predates — added for the same reason
                    // S5's backup-banner dismiss "×" was (see that section's own doc comment):
                    // a literal PRD requirement with no existing row to carry it.
                    SettingsSection(title = "HELP") {
                        SettingsRow(label = "Why was my code rejected?", chevron = true, onClick = onClockDriftHelp)
                    }
                }

                item {
                    SettingsSection(title = "ABOUT") {
                        // S7: wired for real — see AboutScreen/OfflineExplanationScreen's own doc
                        // comments for why there's no dedicated Quar artboard for either.
                        SettingsRow(label = "Why this app is offline", chevron = true, onClick = onOfflineExplanation)
                        SettingsDivider()
                        SettingsRow(label = "Open-source licences", chevron = true, onClick = onAbout)
                        SettingsDivider()
                        SettingsRow(
                            label = "Version",
                            value = com.ferrumsec.authenticator.AppVersionInfo.versionLabel(
                                com.ferrumsec.authenticator.BuildConfig.VERSION_NAME,
                                com.ferrumsec.authenticator.BuildConfig.GIT_COMMIT_HASH,
                            ),
                            chevron = false,
                        )
                        SettingsDivider()
                        SettingsRow(label = "Source code", chevron = true, onClick = onAbout)
                    }
                }

                item {
                    Text(
                        text = "No network access. No telemetry.",
                        color = FerrumColors.TextTertiary,
                        fontSize = 12.5.sp,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 16.dp),
                    )
                }
            }
        }
    }

    if (showAutoLockPicker) {
        SettingsPickerDialog(
            title = "Auto-lock",
            options = AutoLockTiming.entries,
            optionLabel = { it.label },
            selected = settings.autoLockTiming,
            onSelect = { settings.setAutoLockTiming(it) },
            onDismiss = { showAutoLockPicker = false },
        )
    }
    if (showClipboardPicker) {
        SettingsPickerDialog(
            title = "Clear clipboard",
            options = ClipboardClearOptions,
            optionLabel = { it.label },
            selected = ClipboardClearOptions.firstOrNull { it.seconds == settings.clipboardClearSeconds }
                ?: ClipboardClearOptions.last(),
            onSelect = { settings.setClipboardClearSeconds(it.seconds) },
            onDismiss = { showClipboardPicker = false },
        )
    }
    if (showAppearancePicker) {
        SettingsPickerDialog(
            title = "Appearance",
            options = AppearanceMode.entries,
            optionLabel = { it.label },
            selected = settings.appearanceMode,
            onSelect = { settings.setAppearanceMode(it) },
            onDismiss = { showAppearancePicker = false },
        )
    }
}

@Composable
private fun SettingsSection(title: String, content: @Composable () -> Unit) {
    Column {
        Text(
            text = title,
            color = FerrumColors.TextTertiary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(FerrumColors.Surface)
                .padding(horizontal = 20.dp),
        ) {
            content()
        }
    }
}

@Composable
private fun SettingsRow(
    label: String,
    value: String? = null,
    chevron: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .let { if (onClick != null) it.clickable(onClick = onClick) else it }
            .padding(vertical = 14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text = label, color = FerrumColors.TextPrimary, fontSize = 15.sp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (value != null) {
                Text(text = value, color = FerrumColors.TextSecondary, fontSize = 14.sp)
            }
            if (chevron) {
                Spacer(modifier = Modifier.height(0.dp).padding(start = 8.dp))
                Text(text = "〉", color = FerrumColors.TextTertiary, fontSize = 14.sp)
            }
        }
    }
}

@Composable
private fun SettingsToggleRow(label: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            // FR-AX-1: merge the label and the Switch into one TalkBack stop (otherwise the
            // Switch alone reads "Not checked, switch" with no "Hide codes until tapped" context)
            // and let the whole row toggle it, not just the Switch's own small hit target.
            .semantics(mergeDescendants = true) {}
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            color = FerrumColors.TextPrimary,
            fontSize = 15.sp,
        )
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = com.ferrumsec.authenticator.ui.theme.ferrumSwitchColors,
        )
    }
}

@Composable
private fun SettingsDivider() {
    androidx.compose.foundation.layout.Box(
        modifier = Modifier.fillMaxWidth().height(1.dp).background(FerrumColors.Border),
    )
}

@Composable
private fun <T> SettingsPickerDialog(
    title: String,
    options: List<T>,
    optionLabel: (T) -> String,
    selected: T,
    onSelect: (T) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(text = title, color = FerrumColors.TextPrimary) },
        containerColor = FerrumColors.Surface,
        text = {
            Column {
                options.forEach { option ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                onSelect(option)
                                onDismiss()
                            }
                            .padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            selected = option == selected,
                            onClick = {
                                onSelect(option)
                                onDismiss()
                            },
                            colors = androidx.compose.material3.RadioButtonDefaults.colors(
                                selectedColor = FerrumColors.Accent,
                            ),
                        )
                        Spacer(modifier = Modifier.height(0.dp).padding(start = 8.dp))
                        Text(text = optionLabel(option), color = FerrumColors.TextPrimary, fontSize = 15.sp)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "Cancel", color = FerrumColors.Accent)
            }
        },
    )
}
