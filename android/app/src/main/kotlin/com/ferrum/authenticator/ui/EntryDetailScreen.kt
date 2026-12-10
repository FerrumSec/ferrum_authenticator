package com.ferrum.authenticator.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrum.authenticator.EntryDetailCoreGap
import com.ferrum.authenticator.SensitiveActionAuth
import com.ferrum.authenticator.SettingsRepository
import com.ferrum.authenticator.VaultRepository
import com.ferrum.authenticator.ui.theme.FerrumColors
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiOtpType

/**
 * Entry detail (FR-OR-2 through FR-OR-5), matching the Quar design file's `s6` artboard ("6 Entry
 * detail"): back chevron + title + "Edit" link, a code card (big code, progress bar, "New code in
 * N s"), a Copy button, a DETAILS card (Issuer, Account, Favourite toggle), an ADVANCED card
 * ("Show QR code" row, Parameters row), and "Delete account" with its "Deleting can lock you out
 * of <issuer>." warning underneath.
 *
 * **Core gap, built around rather than worked around:** editing, favoriting/reordering, deleting,
 * and showing a saved entry as a QR code all need a `VaultHandle` call that doesn't exist yet —
 * see [EntryDetailCoreGap]'s doc comment for exactly what's missing and why this screen doesn't
 * fake any of the four with local-only state. Every one of those four actions is still built up to
 * the missing call: its own re-authentication (FR-LK-5, for Show QR and Delete), its own
 * confirmation/warning/form UI, and then [EntryDetailCoreGap]'s specific message rather than a
 * silent no-op or a disabled control — so the UX this sprint asked for is in place and ready the
 * moment `core/ffi` gains the needed method.
 */
@Composable
fun EntryDetailScreen(
    activity: FragmentActivity,
    vaultRepository: VaultRepository,
    settingsRepository: SettingsRepository,
    entryId: String,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var tick by remember { mutableLongStateOf(0L) }
    androidx.compose.runtime.LaunchedEffect(Unit) {
        var counter = 0L
        while (true) {
            tick = counter
            counter += 1
            delay(1_000L)
        }
    }

    val entry = remember(tick, entryId) {
        if (vaultRepository.isOpen()) {
            vaultRepository.requireHandle().listEntries().firstOrNull { it.id == entryId }
        } else {
            null
        }
    }

    var showEditSheet by remember { mutableStateOf(false) }
    var showDeleteConfirmation by remember { mutableStateOf(false) }
    var actionMessage by remember { mutableStateOf<String?>(null) }
    var performingAction by remember { mutableStateOf(false) }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        if (entry == null) {
            // The entry vanished out from under this screen (e.g. once delete actually exists, a
            // fresh import's merge touching the same id) — pop rather than show a blank detail
            // screen for an id that no longer resolves.
            androidx.compose.runtime.LaunchedEffect(Unit) { onBack() }
            return@Surface
        }

        val title = entry.issuer?.takeIf { it.isNotEmpty() } ?: entry.account
        val code = remember(entry.id, tick) {
            runCatching { vaultRepository.requireHandle().currentCode(entry.id) }.getOrNull()
        }

        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = FerrumColors.TextPrimary,
                    )
                }
                Text(
                    text = title,
                    color = FerrumColors.TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = "Edit",
                    color = FerrumColors.Accent,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .clickable { showEditSheet = true }
                        .padding(horizontal = 8.dp),
                )
            }

            Column(
                modifier = Modifier.fillMaxSize().weight(1f).padding(horizontal = 20.dp).verticalScroll(rememberScrollState()),
            ) {
                CodeCard(entry, code)
                Spacer(modifier = Modifier.height(16.dp))
                CopyButton(enabled = code != null) {
                    code?.let {
                        com.ferrum.authenticator.ClipboardHelper.copyCode(
                            activity,
                            it.code,
                            clearAfterMillis = settingsRepository.clipboardClearSeconds * 1_000L,
                        )
                    }
                }

                if (actionMessage != null) {
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(
                        text = actionMessage ?: "",
                        color = FerrumColors.AmberText,
                        fontSize = 13.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(FerrumColors.AmberSurface)
                            .padding(12.dp),
                    )
                }

                Spacer(modifier = Modifier.height(24.dp))
                Text(text = "DETAILS", color = FerrumColors.TextTertiary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(8.dp))
                DetailsCard(
                    entry = entry,
                    onToggleFavorite = { actionMessage = EntryDetailCoreGap.FAVORITE },
                )

                Spacer(modifier = Modifier.height(24.dp))
                Text(text = "ADVANCED", color = FerrumColors.TextTertiary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(8.dp))
                AdvancedCard(
                    entry = entry,
                    enabled = !performingAction,
                    onShowQr = {
                        performingAction = true
                        scope.launch {
                            val ok = SensitiveActionAuth.authenticate(
                                activity,
                                title = "Confirm it's you",
                                subtitle = "Required to show this account as a QR code",
                            )
                            if (ok) actionMessage = EntryDetailCoreGap.SHOW_QR
                            performingAction = false
                        }
                    },
                )

                Spacer(modifier = Modifier.height(28.dp))
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = "Delete account",
                        color = FerrumColors.Danger,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clickable(enabled = !performingAction) { showDeleteConfirmation = true },
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Deleting can lock you out of $title.",
                        color = FerrumColors.TextTertiary,
                        fontSize = 12.5.sp,
                        textAlign = TextAlign.Center,
                    )
                }
                Spacer(modifier = Modifier.height(24.dp))
            }
        }

        if (showEditSheet) {
            EditEntryDialog(
                entry = entry,
                onDismiss = { showEditSheet = false },
                onSave = {
                    showEditSheet = false
                    actionMessage = EntryDetailCoreGap.EDIT
                },
            )
        }

        if (showDeleteConfirmation) {
            AlertDialog(
                onDismissRequest = { showDeleteConfirmation = false },
                containerColor = FerrumColors.Surface,
                title = { Text(text = "Delete this account?", color = FerrumColors.TextPrimary) },
                text = {
                    Text(
                        text = "Deleting $title can lock you out of it permanently if you haven't saved its setup key " +
                            "or a backup elsewhere. This can't be undone.",
                        color = FerrumColors.TextSecondary,
                        fontSize = 13.5.sp,
                    )
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            showDeleteConfirmation = false
                            performingAction = true
                            scope.launch {
                                val ok = SensitiveActionAuth.authenticate(
                                    activity,
                                    title = "Confirm it's you",
                                    subtitle = "Required to delete this account",
                                )
                                if (ok) actionMessage = EntryDetailCoreGap.DELETE
                                performingAction = false
                            }
                        },
                    ) {
                        Text(text = "Delete", color = FerrumColors.Danger, fontWeight = FontWeight.SemiBold)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showDeleteConfirmation = false }) {
                        Text(text = "Cancel", color = FerrumColors.TextSecondary)
                    }
                },
            )
        }
    }
}

@Composable
private fun CodeCard(entry: FfiEntry, code: uniffi.ferrum_ffi.FfiCode?) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(FerrumColors.Surface)
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = code?.code?.chunked(3)?.joinToString(" ") ?: "—",
            color = FerrumColors.TextPrimary,
            fontSize = 40.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(text = entry.account, color = FerrumColors.TextSecondary, fontSize = 14.sp)
        Spacer(modifier = Modifier.height(16.dp))

        if (entry.otpType == FfiOtpType.TOTP && code != null) {
            val periodSecs = (entry.periodSecs ?: 30uL).toLong().coerceAtLeast(1)
            val now = System.currentTimeMillis() / 1000L
            val secondsLeft = (code.validUntil.toLong() - now).coerceIn(0, periodSecs)
            val fraction = secondsLeft.toFloat() / periodSecs.toFloat()
            Box(modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)).background(androidx.compose.ui.graphics.Color(0xFF1D2A21))) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(fraction.coerceIn(0f, 1f))
                        .height(4.dp)
                        .clip(RoundedCornerShape(2.dp))
                        .background(FerrumColors.Accent),
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(text = "New code in $secondsLeft s", color = FerrumColors.TextTertiary, fontSize = 12.sp)
        } else {
            Text(text = "Counter ${entry.counter ?: 0}", color = FerrumColors.TextTertiary, fontSize = 12.sp)
        }
    }
}

@Composable
private fun CopyButton(enabled: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(androidx.compose.ui.graphics.Color(0xFF0B2212))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(vertical = 14.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        androidx.compose.foundation.Image(
            painter = androidx.compose.ui.res.painterResource(com.ferrum.authenticator.R.drawable.ic_copy),
            contentDescription = null,
        )
        Spacer(modifier = Modifier.size(8.dp))
        Text(text = "Copy code", color = FerrumColors.Accent, fontSize = 16.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun DetailsCard(entry: FfiEntry, onToggleFavorite: () -> Unit) {
    Column(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(FerrumColors.Surface)) {
        DetailRow("Issuer", entry.issuer?.takeIf { it.isNotEmpty() } ?: "—")
        HorizontalDivider()
        DetailRow("Account", entry.account)
        HorizontalDivider()
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "Favourite", color = FerrumColors.TextPrimary, fontSize = 15.sp)
            Switch(
                checked = entry.favorite,
                onCheckedChange = { onToggleFavorite() },
                colors = SwitchDefaults.colors(checkedThumbColor = FerrumColors.AccentOnDark, checkedTrackColor = FerrumColors.Accent),
            )
        }
    }
}

@Composable
private fun AdvancedCard(entry: FfiEntry, enabled: Boolean, onShowQr: () -> Unit) {
    Column(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(FerrumColors.Surface)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(enabled = enabled, onClick = onShowQr)
                .padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "Show QR code", color = FerrumColors.TextPrimary, fontSize = 15.sp)
            Text(text = "〉", color = FerrumColors.TextTertiary, fontSize = 14.sp)
        }
        HorizontalDivider()
        val algorithmLabel = when (entry.algorithm) {
            uniffi.ferrum_ffi.FfiAlgorithm.SHA1 -> "SHA-1"
            uniffi.ferrum_ffi.FfiAlgorithm.SHA256 -> "SHA-256"
            uniffi.ferrum_ffi.FfiAlgorithm.SHA512 -> "SHA-512"
        }
        val parameters = if (entry.otpType == FfiOtpType.TOTP) {
            "$algorithmLabel, ${entry.digits} digits, ${entry.periodSecs ?: 30u} s"
        } else {
            "$algorithmLabel, ${entry.digits} digits, counter ${entry.counter ?: 0u}"
        }
        DetailRow("Parameters", parameters)
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(text = label, color = FerrumColors.TextPrimary, fontSize = 15.sp)
        Text(text = value, color = FerrumColors.TextSecondary, fontSize = 14.sp, textAlign = TextAlign.End)
    }
}

@Composable
private fun HorizontalDivider() {
    Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(FerrumColors.Border))
}

/**
 * FR-OR-3's edit form: issuer, account, note — never the secret or the generated code, matching
 * the acceptance test literally. Attempts to save immediately on submit and reports
 * [EntryDetailCoreGap.EDIT], since `VaultHandle` has no update call yet (see this file's header) —
 * built as a real form rather than a disabled link so the field layout/validation shape is ready
 * the moment that call exists.
 */
@Composable
private fun EditEntryDialog(entry: FfiEntry, onDismiss: () -> Unit, onSave: () -> Unit) {
    var issuer by remember { mutableStateOf(entry.issuer ?: "") }
    var account by remember { mutableStateOf(entry.account) }
    var note by remember { mutableStateOf(entry.note ?: "") }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = FerrumColors.Surface,
        title = { Text(text = "Edit account", color = FerrumColors.TextPrimary) },
        text = {
            Column {
                OutlinedTextField(
                    value = issuer,
                    onValueChange = { issuer = it },
                    label = { Text("Issuer") },
                    singleLine = true,
                    colors = editFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = account,
                    onValueChange = { account = it },
                    label = { Text("Account") },
                    singleLine = true,
                    colors = editFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("Note") },
                    colors = editFieldColors(),
                    keyboardOptions = KeyboardOptions.Default,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "The secret key and generated code are never changed here.",
                    color = FerrumColors.TextTertiary,
                    fontSize = 12.sp,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onSave) {
                Text(text = "Save", color = FerrumColors.Accent, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "Cancel", color = FerrumColors.TextSecondary)
            }
        },
    )
}

@Composable
private fun editFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = FerrumColors.Accent,
    unfocusedBorderColor = FerrumColors.Border,
    focusedTextColor = FerrumColors.TextPrimary,
    unfocusedTextColor = FerrumColors.TextPrimary,
)
