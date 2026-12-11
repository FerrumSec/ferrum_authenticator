package com.ferrumsec.authenticator.ui

import android.net.Uri
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrumsec.authenticator.ExportFileWriter
import com.ferrumsec.authenticator.OwnPickerAutoLock
import com.ferrumsec.authenticator.PendingExportBytes
import com.ferrumsec.authenticator.SensitiveActionAuth
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class PlaintextFormat(val label: String, val detail: String, val mimeType: String, val extension: String) {
    OTPAUTH_LIST("otpauth:// list", "One line per account, plain text", "text/plain", "txt"),
    CXF("Credential Exchange file", "CXF 1.0 JSON — HOTP accounts are not included", "application/json", "json"),
}

/**
 * Export > Plain-text export (FR-EX-3), reached from the Export screen's `s8` "Plain-text export"
 * footer link. Offers the two plaintext shapes `core/ffi` can produce
 * ([uniffi.ferrum_ffi.VaultHandle.exportOtpauthList], [uniffi.ferrum_ffi.VaultHandle.exportCxf]) —
 * **neither is passphrase-protected**, so this screen (not `core/ffi`) is the only thing standing
 * between "tap export" and a file with every account's secret in the clear. That's why this screen:
 *
 * 1. Re-authenticates the instant it's entered (FR-LK-5), exactly like [ExportScreen] — a failed/
 *    cancelled prompt bounces back before any format picker is ever shown.
 * 2. Shows an explicit warning in **danger** red (`FerrumColors.Danger`/a red-tinted card), not the
 *    encrypted export's amber "can't recover this passphrase" card — distinct wording ("this file
 *    is NOT encrypted... anyone who gets it can read every account") for a distinct risk: the
 *    encrypted export's warning is about *losing* a passphrase, this one is about the file itself
 *    being readable by anyone who gets it, with no passphrase involved at all.
 * 3. Requires a second, explicit tap in a confirmation dialog ("Export unprotected file" / "Cancel")
 *    before the file is actually generated and handed to the document-creation picker — a
 *    hard-to-miss step, not a single button away from an unprotected file.
 */
@Composable
fun PlaintextExportScreen(
    activity: FragmentActivity,
    vaultRepository: VaultRepository,
    ownPickerAutoLock: OwnPickerAutoLock,
    onBack: () -> Unit,
    onExported: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    var authorized by remember { mutableStateOf(false) }
    var authDenied by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        val ok = SensitiveActionAuth.authenticate(
            activity,
            title = "Confirm it's you",
            subtitle = "Required to export your accounts as an unprotected file",
        )
        if (ok) authorized = true else authDenied = true
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        when {
            authDenied -> {
                // See ScreenExitGuard's doc comment / ExportScreen's identical guard: when the
                // auth prompt was cancelled by the same auto-lock that just closed the vault,
                // FerrumApp is already replacing this screen with the Lock screen — don't also
                // pop the back stack from here.
                if (com.ferrumsec.authenticator.ScreenExitGuard.shouldPopBackForVanishedState(vaultRepository.isOpen())) {
                    LaunchedEffect(Unit) { onBack() }
                }
            }
            !authorized -> {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = FerrumColors.Accent)
                }
            }
            else -> {
                var selectedFormat by remember { mutableStateOf(PlaintextFormat.OTPAUTH_LIST) }
                var showConfirmDialog by remember { mutableStateOf(false) }
                var exporting by remember { mutableStateOf(false) }
                // Every seed in the clear, held only for the save picker's round trip and
                // wiped on every path that doesn't write it — see [PendingExportBytes].
                val pendingExport = remember { PendingExportBytes() }
                var errorText by remember { mutableStateOf<String?>(null) }

                // One of the app's own pickers — see [rememberOwnPickerLauncher]: auto-lock is
                // held off while the user chooses where to save. If the vault locks before the
                // picker's result arrives, the launcher drops the result: an unprotected file
                // is never written after a lock.
                val saveLauncher = rememberOwnPickerLauncher(
                    ActivityResultContracts.CreateDocument("*/*"),
                    ownPickerAutoLock,
                    onResultDropped = { pendingExport.wipe() },
                ) { uri: Uri? ->
                    val bytes = pendingExport.take()
                    if (uri == null || bytes == null) {
                        bytes?.fill(0)
                        return@rememberOwnPickerLauncher
                    }
                    val written = ExportFileWriter.write(context.contentResolver, uri, bytes)
                    bytes.fill(0)
                    if (written) {
                        onExported()
                    } else {
                        // Stay here and say so: leaving this screen is how it reports success.
                        errorText = ExportFileWriter.WRITE_FAILED_MESSAGE
                    }
                }

                fun runExport() {
                    showConfirmDialog = false
                    errorText = null
                    exporting = true
                    scope.launch {
                        val handle = vaultRepository.requireHandle()
                        val stamp = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
                        val fileName = when (selectedFormat) {
                            PlaintextFormat.OTPAUTH_LIST -> {
                                val text = withContext(Dispatchers.IO) { handle.exportOtpauthList() }
                                pendingExport.hold(text.toByteArray(Charsets.UTF_8))
                                "ferrum-export-$stamp.txt"
                            }
                            PlaintextFormat.CXF -> {
                                val result = withContext(Dispatchers.IO) { handle.exportCxf() }
                                pendingExport.hold(result.data)
                                "ferrum-export-$stamp.cxf.json"
                            }
                        }
                        // The user may have left the app while the export was being built; the
                        // launcher then refuses to open a picker — see [OwnPickerLauncher].
                        val launch = saveLauncher.launch(fileName)
                        if (launch != PickerLaunch.LAUNCHED) {
                            pendingExport.wipe()
                            errorText = launch.failureMessage
                        }
                        exporting = false
                    }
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
                        Text(text = "Plain-text export", color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
                    }

                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .weight(1f)
                            .padding(horizontal = 20.dp)
                            .verticalScroll(rememberScrollState()),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(FerrumColors.Danger.copy(alpha = 0.16f))
                                .padding(16.dp),
                        ) {
                            Text(
                                text = com.ferrumsec.authenticator.ExportWarnings.PLAINTEXT_EXPORT_WARNING_TITLE,
                                color = FerrumColors.Danger,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold,
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = com.ferrumsec.authenticator.ExportWarnings.PLAINTEXT_EXPORT_WARNING_BODY,
                                color = FerrumColors.TextPrimary,
                                fontSize = 13.5.sp,
                            )
                        }

                        Spacer(modifier = Modifier.height(24.dp))
                        Text(text = "FORMAT", color = FerrumColors.TextTertiary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        Spacer(modifier = Modifier.height(8.dp))
                        Column(
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(FerrumColors.Surface),
                        ) {
                            PlaintextFormat.entries.forEachIndexed { index, format ->
                                if (index > 0) {
                                    Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(FerrumColors.Border))
                                }
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable(enabled = !exporting) { selectedFormat = format }
                                        .padding(horizontal = 16.dp, vertical = 14.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    RadioButton(
                                        selected = format == selectedFormat,
                                        onClick = { selectedFormat = format },
                                        colors = RadioButtonDefaults.colors(selectedColor = FerrumColors.Accent),
                                    )
                                    Spacer(modifier = Modifier.size(8.dp))
                                    Column {
                                        Text(text = format.label, color = FerrumColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                                        Text(text = format.detail, color = FerrumColors.TextSecondary, fontSize = 12.5.sp)
                                    }
                                }
                            }
                        }

                        if (errorText != null) {
                            Spacer(modifier = Modifier.height(16.dp))
                            Text(text = errorText ?: "", color = FerrumColors.Danger, fontSize = 13.sp)
                        }

                        Spacer(modifier = Modifier.height(28.dp))
                        Button(
                            onClick = { showConfirmDialog = true },
                            enabled = !exporting,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Danger, contentColor = FerrumColors.TextPrimary),
                        ) {
                            if (exporting) {
                                CircularProgressIndicator(modifier = Modifier.size(20.dp), color = FerrumColors.TextPrimary, strokeWidth = 2.dp)
                            } else {
                                Text(text = "Export unprotected file", fontWeight = FontWeight.Bold)
                            }
                        }
                        Spacer(modifier = Modifier.height(24.dp))
                    }
                }

                if (showConfirmDialog) {
                    AlertDialog(
                        onDismissRequest = { showConfirmDialog = false },
                        containerColor = FerrumColors.Surface,
                        title = { Text(text = "Export without encryption?", color = FerrumColors.TextPrimary) },
                        text = {
                            Text(
                                text = com.ferrumsec.authenticator.ExportWarnings.plaintextExportConfirmation(selectedFormat.label),
                                color = FerrumColors.TextSecondary,
                                fontSize = 13.5.sp,
                            )
                        },
                        confirmButton = {
                            TextButton(onClick = { runExport() }) {
                                Text(text = "Export anyway", color = FerrumColors.Danger, fontWeight = FontWeight.SemiBold)
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showConfirmDialog = false }) {
                                Text(text = "Cancel", color = FerrumColors.TextSecondary)
                            }
                        },
                    )
                }
            }
        }
    }
}
