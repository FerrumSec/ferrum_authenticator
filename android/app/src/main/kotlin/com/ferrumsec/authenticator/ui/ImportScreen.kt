package com.ferrumsec.authenticator.ui

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.ImportCall
import com.ferrumsec.authenticator.ImportChoicesController
import com.ferrumsec.authenticator.ImportChoicesEnded
import com.ferrumsec.authenticator.ImportExtras
import com.ferrumsec.authenticator.ImportOrigin
import com.ferrumsec.authenticator.ImportOutcome
import com.ferrumsec.authenticator.ImportSizeLimit
import com.ferrumsec.authenticator.OwnPickerAutoLock
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.UsableText
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * Import (FR-IM-1 through FR-IM-5), matching the Quar design file's `s7` artboard ("7 Import"): a
 * source picker plus the "Last import finished" result card. S6 fills in the artboard's remaining
 * two rows: "Other authenticator apps" (Aegis/2FAS/Ente/Proton — a sub-picker, [onOtherApps]) and
 * "Credential Exchange file" (CXF — a direct file pick, handled inline below, same treatment as
 * the `.ferrumvault` row since CXF needs no passphrase prompt).
 *
 * The `.ferrumvault` and CXF rows' file-pick flows are handled inline, right here (one shared
 * `ACTION_OPEN_DOCUMENT` launcher, routed by [pendingKind]) rather than a separate nav route, since
 * neither needs a full screen of its own — CXF has no extra input to collect, and `.ferrumvault`
 * only needs the one passphrase [AlertDialog] already built here. Google Authenticator, the
 * plain-list importer, and the other-apps sub-picker are full screens ([ImportGoogleAuthScreen],
 * [ImportPlainListScreen], [ImportOtherAppsScreen]) reached via [onGoogleAuth]/[onPlainList]/
 * [onOtherApps] — all report back through [onImported] so this screen's result card reflects
 * whichever source was used most recently, without this screen needing to know their internals.
 */
@Composable
fun ImportScreen(
    ownPickerAutoLock: OwnPickerAutoLock,
    importChoices: ImportChoicesController,
    lastImportOutcome: ImportOutcome?,
    onBack: () -> Unit,
    onGoogleAuth: () -> Unit,
    onPlainList: () -> Unit,
    onOtherApps: () -> Unit,
    onImported: (ImportOutcome) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    // Which row's file this picker launch is for — `.ferrumvault` needs a passphrase prompt
    // afterwards, CXF doesn't (FR-EX-3/FR-IM-4's plaintext format has no passphrase at all).
    var pendingKind by remember { mutableStateOf<PendingImportKind?>(null) }
    var pickedFileUri by remember { mutableStateOf<Uri?>(null) }
    var passphrase by remember { mutableStateOf("") }
    // The import this screen has under way, from the pick of a file (or "Import" in the
    // passphrase dialog) to its result — and whether it is still at the shell's own read of
    // that file, which can be walked away from.
    var work by remember { mutableStateOf<Job?>(null) }
    var readingFile by remember { mutableStateOf(false) }
    var dialogError by remember { mutableStateOf<String?>(null) }
    var cxfError by remember { mutableStateOf<String?>(null) }
    // A picker that never opened (see [PickerLaunch]): fixed text, shown above the rows.
    var pickerError by remember { mutableStateOf<String?>(null) }

    // One of the app's own pickers: launched through [rememberOwnPickerLauncher] so the default
    // "Immediately" auto-lock doesn't close the vault while the user is choosing the file — the
    // import below needs it open when they come back. A result that arrives after the vault has
    // locked anyway is dropped by the launcher, and never reaches the import code.
    val openDocumentLauncher = rememberOwnPickerLauncher(
        ActivityResultContracts.OpenDocument(),
        ownPickerAutoLock,
        onResultDropped = { pendingKind = null },
    ) { uri: Uri? ->
        if (uri == null) {
            pendingKind = null
            return@rememberOwnPickerLauncher
        }
        when (pendingKind) {
            PendingImportKind.FERRUM_VAULT -> {
                pickedFileUri = uri
                passphrase = ""
                dialogError = null
            }
            PendingImportKind.CXF -> {
                cxfError = null
                val job = scope.launch(start = CoroutineStart.LAZY) {
                    val me = coroutineContext[Job]
                    try {
                        // The shell's own reading of the picked file — and the only thing
                        // "This file couldn't be read." is ever said about. Bounded in size
                        // (ImportSizeLimit), not in time: the stream is another app's. So it
                        // can be abandoned — see `abandonRead`.
                        val text = try {
                            ImportSizeLimit.readText(context.contentResolver, uri)
                        } catch (e: ImportSizeLimit.TooLargeException) {
                            cxfError = ImportSizeLimit.TOO_LARGE_MESSAGE
                            return@launch
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            cxfError = "This file couldn't be read."
                            return@launch
                        } finally {
                            if (work === me) readingFile = false
                        }
                        val call = importChoices.importing(
                            ImportOrigin.IMPORT_SCREEN,
                            { it.outcome },
                            { ImportExtras.ThirdParty(it.total, it.skipped, com.ferrumsec.authenticator.ThirdPartySource.CXF) },
                        ) { handle -> handle.importCxf(text) }
                        when (call) {
                            // Not started: this screen is no longer the one on top.
                            null -> Unit
                            is ImportCall.Failed -> cxfError = call.message
                            // Done — or the file asks which accounts to keep, and this screen
                            // is the choices screen until that ends; its result comes back
                            // through `importChoices.ended`.
                            is ImportCall.Answered -> call.report?.let { report -> call.extras.outcome(report)?.let(onImported) }
                        }
                    } finally {
                        if (work === me) {
                            work = null
                            pendingKind = null
                        }
                    }
                }
                work = job
                readingFile = true
                job.start()
            }
            null -> Unit
        }
    }

    fun pickFile(kind: PendingImportKind) {
        pickerError = null
        pendingKind = kind
        val launch = openDocumentLauncher.launch(arrayOf("*/*"))
        if (launch != PickerLaunch.LAUNCHED) {
            pendingKind = null
            pickerError = launch.failureMessage
        }
    }

    fun runFerrumVaultImport() {
        val uri = pickedFileUri ?: return
        if (work != null) return
        dialogError = null
        val job = scope.launch(start = CoroutineStart.LAZY) {
            val me = coroutineContext[Job]
            try {
                // The shell's own reading of the picked file — and the only thing "This file
                // couldn't be read." is ever said about. Bounded in size (ImportSizeLimit), not
                // in time: the stream is another app's. So it can be abandoned — Cancel does.
                val bytes = try {
                    ImportSizeLimit.readBytes(context.contentResolver, uri)
                } catch (e: ImportSizeLimit.TooLargeException) {
                    dialogError = ImportSizeLimit.TOO_LARGE_MESSAGE
                    return@launch
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    dialogError = "This file couldn't be read."
                    return@launch
                } finally {
                    if (work === me) readingFile = false
                }
                // The slow part of this (deriving the key) is where a lock is most likely to
                // land. The core then writes nothing and answers `Locked`; and a report that
                // comes back to a session that has ended is not shown.
                //
                // What the file held that could not be an account here is in `skipped`, with
                // the reason for each — not in the report's count of skipped entries.
                val typed = passphrase
                val call = importChoices.importing(
                    ImportOrigin.IMPORT_SCREEN,
                    { it.outcome },
                    { ImportExtras.FerrumVault(it.total, it.skipped) },
                ) { handle -> handle.importFerrumvault(bytes, typed) }
                when (call) {
                    // Not started: this screen is no longer the one on top.
                    null -> Unit
                    // FR-IM-1: a wrong passphrase reads as "wrong passphrase", not "corrupted
                    // file" — each of the core's refusals has its own sentence — and a vault
                    // that could not be saved as that, not as a file that could not be read.
                    is ImportCall.Failed -> dialogError = call.message
                    is ImportCall.Answered -> {
                        pickedFileUri = null
                        passphrase = ""
                        call.report?.let { report -> call.extras.outcome(report)?.let(onImported) }
                    }
                }
            } finally {
                if (work === me) work = null
            }
        }
        work = job
        readingFile = true
        job.start()
    }

    // An import started here that asked which accounts to keep has ended: show what it did, or
    // why it did nothing — as an import that asked nothing would have.
    LaunchedEffect(importChoices.ended) {
        when (val ended = importChoices.takeEnded(ImportOrigin.IMPORT_SCREEN)) {
            is ImportChoicesEnded.Imported -> ended.extras.outcome(ended.report)?.let(onImported)
            is ImportChoicesEnded.Failed -> pickerError = ended.message
            is ImportChoicesEnded.Cancelled, null -> Unit
        }
    }

    // While it is waiting, this screen is the choices screen: see [ImportChoicesScreen].
    val waiting = importChoices.pending
    if (waiting != null && waiting.origin == ImportOrigin.IMPORT_SCREEN) {
        ImportChoicesScreen(waiting, importChoices)
        return
    }

    // While the core has this screen's import call, the screen is not left: what comes back — a
    // result, or questions — has nowhere else to arrive. Only for that long. While the picked
    // file is still being read, Back and Cancel work and abandon the read: that read is another
    // app's document provider answering, or not answering, and nobody is kept waiting for it.
    val inCore = importChoices.inFlight == ImportOrigin.IMPORT_SCREEN
    val busy = work != null || inCore
    fun abandonRead() {
        if (!readingFile) return
        work?.cancel()
        work = null
        readingFile = false
        pendingKind = null
    }
    fun closePassphraseDialog() {
        abandonRead()
        // The typed passphrase goes with the dialog, not just when the next file is picked.
        pickedFileUri = null
        passphrase = ""
        dialogError = null
    }
    BackHandler(enabled = inCore) {}
    BackHandler(enabled = !inCore && readingFile) {
        abandonRead()
        onBack()
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(
                    onClick = {
                        abandonRead()
                        onBack()
                    },
                    enabled = !inCore,
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = if (inCore) FerrumColors.TextTertiary else FerrumColors.TextPrimary,
                    )
                }
                Text(text = "Import", color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            }

            LazyColumn(
                modifier = Modifier.weight(1f, fill = true).fillMaxWidth(),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 20.dp, vertical = 8.dp),
            ) {
                item {
                    Text(
                        text = "Bring your accounts from a backup or from another authenticator.",
                        color = FerrumColors.TextSecondary,
                        fontSize = 15.sp,
                    )
                    if (pickerError != null) {
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(text = pickerError ?: "", color = FerrumColors.Danger, fontSize = 13.sp)
                    }
                    Spacer(modifier = Modifier.height(20.dp))
                }
                item {
                    ImportSourceRow(
                        icon = R.drawable.ic_vault_file,
                        title = "Ferrum vault file",
                        subtitle = ".ferrumvault, encrypted",
                        enabled = !busy,
                        onClick = { pickFile(PendingImportKind.FERRUM_VAULT) },
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                }
                item {
                    ImportSourceRow(
                        icon = R.drawable.ic_google_auth,
                        title = "Google Authenticator",
                        subtitle = "Scan its export QR codes",
                        enabled = !busy,
                        onClick = onGoogleAuth,
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                }
                item {
                    // `s7_apps`: fans out to a sub-picker (Aegis/2FAS/Ente/Proton), rather than
                    // importing anything directly from this row (FR-IM-5).
                    ImportSourceRow(
                        icon = R.drawable.ic_download,
                        title = "Other authenticator apps",
                        subtitle = "Aegis, 2FAS, Ente Auth, Proton",
                        enabled = !busy,
                        onClick = onOtherApps,
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                }
                item {
                    // `s7_cxf`: CXF 1.0 JSON needs no passphrase prompt (FR-IM-4), so it's a
                    // direct file pick handled inline by `openDocumentLauncher` above, same as the
                    // `.ferrumvault` row minus the dialog.
                    ImportSourceRow(
                        icon = R.drawable.ic_exchange,
                        title = "Credential Exchange file",
                        subtitle = "CXF 1.0 JSON",
                        enabled = !busy,
                        onClick = {
                            cxfError = null
                            pickFile(PendingImportKind.CXF)
                        },
                    )
                    if (busy && pendingKind == PendingImportKind.CXF) {
                        Spacer(modifier = Modifier.height(8.dp))
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = FerrumColors.Accent, strokeWidth = 2.dp)
                    }
                    if (cxfError != null) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(text = cxfError ?: "", color = FerrumColors.Danger, fontSize = 13.sp)
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                }
                item {
                    ImportSourceRow(
                        icon = R.drawable.ic_plain_list,
                        title = "Plain otpauth:// list",
                        subtitle = "One URI per line",
                        enabled = !busy,
                        onClick = onPlainList,
                    )
                }

                if (lastImportOutcome != null) {
                    item {
                        Spacer(modifier = Modifier.height(20.dp))
                        LastImportCard(lastImportOutcome)
                    }
                }

                item {
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(
                        text = "Imported entries are checked for duplicates.",
                        color = FerrumColors.TextTertiary,
                        fontSize = 12.5.sp,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                }
            }
        }
    }

    if (pickedFileUri != null) {
        AlertDialog(
            // Not while the core has the file — the key is being derived, or the import saved.
            onDismissRequest = { if (!inCore) closePassphraseDialog() },
            containerColor = FerrumColors.Surface,
            title = { Text(text = "Enter passphrase", color = FerrumColors.TextPrimary) },
            text = {
                Column {
                    Text(
                        text = "Enter the passphrase this backup was exported with.",
                        color = FerrumColors.TextSecondary,
                        fontSize = 13.sp,
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it; dialogError = null },
                        singleLine = true,
                        enabled = !busy,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = SecretFieldKeyboard.options,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = FerrumColors.Accent,
                            unfocusedBorderColor = FerrumColors.Border,
                            focusedTextColor = FerrumColors.TextPrimary,
                            unfocusedTextColor = FerrumColors.TextPrimary,
                        ),
                    )
                    // Half an emoji cannot be part of any passphrase: said under the field,
                    // and Import stays off, rather than the file being called wrong.
                    val passphraseProblem = UsableText.passphraseProblem(passphrase)
                    if (passphraseProblem != null) {
                        FieldProblemText(passphraseProblem)
                    }
                    if (dialogError != null) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(text = dialogError ?: "", color = FerrumColors.Danger, fontSize = 13.sp)
                    }
                }
            },
            confirmButton = {
                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        color = FerrumColors.Accent,
                        strokeWidth = 2.dp,
                    )
                } else {
                    TextButton(
                        onClick = { runFerrumVaultImport() },
                        enabled = UsableText.isWellFormed(passphrase),
                    ) {
                        Text(text = "Import", color = FerrumColors.Accent, fontWeight = FontWeight.SemiBold)
                    }
                }
            },
            dismissButton = {
                TextButton(
                    // Cancel abandons a file that is still being read. Once the core has it,
                    // there is nothing to walk away from until it answers.
                    enabled = !inCore,
                    onClick = { closePassphraseDialog() },
                ) {
                    Text(text = "Cancel", color = FerrumColors.TextSecondary)
                }
            },
        )
    }
}

@Composable
private fun ImportSourceRow(icon: Int, title: String, subtitle: String, enabled: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(FerrumColors.Surface)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(FerrumColors.SurfaceVariant),
            contentAlignment = Alignment.Center,
        ) {
            Image(painter = painterResource(icon), contentDescription = null, colorFilter = FerrumIconTint.onSurface)
        }
        Spacer(modifier = Modifier.size(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, color = FerrumColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Text(text = subtitle, color = FerrumColors.TextSecondary, fontSize = 12.5.sp)
        }
        Text(text = "〉", color = FerrumColors.TextTertiary, fontSize = 14.sp)
    }
}

@Composable
private fun LastImportCard(outcome: ImportOutcome) {
    // The design's "Last import" card (`s7_result` on the Quar artboard) uses a green success
    // palette: `#0b2212` fill, `#1c5a2a` 1px border, and a `#04130a` check on the `#6cf56a`
    // circle — i.e. the palette's SuccessBackground / SuccessBorder / AccentOnDark-on-Accent
    // roles, which is how iOS's `ImportResultCard` draws it. The fill used to be that dark hex
    // as a literal, under text in themed roles: in the light theme, dark text on a dark green
    // card. (The border and the visible check were missing in both themes.)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(FerrumColors.SuccessBackground)
            .border(1.dp, FerrumColors.SuccessBorder, RoundedCornerShape(16.dp))
            .padding(20.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier.size(22.dp).clip(CircleShape).background(FerrumColors.Accent),
                contentAlignment = Alignment.Center,
            ) {
                Image(
                    painter = painterResource(R.drawable.ic_checkmark),
                    contentDescription = null,
                    colorFilter = FerrumIconTint.onAccent,
                )
            }
            Spacer(modifier = Modifier.size(8.dp))
            Text(text = "Last import finished", color = FerrumColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        }
        Spacer(modifier = Modifier.height(16.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            ResultStat(count = outcome.report.added, label = "added")
            ResultStat(count = outcome.report.updated, label = "updated")
            ResultStat(count = outcome.report.skipped, label = "skipped")
        }

        when (outcome) {
            is ImportOutcome.GoogleAuthenticator -> {
                com.ferrumsec.authenticator.ImportResultFormatting.unsupportedCalloutOrNull(outcome.totalUnsupported)
                    ?.let { callout ->
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(text = callout, color = FerrumColors.AmberText, fontSize = 13.sp)
                    }
            }
            is ImportOutcome.PlainOtpauthList -> {
                if (outcome.badLines.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = "${outcome.badLines.size} line${if (outcome.badLines.size == 1) "" else "s"} could not be imported:",
                        color = FerrumColors.AmberText,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    outcome.badLines.forEach { line ->
                        Text(
                            text = com.ferrumsec.authenticator.ImportResultFormatting.badLineDescription(line),
                            color = FerrumColors.TextSecondary,
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(top = 4.dp),
                        )
                    }
                }
            }
            // A Ferrum vault file's left-out entries are shown exactly as another app's are:
            // the same component, the same wording.
            is ImportOutcome.ThirdParty -> SkippedRecords(outcome.skipped, outcome.total)
            is ImportOutcome.FerrumVault -> SkippedRecords(outcome.skipped, outcome.total)
            is ImportOutcome.Ente -> {
                if (outcome.badLines.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = "${outcome.badLines.size} entr${if (outcome.badLines.size == 1) "y" else "ies"} could not be imported:",
                        color = FerrumColors.AmberText,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    outcome.badLines.forEach { line ->
                        Text(
                            text = com.ferrumsec.authenticator.ImportResultFormatting.badLineDescription(line),
                            color = FerrumColors.TextSecondary,
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(top = 4.dp),
                        )
                    }
                }
            }
        }
    }
}

/** Which row's file [ImportScreen]'s shared `ACTION_OPEN_DOCUMENT` launcher is currently for. */
private enum class PendingImportKind { FERRUM_VAULT, CXF }

@Composable
private fun ResultStat(count: UInt, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = count.toString(),
            color = FerrumColors.TextPrimary,
            fontSize = 24.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
        )
        Text(text = label, color = FerrumColors.TextSecondary, fontSize = 12.5.sp)
    }
}
