package com.ferrumsec.authenticator.ui

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.ImportCall
import com.ferrumsec.authenticator.ImportChoicesController
import com.ferrumsec.authenticator.ImportChoicesEnded
import com.ferrumsec.authenticator.ImportExtras
import com.ferrumsec.authenticator.ImportOrigin
import com.ferrumsec.authenticator.ImportOutcome
import com.ferrumsec.authenticator.ImportResultFormatting
import com.ferrumsec.authenticator.ImportSizeLimit
import com.ferrumsec.authenticator.OwnPickerAutoLock
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.ThirdPartySource
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import uniffi.ferrum_ffi.FfiImportWarning

/**
 * Import > Other authenticator apps (FR-IM-5), matching the Quar design file's `s7_apps` row
 * ("Other authenticator apps" / "Aegis, 2FAS, Ente Auth, Proton") — a sub-picker, since that one
 * row fans out to four distinct plaintext export formats, each with its own
 * [uniffi.ferrum_ffi.VaultHandle] import method. One `ACTION_OPEN_DOCUMENT` picker is shared across
 * all four rows (only one import runs at a time); which method it feeds is decided per-row, not by
 * inspecting the picked file's contents here (I3 — only `core/ffi`'s own parsers ever look inside
 * the file).
 *
 * This screen never reads or displays a record's own secret-bearing text — only the merge counts
 * and each skipped record's safe `context`/`reason` pair the native call already produced (I2),
 * same discipline as [ImportPlainListScreen]'s bad-line list.
 */
@Composable
fun ImportOtherAppsScreen(
    ownPickerAutoLock: OwnPickerAutoLock,
    importChoices: ImportChoicesController,
    onBack: () -> Unit,
    onDone: (ImportOutcome) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var pendingImport by remember { mutableStateOf<OtherAppImport?>(null) }
    // The import this screen has under way, from the pick of a file to its result — and
    // whether it is still at the shell's own read of that file, which can be walked away from.
    var work by remember { mutableStateOf<Job?>(null) }
    var readingFile by remember { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<ImportOutcome?>(null) }

    // One of the app's own pickers — see [rememberOwnPickerLauncher]: auto-lock is held off for
    // the round trip, so the vault is still open for the import when the user comes back.
    val openDocumentLauncher = rememberOwnPickerLauncher(
        ActivityResultContracts.OpenDocument(),
        ownPickerAutoLock,
        // The vault locked while the picker was open: nothing is read, nothing is imported.
        onResultDropped = { pendingImport = null },
    ) { uri: Uri? ->
        val importFn = pendingImport
        pendingImport = null
        if (uri == null || importFn == null) {
            return@rememberOwnPickerLauncher
        }
        errorText = null
        result = null
        val job = scope.launch(start = CoroutineStart.LAZY) {
            val me = coroutineContext[Job]
            try {
                // The shell's own reading of the picked file — and the only thing "This file
                // couldn't be read." is ever said about. Bounded in size (ImportSizeLimit), not
                // in time: the stream is another app's. So it can be abandoned — see `leave`.
                val text = try {
                    ImportSizeLimit.readText(context.contentResolver, uri)
                } catch (e: ImportSizeLimit.TooLargeException) {
                    errorText = ImportSizeLimit.TOO_LARGE_MESSAGE
                    return@launch
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    errorText = "This file couldn't be read."
                    return@launch
                } finally {
                    if (work === me) readingFile = false
                }
                when (val call = importFn(text)) {
                    // Not started: this screen is no longer the one on top.
                    null -> Unit
                    // FR-IM-5: a wrong-format pick (e.g. a .ferrumvault file on the Aegis row)
                    // fails with a specific reason — the core tells "not valid Aegis JSON" from
                    // "encrypted", and so on — never a crash or a silent zero-import.
                    is ImportCall.Failed -> errorText = call.message
                    // Done — or the file asks which accounts to keep, and this screen is the
                    // choices screen until that ends; its result comes back through
                    // `importChoices.ended`.
                    is ImportCall.Answered -> call.report?.let { report -> result = call.extras.outcome(report) }
                }
            } finally {
                if (work === me) work = null
            }
        }
        work = job
        readingFile = true
        job.start()
    }

    fun pickFile(importFn: OtherAppImport) {
        pendingImport = importFn
        val launch = openDocumentLauncher.launch(arrayOf("*/*"))
        if (launch != PickerLaunch.LAUNCHED) {
            // No picker opened (see [PickerLaunch]), so no result is coming.
            pendingImport = null
            errorText = launch.failureMessage
        }
    }

    // An import started here that asked which accounts to keep has ended: show what it did, or
    // why it did nothing — as an import that asked nothing would have.
    LaunchedEffect(importChoices.ended) {
        when (val ended = importChoices.takeEnded(ImportOrigin.OTHER_APPS)) {
            is ImportChoicesEnded.Imported -> {
                errorText = null
                result = ended.extras.outcome(ended.report)
            }
            is ImportChoicesEnded.Failed -> errorText = ended.message
            is ImportChoicesEnded.Cancelled, null -> Unit
        }
    }

    // While it is waiting, this screen is the choices screen: see [ImportChoicesScreen].
    val waiting = importChoices.pending
    if (waiting != null && waiting.origin == ImportOrigin.OTHER_APPS) {
        ImportChoicesScreen(waiting, importChoices)
        return
    }

    // While the core has this screen's import call, the screen is not left: what comes back — a
    // result, or questions — has nowhere else to arrive. Only for that long. While the picked
    // file is still being read, Back works and abandons the read: that read is another app's
    // document provider answering, or not answering, and nobody is kept here waiting for it.
    val inCore = importChoices.inFlight == ImportOrigin.OTHER_APPS
    val busy = work != null || inCore
    fun leave() {
        if (readingFile) {
            work?.cancel()
            work = null
            readingFile = false
        }
        onBack()
    }
    BackHandler(enabled = inCore) {}
    BackHandler(enabled = !inCore && readingFile) { leave() }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = { leave() }, enabled = !inCore) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = if (inCore) FerrumColors.TextTertiary else FerrumColors.TextPrimary,
                    )
                }
                Text(
                    text = "Other authenticator apps",
                    color = FerrumColors.TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            Column(
                modifier = Modifier.fillMaxSize().weight(1f).padding(horizontal = 20.dp).verticalScroll(rememberScrollState()),
            ) {
                Text(
                    text = "Pick the app you exported from. Only plaintext (unencrypted) exports are supported.",
                    color = FerrumColors.TextSecondary,
                    fontSize = 14.sp,
                )
                Spacer(modifier = Modifier.height(20.dp))

                OtherAppRow(
                    title = "Aegis",
                    subtitle = "Plaintext JSON export",
                    enabled = !busy,
                    onClick = {
                        pickFile { text ->
                            importChoices.importing(
                                ImportOrigin.OTHER_APPS,
                                { it.outcome },
                                { ImportExtras.ThirdParty(it.total, it.skipped, ThirdPartySource.AEGIS) },
                            ) { handle -> handle.importAegis(text) }
                        }
                    },
                )
                Spacer(modifier = Modifier.height(12.dp))
                OtherAppRow(
                    title = "2FAS",
                    subtitle = "Plaintext backup (no password)",
                    enabled = !busy,
                    onClick = {
                        pickFile { text ->
                            importChoices.importing(
                                ImportOrigin.OTHER_APPS,
                                { it.outcome },
                                { ImportExtras.ThirdParty(it.total, it.skipped, ThirdPartySource.TWOFAS) },
                            ) { handle -> handle.importTwofas(text) }
                        }
                    },
                )
                Spacer(modifier = Modifier.height(12.dp))
                OtherAppRow(
                    title = "Ente Auth",
                    subtitle = "Plaintext export",
                    enabled = !busy,
                    onClick = {
                        pickFile { text ->
                            importChoices.importing(
                                ImportOrigin.OTHER_APPS,
                                { it.outcome },
                                { ImportExtras.Ente(it.badLines) },
                            ) { handle -> handle.importEnte(text) }
                        }
                    },
                )
                Spacer(modifier = Modifier.height(12.dp))
                OtherAppRow(
                    title = "Proton Authenticator",
                    subtitle = "JSON export (no password)",
                    enabled = !busy,
                    onClick = {
                        pickFile { text ->
                            importChoices.importing(
                                ImportOrigin.OTHER_APPS,
                                { it.outcome },
                                { ImportExtras.ThirdParty(it.total, it.skipped, ThirdPartySource.PROTON) },
                            ) { handle -> handle.importProton(text) }
                        }
                    },
                )

                if (busy) {
                    Spacer(modifier = Modifier.height(20.dp))
                    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = FerrumColors.Accent)
                    }
                }

                if (errorText != null) {
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(text = errorText ?: "", color = FerrumColors.Danger, fontSize = 13.sp)
                }

                val currentResult = result
                if (currentResult != null) {
                    Spacer(modifier = Modifier.height(20.dp))
                    ThirdPartyResultCard(currentResult)

                    Spacer(modifier = Modifier.height(20.dp))
                    Button(
                        onClick = { onDone(currentResult) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Surface, contentColor = FerrumColors.TextPrimary),
                    ) {
                        Text(text = "Done", fontWeight = FontWeight.SemiBold)
                    }
                }
                Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }
}

@Composable
private fun OtherAppRow(title: String, subtitle: String, enabled: Boolean, onClick: () -> Unit) {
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
            modifier = Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(FerrumColors.SurfaceVariant),
            contentAlignment = Alignment.Center,
        ) {
            androidx.compose.foundation.Image(
                painter = painterResource(R.drawable.ic_download),
                contentDescription = null,
                colorFilter = FerrumIconTint.onSurface,
            )
        }
        Spacer(modifier = Modifier.size(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, color = FerrumColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Text(text = subtitle, color = FerrumColors.TextSecondary, fontSize = 12.5.sp)
        }
        Text(text = "〉", color = FerrumColors.TextTertiary, fontSize = 14.sp)
    }
}

/**
 * Renders any S6 import outcome's merge counts plus its own "what didn't make it" detail —
 * shared between this screen's immediate inline result and [ImportScreen]'s "Last import" card so
 * the two don't drift on how a skipped/bad-line list is worded.
 */
@Composable
internal fun ThirdPartyResultCard(outcome: ImportOutcome) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            // Themed, like the text on it — see [ImportScreen]'s "Last import" card for the
            // light-theme bug a fixed dark fill caused here too.
            .background(FerrumColors.SuccessBackground)
            .border(1.dp, FerrumColors.SuccessBorder, RoundedCornerShape(16.dp))
            .padding(20.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier.size(22.dp).clip(CircleShape).background(FerrumColors.Accent),
                contentAlignment = Alignment.Center,
            ) {
                androidx.compose.foundation.Image(
                    painter = painterResource(R.drawable.ic_checkmark),
                    contentDescription = null,
                    colorFilter = FerrumIconTint.onAccent,
                )
            }
            Spacer(modifier = Modifier.size(8.dp))
            Text(text = "Import finished", color = FerrumColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        }
        Spacer(modifier = Modifier.height(16.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            ThirdPartyResultStat(outcome.report.added, "added")
            ThirdPartyResultStat(outcome.report.updated, "updated")
            ThirdPartyResultStat(outcome.report.skipped, "skipped")
        }

        when (outcome) {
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
                            text = ImportResultFormatting.badLineDescription(line),
                            color = FerrumColors.TextSecondary,
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(top = 4.dp),
                        )
                    }
                }
            }
            is ImportOutcome.GoogleAuthenticator, is ImportOutcome.PlainOtpauthList -> Unit
        }
    }
}

/**
 * The records of an imported file that could not become accounts — "2 of 7 records could not be
 * imported:" and one line each, with the reason. One component for every file that has such
 * rows: another app's export and a Ferrum vault file alike, on the result card here and on the
 * Import screen's "Last import" card.
 */
@Composable
internal fun SkippedRecords(skipped: List<FfiImportWarning>, total: UInt) {
    if (skipped.isEmpty()) return
    Spacer(modifier = Modifier.height(12.dp))
    Text(
        text = ImportResultFormatting.skippedCountSummary(skipped.size, total),
        color = FerrumColors.AmberText,
        fontSize = 13.sp,
        fontWeight = FontWeight.SemiBold,
    )
    skipped.forEach { warning ->
        Text(
            text = ImportResultFormatting.skippedWarningDescription(warning),
            color = FerrumColors.TextSecondary,
            fontSize = 12.5.sp,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(top = 4.dp),
        )
    }
}

/** One row's import: runs the row's own core call on the picked file's text, through the controller. */
private typealias OtherAppImport = suspend (text: String) -> ImportCall<*>?

@Composable
private fun ThirdPartyResultStat(count: UInt, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = count.toString(),
            color = FerrumColors.TextPrimary,
            fontSize = 24.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
        )
        Text(text = label, color = FerrumColors.TextSecondary, fontSize = 12.5.sp, textAlign = TextAlign.Center)
    }
}
