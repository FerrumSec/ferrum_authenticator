package com.ferrumsec.authenticator.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.ferrumsec.authenticator.ImportCall
import com.ferrumsec.authenticator.ImportChoicesController
import com.ferrumsec.authenticator.ImportChoicesEnded
import com.ferrumsec.authenticator.ImportExtras
import com.ferrumsec.authenticator.ImportOrigin
import com.ferrumsec.authenticator.ImportOutcome
import com.ferrumsec.authenticator.ImportResultFormatting
import com.ferrumsec.authenticator.ScannedCodeLedger
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Import > Google Authenticator (FR-IM-2): the same CameraX+ZXing pipeline
 * [CameraPreviewWithAnalysis]/[com.ferrumsec.authenticator.QrAnalyzer] that Add-by-QR uses, pointed
 * at `core/ffi`'s [uniffi.ferrum_ffi.VaultHandle.importGoogleMigration] instead of
 * `parseOtpauth` — this file never interprets the decoded string itself (I3). One
 * `otpauth-migration://offline?data=...` QR code is one complete batch; Google's own export can
 * split accounts across several such codes, so this screen keeps running totals across repeated
 * scans and shows "n of m" (via the batch's own `batchIndex`/`batchSize`) until the user taps
 * Done.
 *
 * There is no dedicated "confirm this scan" tap, matching the continuous-scanning feel of
 * Add-by-QR — so the camera reports the same still-framed code many times a second, and
 * [ScannedCodeLedger] is what turns that into "each distinct code is imported once": one import
 * at a time, never the same code twice, and a short pause after a failed one.
 *
 * Threading: [CameraPreviewWithAnalysis] delivers each decoded string on the main thread. The
 * import itself — a `core/ffi` call that parses the payload and rewrites the vault file — runs on
 * [Dispatchers.IO]; the totals and status text are updated back on the main thread.
 */
@Composable
fun ImportGoogleAuthScreen(
    importChoices: ImportChoicesController,
    onBack: () -> Unit,
    onDone: (ImportOutcome.GoogleAuthenticator) -> Unit,
) {
    val context = LocalContext.current

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var requestedOnce by remember { mutableStateOf(false) }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted -> hasCameraPermission = granted }

    val scope = rememberCoroutineScope()
    val ledger = remember { ScannedCodeLedger() }

    var totalAdded by remember { mutableStateOf(0u) }
    var totalUpdated by remember { mutableStateOf(0u) }
    var totalSkipped by remember { mutableStateOf(0u) }
    var totalUnsupported by remember { mutableStateOf(0u) }
    var scannedCodes by remember { mutableStateOf(0) }
    var progressLabel by remember { mutableStateOf<String?>(null) }
    var statusText by remember { mutableStateOf("Point the camera at a Google Authenticator export QR code") }
    var isError by remember { mutableStateOf(false) }

    // One code's accounts are in the vault: add them to the running totals. Called for a code
    // that went straight in, and for one that asked which accounts to keep, once it has been
    // answered — the same summary either way.
    fun codeImported(report: uniffi.ferrum_ffi.FfiMergeReport, batch: ImportExtras.GoogleBatch) {
        ledger.finishImported()
        totalAdded += report.added
        totalUpdated += report.updated
        totalSkipped += report.skipped
        totalUnsupported += batch.unsupported
        scannedCodes += 1
        progressLabel = ImportResultFormatting.batchProgressLabel(batch.batchIndex, batch.batchSize)
        isError = false
        statusText = "Scanned code $scannedCodes — point at the next one, or tap Done"
    }

    // Main thread. `raw` is seed-bearing: it goes to the one `core/ffi` call below and nowhere
    // else — the ledger keeps a fingerprint of it, not the text (I2).
    fun handleDecoded(raw: String) {
        if (!ledger.tryBegin(raw, SystemClock.elapsedRealtime())) return
        scope.launch {
            try {
                // In — or this code asks which accounts to keep. Then nothing has been
                // imported, this screen is the choices screen (and the camera goes with it:
                // the next code cannot be scanned until this one is answered or backed out of),
                // and the ledger's slot stays taken until `importChoices.ended` says how it went.
                val call = importChoices.importing(
                    ImportOrigin.GOOGLE_AUTHENTICATOR,
                    { it.outcome },
                    { ImportExtras.GoogleBatch(it.unsupported, it.batchIndex, it.batchSize) },
                ) { handle -> handle.importGoogleMigration(raw) }
                when (call) {
                    // Not started: this screen is no longer the one on top, or another code's
                    // import is still under way. The code may be offered again.
                    null -> ledger.finishFailed(SystemClock.elapsedRealtime())
                    is ImportCall.Failed -> {
                        ledger.finishFailed(SystemClock.elapsedRealtime())
                        // No message when the vault locked underneath the import: the Lock
                        // screen is replacing this one, and there is nothing to say here.
                        // (The import may still have been saved before the lock landed; its
                        // report then reaches nobody, and the list shows it after the unlock.)
                        call.message?.let { message ->
                            isError = true
                            statusText = message
                        }
                    }
                    is ImportCall.Answered -> {
                        val report = call.report
                        val batch = call.extras as? ImportExtras.GoogleBatch
                        if (report != null && batch != null) {
                            codeImported(report, batch)
                        } else if (importChoices.pending?.origin != ImportOrigin.GOOGLE_AUTHENTICATOR) {
                            // It asked, and the questions were not put up (this screen had
                            // been left): the import was dropped, and the ledger's slot with it.
                            ledger.finishFailed(SystemClock.elapsedRealtime())
                        }
                    }
                }
            } catch (e: CancellationException) {
                // This screen went away mid-import (back, or the app locked). Nothing to update.
                ledger.finishFailed(SystemClock.elapsedRealtime())
                throw e
            }
        }
    }

    // A code that asked which accounts to keep has been answered, or backed out of.
    LaunchedEffect(importChoices.ended) {
        when (val ended = importChoices.takeEnded(ImportOrigin.GOOGLE_AUTHENTICATOR)) {
            is ImportChoicesEnded.Imported ->
                (ended.extras as? ImportExtras.GoogleBatch)?.let { codeImported(ended.report, it) }
            is ImportChoicesEnded.Failed -> {
                // Not carried out, or not known to have been: a refusal or a failed save changed
                // nothing; an answer the core broke off may have been saved before it broke off
                // (`ImportChoicesEnded.Failed`), and the running totals above do not count it
                // either way. The same code may be scanned again after a moment; an account it
                // did bring in is found there by the next import, not added twice (FORMAT.md §6).
                ledger.finishFailed(SystemClock.elapsedRealtime())
                isError = true
                statusText = ended.message
            }
            is ImportChoicesEnded.Cancelled -> {
                // The user backed out of this code. It is not offered again while this screen
                // is open — the camera is very likely still pointed at it, and would otherwise
                // bring the same questions straight back.
                ledger.finishDeclined()
                isError = false
                statusText = GoogleImportCopy.CODE_NOT_IMPORTED
            }
            null -> Unit
        }
    }

    // While a code is waiting, this screen is the choices screen: see [ImportChoicesScreen].
    val waiting = importChoices.pending
    if (waiting != null && waiting.origin == ImportOrigin.GOOGLE_AUTHENTICATOR) {
        ImportChoicesScreen(waiting, importChoices)
        return
    }

    // While a scanned code is being imported this screen is not left: what comes back — its
    // accounts for the running totals, or questions — has nowhere else to arrive.
    val busy = importChoices.inFlight == ImportOrigin.GOOGLE_AUTHENTICATOR
    BackHandler(enabled = busy) {}

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack, enabled = !busy) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = if (busy) FerrumColors.TextTertiary else FerrumColors.TextPrimary,
                    )
                }
                Text(text = "Google Authenticator", color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            }

            if (!hasCameraPermission) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Text(
                        text = "Ferrum needs the camera to scan the export QR codes",
                        color = FerrumColors.TextPrimary,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(
                        onClick = { requestedOnce = true; permissionLauncher.launch(Manifest.permission.CAMERA) },
                        colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Accent, contentColor = FerrumColors.AccentOnDark),
                    ) {
                        Text(text = if (requestedOnce) "Allow in Settings" else "Allow camera access")
                    }
                }
            } else {
                // The same viewfinder card and corner marks as Add-by-QR (and as iOS's
                // `GoogleMigrationImportView`); this screen used to show the bare preview.
                ScannerViewfinder(modifier = Modifier.fillMaxWidth().weight(1f), onDecoded = ::handleDecoded)

                Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
                    if (progressLabel != null) {
                        Text(text = progressLabel ?: "", color = FerrumColors.TextSecondary, fontSize = 13.sp)
                        Spacer(modifier = Modifier.height(4.dp))
                    }
                    Text(
                        text = statusText,
                        color = if (isError) FerrumColors.Danger else FerrumColors.TextPrimary,
                        fontSize = 14.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth(),
                    )

                    Spacer(modifier = Modifier.height(12.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        RunningStat(totalAdded, "added")
                        RunningStat(totalUpdated, "updated")
                        RunningStat(totalSkipped, "skipped")
                    }

                    ImportResultFormatting.unsupportedCalloutOrNull(totalUnsupported)?.let { callout ->
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(text = callout, color = FerrumColors.AmberText, fontSize = 12.5.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth())
                    }

                    Spacer(modifier = Modifier.height(16.dp))
                    Button(
                        onClick = {
                            onDone(
                                ImportOutcome.GoogleAuthenticator(
                                    report = uniffi.ferrum_ffi.FfiMergeReport(totalAdded, totalUpdated, totalSkipped),
                                    totalUnsupported = totalUnsupported,
                                    scannedCodes = scannedCodes,
                                ),
                            )
                        },
                        enabled = scannedCodes > 0 && !busy,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Accent, contentColor = FerrumColors.AccentOnDark),
                    ) {
                        Text(text = "Done", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

/** The scanner's own fixed text for a code the user backed out of. */
internal object GoogleImportCopy {
    const val CODE_NOT_IMPORTED = "That code was not imported. Point at the next one, or tap Done."
}

@Composable
private fun RunningStat(count: UInt, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text = count.toString(), color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        Text(text = label, color = FerrumColors.TextSecondary, fontSize = 12.sp)
    }
}
