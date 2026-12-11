package com.ferrumsec.authenticator.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.SystemClock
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
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.ImportOutcome
import com.ferrumsec.authenticator.ImportResultFormatting
import com.ferrumsec.authenticator.ScannedCodeLedger
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiVaultException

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
    vaultRepository: VaultRepository,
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

    // Main thread. `raw` is seed-bearing: it goes to the one `core/ffi` call below and nowhere
    // else — the ledger keeps a fingerprint of it, not the text (I2).
    fun handleDecoded(raw: String) {
        if (!ledger.tryBegin(raw, SystemClock.elapsedRealtime())) return
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    vaultRepository.requireHandle().importGoogleMigration(raw)
                }
                ledger.finishImported()
                totalAdded += result.report.added
                totalUpdated += result.report.updated
                totalSkipped += result.report.skipped
                totalUnsupported += result.unsupported
                scannedCodes = ledger.importedCount
                progressLabel = ImportResultFormatting.batchProgressLabel(result.batchIndex, result.batchSize)
                isError = false
                statusText = "Scanned code $scannedCodes — point at the next one, or tap Done"
            } catch (e: FfiVaultException) {
                ledger.finishFailed(SystemClock.elapsedRealtime())
                isError = true
                statusText = FfiErrorMessages.forVaultError(e)
            } catch (e: CancellationException) {
                // This screen went away mid-import (back, or the app locked). Nothing to update.
                ledger.finishFailed(SystemClock.elapsedRealtime())
                throw e
            } catch (e: IllegalStateException) {
                // The vault was closed underneath the import — auto-lock; the Lock screen is
                // about to replace this screen. Not a parse failure, so not `forVaultError`.
                ledger.finishFailed(SystemClock.elapsedRealtime())
                isError = true
                statusText = "Import was interrupted. Unlock and scan the code again."
            }
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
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
                        enabled = scannedCodes > 0,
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

@Composable
private fun RunningStat(count: UInt, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text = count.toString(), color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        Text(text = label, color = FerrumColors.TextSecondary, fontSize = 12.sp)
    }
}
