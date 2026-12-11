package com.ferrumsec.authenticator.ui

import android.net.Uri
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
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.ImportOutcome
import com.ferrumsec.authenticator.ImportResultFormatting
import com.ferrumsec.authenticator.ImportSizeLimit
import com.ferrumsec.authenticator.OwnPickerAutoLock
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.ThirdPartySource
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle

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
    vaultRepository: VaultRepository,
    ownPickerAutoLock: OwnPickerAutoLock,
    onBack: () -> Unit,
    onDone: (ImportOutcome) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var pendingImport by remember { mutableStateOf<((VaultHandle, String) -> ImportOutcome)?>(null) }
    var importing by remember { mutableStateOf(false) }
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
        importing = true
        scope.launch {
            try {
                // Bounded: never more than the import limit is read (see ImportSizeLimit).
                val text = withContext(Dispatchers.IO) { ImportSizeLimit.readText(context.contentResolver, uri) }
                result = vaultRepository.inSession { handle ->
                    withContext(Dispatchers.IO) { importFn(handle, text) }
                }
            } catch (e: FfiVaultException) {
                // FR-IM-5: a wrong-format pick (e.g. a .ferrumvault file on the Aegis row) must
                // fail with a specific reason, not a crash or a silent zero-import — the native
                // parser already distinguishes "not valid Aegis JSON" from "encrypted", etc.
                errorText = FfiErrorMessages.forVaultError(e)
            } catch (e: ImportSizeLimit.TooLargeException) {
                errorText = ImportSizeLimit.TOO_LARGE_MESSAGE
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                errorText = "This file couldn't be read."
            } finally {
                importing = false
            }
        }
    }

    fun pickFile(importFn: (VaultHandle, String) -> ImportOutcome) {
        pendingImport = importFn
        val launch = openDocumentLauncher.launch(arrayOf("*/*"))
        if (launch != PickerLaunch.LAUNCHED) {
            // No picker opened (see [PickerLaunch]), so no result is coming.
            pendingImport = null
            errorText = launch.failureMessage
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
                    enabled = !importing,
                    onClick = {
                        pickFile { handle, text ->
                            val r = handle.importAegis(text)
                            ImportOutcome.ThirdParty(r.report, r.total, r.skipped, ThirdPartySource.AEGIS)
                        }
                    },
                )
                Spacer(modifier = Modifier.height(12.dp))
                OtherAppRow(
                    title = "2FAS",
                    subtitle = "Plaintext backup (no password)",
                    enabled = !importing,
                    onClick = {
                        pickFile { handle, text ->
                            val r = handle.importTwofas(text)
                            ImportOutcome.ThirdParty(r.report, r.total, r.skipped, ThirdPartySource.TWOFAS)
                        }
                    },
                )
                Spacer(modifier = Modifier.height(12.dp))
                OtherAppRow(
                    title = "Ente Auth",
                    subtitle = "Plaintext export",
                    enabled = !importing,
                    onClick = {
                        pickFile { handle, text ->
                            val r = handle.importEnte(text)
                            ImportOutcome.Ente(r.report, r.badLines)
                        }
                    },
                )
                Spacer(modifier = Modifier.height(12.dp))
                OtherAppRow(
                    title = "Proton Authenticator",
                    subtitle = "JSON export (no password)",
                    enabled = !importing,
                    onClick = {
                        pickFile { handle, text ->
                            val r = handle.importProton(text)
                            ImportOutcome.ThirdParty(r.report, r.total, r.skipped, ThirdPartySource.PROTON)
                        }
                    },
                )

                if (importing) {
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
            is ImportOutcome.ThirdParty -> {
                if (outcome.skipped.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = ImportResultFormatting.skippedCountSummary(outcome.skipped.size, outcome.total),
                        color = FerrumColors.AmberText,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    outcome.skipped.forEach { warning ->
                        Text(
                            text = ImportResultFormatting.skippedWarningDescription(warning),
                            color = FerrumColors.TextSecondary,
                            fontSize = 12.5.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(top = 4.dp),
                        )
                    }
                }
            }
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
            is ImportOutcome.FerrumVault, is ImportOutcome.GoogleAuthenticator, is ImportOutcome.PlainOtpauthList -> Unit
        }
    }
}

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
