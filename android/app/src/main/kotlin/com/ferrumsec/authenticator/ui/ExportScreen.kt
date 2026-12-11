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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrumsec.authenticator.ExportFileWriter
import com.ferrumsec.authenticator.ExportValidation
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.OwnPickerAutoLock
import com.ferrumsec.authenticator.PendingExportBytes
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.SensitiveActionAuth
import com.ferrumsec.authenticator.SettingsRepository
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiPassphraseStrength
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.passphraseStrength

/**
 * Export backup (FR-EX-1), matching the Quar design file's `s8` artboard ("8 Export"): a
 * passphrase entered twice with a live strength meter, a can't-recover warning, read-only
 * format/encryption rows, the big "Export encrypted file" button, and (S6) `s8`'s "Plain-text
 * export" footer link, which hands off to [PlaintextExportScreen] (FR-EX-3) — a separate screen,
 * not a variant of this one, since it needs its own re-authentication, its own distinct
 * unprotected-file warning, and a format choice this screen's passphrase flow has no use for.
 *
 * FR-LK-5: this screen re-authenticates (a fresh [SensitiveActionAuth.authenticate] call,
 * [SensitiveActionAuth]'s first real caller) the instant it's entered, *before* showing the real
 * passphrase UI — matching the PRD's "Settings, then Export. The user re-authenticates" flow step.
 * A failed/cancelled re-auth bounces straight back rather than ever drawing a passphrase field.
 */
@Composable
fun ExportScreen(
    activity: FragmentActivity,
    vaultRepository: VaultRepository,
    settingsRepository: SettingsRepository,
    ownPickerAutoLock: OwnPickerAutoLock,
    onBack: () -> Unit,
    onExported: () -> Unit,
    onPlaintextExport: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    var authorized by remember { mutableStateOf(false) }
    var authDenied by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        val ok = SensitiveActionAuth.authenticate(
            activity,
            title = "Confirm it's you",
            subtitle = "Required to export your accounts",
        )
        if (ok) authorized = true else authDenied = true
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        when {
            authDenied -> {
                // See ScreenExitGuard's doc comment: a BiometricPrompt showing on top of this
                // screen gets cancelled by the system the instant the whole app backgrounds,
                // reporting failure here just as FR-LK-2's auto-lock closes the vault — at which
                // point the app is locked and `FerrumApp` replaces this screen, navigation host
                // and all, with the Lock screen. Only pop locally when the vault is still open;
                // otherwise leaving this screen is already taken care of.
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
                val entryCount = remember {
                    if (vaultRepository.isOpen()) vaultRepository.requireHandle().listEntries().size else 0
                }

                var passphrase by remember { mutableStateOf("") }
                var confirmation by remember { mutableStateOf("") }
                var errorText by remember { mutableStateOf<String?>(null) }
                var exporting by remember { mutableStateOf(false) }
                // The sealed export, held only for the save picker's round trip and wiped on
                // every path that doesn't write it — see [PendingExportBytes].
                val pendingExport = remember { PendingExportBytes() }

                // One of the app's own pickers — see [rememberOwnPickerLauncher]: auto-lock is
                // held off while the user chooses where to save. If the vault locks before the
                // picker's result arrives, the launcher drops the result and nothing is written.
                val saveLauncher = rememberOwnPickerLauncher(
                    ActivityResultContracts.CreateDocument("application/octet-stream"),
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
                        // FR-EX-2: "last backed up" is only ever moved by a file that was really
                        // written — it is what hides the backup reminder.
                        settingsRepository.setLastExportTimestamp(System.currentTimeMillis() / 1000L)
                        onExported()
                    } else {
                        errorText = ExportFileWriter.WRITE_FAILED_MESSAGE
                    }
                }

                val strength = remember(passphrase) { passphraseStrength(passphrase) }

                fun startExport() {
                    errorText = null
                    val validationError = ExportValidation.validate(passphrase, confirmation)
                    if (validationError != null) {
                        errorText = ExportValidation.message(validationError)
                        return
                    }
                    exporting = true
                    scope.launch {
                        try {
                            val bytes = withContext(Dispatchers.IO) {
                                vaultRepository.requireHandle().exportToPassphrase(passphrase)
                            }
                            pendingExport.hold(bytes)
                            val stamp = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
                            // The derivation above takes a while, and the user may have left the
                            // app during it. The launcher then refuses to open a picker (and to
                            // suspend auto-lock for one) — see [OwnPickerLauncher].
                            val launch = saveLauncher.launch("ferrum-backup-$stamp.ferrumvault")
                            if (launch != PickerLaunch.LAUNCHED) {
                                pendingExport.wipe()
                                errorText = launch.failureMessage
                            }
                        } catch (e: FfiVaultException) {
                            errorText = FfiErrorMessages.forVaultError(e)
                        } finally {
                            exporting = false
                        }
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
                        Text(text = "Export backup", color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
                    }

                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .weight(1f)
                            .padding(horizontal = 20.dp)
                            .verticalScroll(rememberScrollState()),
                    ) {
                        Text(
                            text = "One encrypted file with all $entryCount " +
                                (if (entryCount == 1) "account" else "accounts") + ". " +
                                "Only your passphrase can open it.",
                            color = FerrumColors.TextSecondary,
                            fontSize = 15.sp,
                        )

                        Spacer(modifier = Modifier.height(20.dp))
                        SectionLabel("PASSPHRASE")
                        OutlinedTextField(
                            value = passphrase,
                            onValueChange = { passphrase = it; errorText = null },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            modifier = Modifier.fillMaxWidth(),
                            colors = passphraseFieldColors(isValidLength = passphrase.length >= ExportValidation.MIN_PASSPHRASE_LENGTH),
                        )

                        Spacer(modifier = Modifier.height(10.dp))
                        StrengthMeter(strength = strength)
                        Text(
                            text = ExportValidation.strengthLabel(strength, passphrase.length),
                            color = strengthColor(strength),
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(top = 6.dp),
                        )

                        Spacer(modifier = Modifier.height(20.dp))
                        SectionLabel("REPEAT PASSPHRASE")
                        OutlinedTextField(
                            value = confirmation,
                            onValueChange = { confirmation = it; errorText = null },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            modifier = Modifier.fillMaxWidth(),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = FerrumColors.Accent,
                                unfocusedBorderColor = FerrumColors.Border,
                                focusedTextColor = FerrumColors.TextPrimary,
                                unfocusedTextColor = FerrumColors.TextPrimary,
                            ),
                        )

                        val passphrasesMatch = passphrase.isNotEmpty() && passphrase == confirmation
                        if (passphrasesMatch) {
                            Row(
                                modifier = Modifier.padding(top = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                androidx.compose.foundation.Image(
                                    painter = painterResource(R.drawable.ic_checkmark),
                                    contentDescription = null,
                                    colorFilter = FerrumIconTint.onSurface,
                                )
                                Spacer(modifier = Modifier.size(6.dp))
                                Text(text = "Passphrases match", color = FerrumColors.Accent, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }

                        if (errorText != null) {
                            Spacer(modifier = Modifier.height(10.dp))
                            Text(text = errorText ?: "", color = FerrumColors.Danger, fontSize = 13.sp)
                        }

                        Spacer(modifier = Modifier.height(20.dp))
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(FerrumColors.AmberSurface)
                                .padding(16.dp),
                        ) {
                            Text(
                                text = com.ferrumsec.authenticator.ExportWarnings.ENCRYPTED_EXPORT_WARNING,
                                color = FerrumColors.AmberText,
                                fontSize = 14.sp,
                            )
                        }

                        Spacer(modifier = Modifier.height(20.dp))
                        MetadataRow(label = "Format", value = ".ferrumvault")
                        MetadataRow(label = "Encryption", value = "Argon2id, XChaCha20-Poly1305")

                        Spacer(modifier = Modifier.height(24.dp))
                        Button(
                            onClick = { startExport() },
                            enabled = !exporting,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = FerrumColors.Accent,
                                contentColor = FerrumColors.AccentOnDark,
                            ),
                        ) {
                            if (exporting) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(20.dp),
                                    color = FerrumColors.AccentOnDark,
                                    strokeWidth = 2.dp,
                                )
                            } else {
                                Text(text = "Export encrypted file", fontWeight = FontWeight.Bold)
                            }
                        }

                        Spacer(modifier = Modifier.height(20.dp))
                        Text(
                            text = "Plain-text export",
                            color = FerrumColors.TextSecondary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onPlaintextExport)
                                .padding(vertical = 8.dp),
                        )
                        Spacer(modifier = Modifier.height(16.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text = text,
        color = FerrumColors.TextTertiary,
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(bottom = 8.dp),
    )
}

@Composable
private fun passphraseFieldColors(isValidLength: Boolean) = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = if (isValidLength) FerrumColors.Accent else FerrumColors.Border,
    unfocusedBorderColor = if (isValidLength) FerrumColors.Accent else FerrumColors.Border,
    focusedTextColor = FerrumColors.TextPrimary,
    unfocusedTextColor = FerrumColors.TextPrimary,
)

@Composable
private fun StrengthMeter(strength: FfiPassphraseStrength) {
    val filled = ExportValidation.filledSegments(strength)
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        repeat(ExportValidation.SEGMENT_COUNT) { index ->
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(4.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(if (index < filled) strengthColor(strength) else FerrumColors.Border),
            )
        }
    }
}

@Composable
private fun strengthColor(strength: FfiPassphraseStrength) = when (strength) {
    FfiPassphraseStrength.TOO_SHORT -> FerrumColors.Danger
    FfiPassphraseStrength.WEAK -> FerrumColors.Danger
    FfiPassphraseStrength.FAIR -> FerrumColors.AmberDot
    FfiPassphraseStrength.GOOD, FfiPassphraseStrength.STRONG -> FerrumColors.Accent
}

@Composable
private fun MetadataRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(text = label, color = FerrumColors.TextSecondary, fontSize = 13.5.sp)
        Text(
            text = value,
            color = FerrumColors.TextSecondary,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            textAlign = TextAlign.End,
        )
    }
}
