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
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrumsec.authenticator.Core
import com.ferrumsec.authenticator.ExportActions
import com.ferrumsec.authenticator.ExportBlockers
import com.ferrumsec.authenticator.ExportFileWriter
import com.ferrumsec.authenticator.ExportValidation
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.OwnPickerAutoLock
import com.ferrumsec.authenticator.PendingExportBytes
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.SensitiveActionAuth
import com.ferrumsec.authenticator.SettingsRepository
import com.ferrumsec.authenticator.UsableText
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.launch
import uniffi.ferrum_ffi.FfiPassphraseStrength
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Export backup (FR-EX-1), matching the Quar design file's `s8` artboard ("8 Export"): a
 * passphrase entered twice with a live strength meter, a can't-recover warning, read-only
 * format/encryption rows, the big "Export encrypted file" button, and (S6) `s8`'s "Plain-text
 * export" footer link, which hands off to [PlaintextExportScreen] (FR-EX-3) — a separate screen,
 * not a variant of this one, since it needs its own re-authentication, its own distinct
 * unprotected-file warning, and a format choice this screen's passphrase flow has no use for.
 *
 * FR-LK-5: **every export re-authenticates** — a fresh [SensitiveActionAuth.authenticate] each
 * time "Export encrypted file" is tapped, before anything is sealed
 * ([ExportActions.sealEncrypted]). The screen used to ask once, when it opened, and the button
 * could then be used repeatedly by whoever was holding the phone; asking on entry as well as per
 * export would prompt twice for the ordinary single export, so the on-entry prompt is gone. The
 * form itself shows nothing secret.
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

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        // `null` if the core broke the read off: then the sentence below does without a number
        // rather than say "all 0 accounts".
        val entryCount: Int? = remember {
            vaultRepository.read<Int?>(whenLocked = 0, whenBrokenOff = { null }) { it.listEntries().size }
        }

        var passphrase by remember { mutableStateOf("") }
        var confirmation by remember { mutableStateOf("") }
        var errorText by remember { mutableStateOf<String?>(null) }
        // An export refused because of particular accounts: which, and why — see [ExportBlockers].
        var blockedBy by remember { mutableStateOf<ExportBlockers.Notice?>(null) }
        var exporting by remember { mutableStateOf(false) }
        // The sealed export, held only for the save picker's round trip and wiped on
        // every path that doesn't write it — see [PendingExportBytes].
        val pendingExport = remember { PendingExportBytes() }
        // ...and wiped if this screen goes away while still holding it — left by back, or taken
        // down with the session when the vault locks. Without this the bytes were only dropped.
        DisposableEffect(pendingExport) {
            onDispose { pendingExport.wipe() }
        }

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

        val strength = remember(passphrase) { Core.passphraseStrength(passphrase) }
        // Half an emoji cannot be part of a passphrase: said under the field, with Export off.
        val passphraseProblem = remember(passphrase) { UsableText.passphraseProblem(passphrase) }

        fun startExport() {
            errorText = null
            blockedBy = null
            val validationError = ExportValidation.validate(passphrase, confirmation)
            if (validationError != null) {
                errorText = ExportValidation.message(validationError)
                return
            }
            exporting = true
            scope.launch {
                try {
                    // A prompt, then a key derivation: seconds in which the vault can lock.
                    // Bytes that come back to a session that has ended are overwritten and
                    // never held (VaultRepository.inSession).
                    val bytes = vaultRepository.inSession { handle ->
                        ExportActions.sealEncrypted(handle, passphrase) {
                            SensitiveActionAuth.authenticate(
                                activity,
                                title = "Confirm it's you",
                                subtitle = "Required to export your accounts",
                            )
                        }
                    }
                    if (bytes == null) {
                        errorText = ExportActions.NOT_CONFIRMED_MESSAGE
                        return@launch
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
                } catch (e: FfiVaultException.Malformed) {
                    // The core will not write this backup. Nothing was wrong with a file — there
                    // is none — so "isn't a valid Ferrum vault file" was never true here. Ask
                    // the core whether particular accounts are in the way, and name them.
                    when (val why = ExportBlockers.explain(e, vaultRepository)) {
                        is ExportBlockers.Explanation.Accounts -> blockedBy = why.notice
                        ExportBlockers.Explanation.General -> errorText = ExportBlockers.GENERAL
                        // Not about the vault or any account: see [ExportBlockers.Explanation].
                        ExportBlockers.Explanation.UnusablePassphrase -> errorText = UsableText.PASSPHRASE_PROBLEM
                        // The export, or the question about it, was broken off by the core.
                        // No bytes came back, so nothing is held and no picker is opened.
                        ExportBlockers.Explanation.BrokenOff -> errorText = Core.BROKE_OFF_MESSAGE
                        ExportBlockers.Explanation.Locked -> Unit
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
                    text = ExportValidation.summary(entryCount),
                    color = FerrumColors.TextSecondary,
                    fontSize = 15.sp,
                )

                Spacer(modifier = Modifier.height(20.dp))
                SectionLabel("PASSPHRASE")
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it; errorText = null },
                    singleLine = true,
                    isError = passphraseProblem != null,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = SecretFieldKeyboard.options,
                    modifier = Modifier.fillMaxWidth().fieldProblem(passphraseProblem),
                    colors = passphraseFieldColors(isValidLength = passphrase.length >= ExportValidation.MIN_PASSPHRASE_LENGTH),
                )
                if (passphraseProblem != null) {
                    FieldProblemText(passphraseProblem)
                }

                Spacer(modifier = Modifier.height(10.dp))
                // No strength to show if the core broke the call off (`Core.passphraseStrength`):
                // an empty meter and no label, not "Too short" under a passphrase that is not.
                StrengthMeter(strength = strength)
                if (strength != null) {
                    Text(
                        text = ExportValidation.strengthLabel(strength, passphrase.length),
                        color = strengthColor(strength),
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                }

                Spacer(modifier = Modifier.height(20.dp))
                SectionLabel("REPEAT PASSPHRASE")
                OutlinedTextField(
                    value = confirmation,
                    onValueChange = { confirmation = it; errorText = null },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = SecretFieldKeyboard.options,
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
                blockedBy?.let { notice ->
                    Spacer(modifier = Modifier.height(10.dp))
                    ExportBlockedNotice(notice)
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

                // Design file (`s8_backup_note`, "Backup is the only way back"): "Exo 2 13.5
                // 400", `#93a0b0`, left-aligned in the full 342-wide column at 1.4 line height,
                // 21.6 below the Encryption row's text — of which that row's own bottom padding
                // is 8 — and above the export button. Plain text, so TalkBack reads it in order
                // and it grows with the system font size; it sits in this screen's one
                // scrolling column with everything else, so at any size the button below it is
                // reached by scrolling and never ends up under the system bars.
                Spacer(modifier = Modifier.height(14.dp))
                Text(
                    text = com.ferrumsec.authenticator.ExportWarnings.BACKUP_IS_THE_ONLY_WAY_BACK,
                    color = FerrumColors.TextSecondary,
                    fontSize = 13.5.sp,
                    lineHeight = 18.9.sp,
                    modifier = Modifier.fillMaxWidth(),
                )

                Spacer(modifier = Modifier.height(24.dp))
                Button(
                    onClick = { startExport() },
                    enabled = !exporting && passphraseProblem == null,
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

/**
 * Why the export was refused, when particular accounts are why: how many, up to five of them by
 * name with what is too long, and what to do about it. One thing to a screen reader, read in
 * order.
 */
@Composable
private fun ExportBlockedNotice(notice: ExportBlockers.Notice) {
    Column(modifier = Modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = notice.asText }) {
        Text(text = notice.header, color = FerrumColors.Danger, fontSize = 13.sp)
        for (line in notice.lines) {
            Spacer(modifier = Modifier.height(6.dp))
            // The name can itself be hundreds of characters — that may be the very thing that
            // is too long: one line, cut at the end.
            Text(
                text = line.name,
                color = FerrumColors.TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(text = line.reasons, color = FerrumColors.TextSecondary, fontSize = 13.sp)
        }
        notice.more?.let {
            Spacer(modifier = Modifier.height(6.dp))
            Text(text = it, color = FerrumColors.TextSecondary, fontSize = 13.sp)
        }
        notice.hint?.let {
            Spacer(modifier = Modifier.height(8.dp))
            Text(text = it, color = FerrumColors.TextPrimary, fontSize = 13.sp)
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
private fun StrengthMeter(strength: FfiPassphraseStrength?) {
    val filled = strength?.let { ExportValidation.filledSegments(it) } ?: 0
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        repeat(ExportValidation.SEGMENT_COUNT) { index ->
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(4.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(if (strength != null && index < filled) strengthColor(strength) else FerrumColors.Border),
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
