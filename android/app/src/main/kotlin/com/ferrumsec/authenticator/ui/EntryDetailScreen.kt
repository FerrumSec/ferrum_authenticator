package com.ferrumsec.authenticator.ui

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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrumsec.authenticator.Core
import com.ferrumsec.authenticator.DrawnRead
import com.ferrumsec.authenticator.CodeAccessibility
import com.ferrumsec.authenticator.EntryDetailActions
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.FieldLimits
import com.ferrumsec.authenticator.displayName
import com.ferrumsec.authenticator.HotpGenerateGate
import com.ferrumsec.authenticator.QrCodeGenerator
import com.ferrumsec.authenticator.SensitiveActionAuth
import com.ferrumsec.authenticator.SettingsRepository
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Entry detail (FR-OR-2 through FR-OR-5), matching the Quar design file's `s6` artboard ("6 Entry
 * detail"): back chevron + title + "Edit" link, a code card (big code, progress bar, "New code in
 * N s"), a Copy button, a DETAILS card (Issuer, Account, Favourite toggle), an ADVANCED card
 * ("Show QR code" row, Parameters row), and "Delete account" with its "Deleting can lock you out
 * of <issuer>." warning underneath.
 *
 * Editing, favouriting, deleting, and showing a saved entry as a QR code each call straight
 * through to the matching `VaultHandle` method via [EntryDetailActions] —
 * `updateEntry`/`setFavorite`/`deleteEntry`/`entryOtpauthUri` respectively — after their own
 * confirmation/warning/form UI. Delete and Show QR both re-authenticate
 * ([SensitiveActionAuth.authenticate], FR-LK-5) *before* their real call, via
 * [EntryDetailActions.deleteEntry]/[EntryDetailActions.showQr]'s own "authenticate, then act"
 * ordering, not just before the warning dialog.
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

    // Bumped after any successful edit/favourite/delete so `entry` below recomputes immediately
    // rather than waiting up to a second for the next ticker tick.
    var refreshTrigger by remember { mutableStateOf(0) }

    // A read the core broke off (`CoreBoundary.kt`) leaves the entry as it was last read: the
    // screen stays, and the next tick reads again — see [DrawnRead].
    val entryRead = remember(entryId) { DrawnRead<FfiEntry?>(null) }
    val entry = remember(tick, entryId, refreshTrigger) {
        entryRead.read(vaultRepository) { handle ->
            handle.listEntries().firstOrNull { it.id == entryId }
        }
    }

    var showEditSheet by remember { mutableStateOf(false) }
    var showDeleteConfirmation by remember { mutableStateOf(false) }
    var actionMessage by remember { mutableStateOf<String?>(null) }
    var performingAction by remember { mutableStateOf(false) }
    // I2: the otpauth URI is held only for as long as the Show-QR dialog is open to render one
    // image from it — cleared the moment the dialog is dismissed, never logged, never cached
    // anywhere else.
    var qrUri by remember { mutableStateOf<String?>(null) }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        if (entry == null) {
            // The entry vanished out from under this screen: either this screen's own delete
            // action/a fresh import's merge touching the same id (vault still open — this
            // screen's own job to leave), or the whole app just auto-locked out from under it
            // (vault closed — the app is now locked, and FerrumApp is about to replace this
            // screen and its whole navigation host with the Lock screen). In the second case
            // there is nothing for this screen to navigate; see ScreenExitGuard's doc comment
            // for the back-stack corruption that calling `onBack()` unconditionally once caused.
            // Gate on the vault still being open so this screen only ever acts when it's
            // genuinely its own business to.
            //
            // After this screen's own delete, this branch runs *as well as* the delete handler's
            // `onBack()` below: the screen stays composed for its exit animation, the ticker
            // recomputes `entry`, and it is null. That is harmless only because `onBack` pops
            // this destination and nothing else (NavExits.kt's `leave`) — with a bare
            // `popBackStack()` the second call popped the code list and left a blank screen.
            //
            // Neither, if no read of this session has answered yet — the core broke the read
            // off before this screen had read the entry even once. Then nothing is known about
            // the entry: "it is gone" is something only an answer can say, so the screen does
            // not leave. It says so instead — the one sentence, with its own Back control —
            // rather than stand blank with no way out on it, and the next tick's read is what
            // replaces that with the entry.
            if (entryRead.hasAnswered &&
                com.ferrumsec.authenticator.ScreenExitGuard.shouldPopBackForVanishedState(vaultRepository.isOpen())
            ) {
                androidx.compose.runtime.LaunchedEffect(Unit) { onBack() }
            } else if (entryRead.couldNotBeRead) {
                EntryCouldNotBeRead(onBack)
            }
            return@Surface
        }

        val title = entry.issuer?.takeIf { it.isNotEmpty() } ?: entry.account
        // `refreshTrigger` (already bumped after edit/favourite/delete above) is included here too
        // so a successful "generate new code" tap (FR-AC-4) shows its result immediately, the same
        // way every other mutation on this screen already does, rather than waiting up to a
        // second for the next ticker `tick`.
        // As on the code list: no code to show is the answer to any vault error here.
        val code = remember(entry.id, tick, refreshTrigger) { vaultRepository.codeToShow(entry.id) }

        Column(modifier = Modifier.fillMaxSize()) {
            // Design-fidelity pass: Quar's `s6` (and iOS) center this title between the back
            // button and "Edit" — a plain `Modifier.weight(1f)` with default start alignment left
            // it sitting immediately after the back button instead. A `Box` overlay keeps the
            // title truly centered on the row regardless of how wide "Edit"/the back icon are,
            // rather than approximating it with matched-width spacers.
            Box(modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp)) {
                // One line, cut at the end, and kept clear of Back and Edit on either side: a
                // name may be 255 characters, and it used to wrap under both. The whole of it
                // is in the DETAILS card below, and a screen reader is given all of it here.
                Text(
                    text = title,
                    color = FerrumColors.TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.fillMaxWidth().align(Alignment.Center).padding(horizontal = 72.dp),
                )
                IconButton(onClick = onBack, modifier = Modifier.align(Alignment.CenterStart)) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = FerrumColors.TextPrimary,
                    )
                }
                Text(
                    text = "Edit",
                    color = FerrumColors.Accent,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .align(Alignment.CenterEnd)
                        .clickable { showEditSheet = true }
                        .padding(horizontal = 16.dp),
                )
            }

            Column(
                modifier = Modifier.fillMaxSize().weight(1f).padding(horizontal = 20.dp).verticalScroll(rememberScrollState()),
            ) {
                CodeCard(
                    entry = entry,
                    code = code,
                    tick = tick,
                    onGenerateHotpCode = {
                        scope.launch {
                            try {
                                vaultRepository.inSession { handle ->
                                    withContext(Dispatchers.IO) { handle.generateHotpCode(entry.id) }
                                }
                                refreshTrigger += 1
                            } catch (e: FfiVaultException) {
                                actionMessage = FfiErrorMessages.forChangeError(e)
                            }
                        }
                    },
                )
                Spacer(modifier = Modifier.height(16.dp))
                CopyButton(enabled = code != null) {
                    code?.let {
                        com.ferrumsec.authenticator.ClipboardHelper.copyCode(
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
                    onToggleFavorite = {
                        scope.launch {
                            try {
                                vaultRepository.inSession { handle ->
                                    withContext(Dispatchers.IO) {
                                        EntryDetailActions.setFavorite(handle, entry.id, !entry.favorite)
                                    }
                                }
                                refreshTrigger += 1
                            } catch (e: FfiVaultException) {
                                actionMessage = FfiErrorMessages.forChangeError(e)
                            }
                        }
                    },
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
                            try {
                                // The prompt in the middle of this is where a lock can land:
                                // a link that comes back to a session that has ended — or to
                                // a later one — is never shown.
                                val uri = vaultRepository.inSession { handle ->
                                    EntryDetailActions.showQr(handle, entry.id) {
                                        SensitiveActionAuth.authenticate(
                                            activity,
                                            title = "Confirm it's you",
                                            subtitle = "Required to show this account as a QR code",
                                        )
                                    }
                                }
                                if (uri != null) {
                                    qrUri = uri
                                }
                            } catch (e: FfiVaultException) {
                                actionMessage = FfiErrorMessages.forVaultError(e)
                            } finally {
                                performingAction = false
                            }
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
                onSave = { issuer, account, note ->
                    showEditSheet = false
                    scope.launch {
                        try {
                            vaultRepository.inSession { handle ->
                                withContext(Dispatchers.IO) {
                                    EntryDetailActions.updateEntry(handle, entry.id, issuer, account, note)
                                }
                            }
                            refreshTrigger += 1
                        } catch (e: FfiVaultException) {
                            actionMessage = FfiErrorMessages.forChangeError(e)
                        }
                    }
                },
            )
        }

        if (qrUri != null) {
            ShowQrDialog(uri = qrUri ?: "", onDismiss = { qrUri = null })
        }

        if (showDeleteConfirmation) {
            AlertDialog(
                onDismissRequest = { showDeleteConfirmation = false },
                containerColor = FerrumColors.Surface,
                title = { Text(text = "Delete this account?", color = FerrumColors.TextPrimary) },
                text = {
                    // Scrolls: the name in it may be 255 characters, and a dialog cuts off what
                    // it cannot fit rather than scrolling it.
                    Text(
                        text = "Deleting $title can lock you out of it permanently if you haven't saved its setup key " +
                            "or a backup elsewhere. This can't be undone.",
                        color = FerrumColors.TextSecondary,
                        fontSize = 13.5.sp,
                        modifier = Modifier.verticalScroll(rememberScrollState()),
                    )
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            showDeleteConfirmation = false
                            performingAction = true
                            scope.launch {
                                try {
                                    val deleted = vaultRepository.inSession { handle ->
                                        EntryDetailActions.deleteEntry(handle, entry.id) {
                                            SensitiveActionAuth.authenticate(
                                                activity,
                                                title = "Confirm it's you",
                                                subtitle = "Required to delete this account",
                                            )
                                        }
                                    }
                                    if (deleted) {
                                        // The entry is gone from a subsequent listEntries() —
                                        // nothing left on this screen to show, so leave rather
                                        // than wait for `entry == null`'s own pop-and-bail branch
                                        // (which will fire too; `onBack` is idempotent).
                                        onBack()
                                    }
                                } catch (e: FfiVaultException) {
                                    actionMessage = FfiErrorMessages.forChangeError(e)
                                } finally {
                                    performingAction = false
                                }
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


/**
 * Entry detail while its entry has not been read: the core broke the read off, and no read of
 * this session has answered. The screen's Back control, where it always is, and the app's one
 * sentence for a call the core broke off — no title, because whose entry this is, is exactly
 * what could not be read. The screen's tick reads again every second; the entry takes this
 * place the moment a read answers. (Decision of 2026-12-13: one fixed sentence where it
 * happened; a blank screen with no visible way out is not that.)
 */
@Composable
private fun EntryCouldNotBeRead(onBack: () -> Unit) {
    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp)) {
            IconButton(onClick = onBack, modifier = Modifier.align(Alignment.CenterStart)) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "Back",
                    tint = FerrumColors.TextPrimary,
                )
            }
        }
        Box(modifier = Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
            Text(
                text = Core.BROKE_OFF_MESSAGE,
                color = FerrumColors.TextPrimary,
                fontSize = 16.sp,
                textAlign = TextAlign.Center,
            )
        }
    }
}
@Composable
private fun CodeCard(
    entry: FfiEntry,
    code: uniffi.ferrum_ffi.FfiCode?,
    // Real bug this session's live testing found: with no parameter of this composable changing
    // every second, Compose's smart recomposition skip saw the same (structurally equal) `code`
    // value for the whole period and never re-ran this body -- the progress bar and "New code in
    // Ns" text looked completely frozen even though the screen around them was ticking. `tick`
    // changes every second by construction, so passing it in as an explicit parameter guarantees
    // this composable itself is never skipped.
    tick: Long = 0L,
    onGenerateHotpCode: () -> Unit = {},
) {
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
            // FR-AX-1: digit by digit, same formatter every other code screen uses.
            modifier = Modifier.semantics {
                contentDescription = code?.code?.let { CodeAccessibility.digitsContentDescription(it) } ?: "no code"
            },
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(text = entry.account, color = FerrumColors.TextSecondary, fontSize = 14.sp)
        Spacer(modifier = Modifier.height(16.dp))

        if (entry.otpType == FfiOtpType.TOTP && code != null) {
            val periodSecs = (entry.periodSecs ?: 30uL).toLong().coerceAtLeast(1)
            val now = System.currentTimeMillis() / 1000L
            val secondsLeft = (code.validUntil.toLong() - now).coerceIn(0, periodSecs)
            val fraction = secondsLeft.toFloat() / periodSecs.toFloat()
            Box(modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)).background(FerrumColors.TrackBackground)) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(fraction.coerceIn(0f, 1f))
                        .height(4.dp)
                        .clip(RoundedCornerShape(2.dp))
                        .background(FerrumColors.Accent),
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "New code in $secondsLeft s",
                color = FerrumColors.TextTertiary,
                fontSize = 12.sp,
                // FR-AX-1: time-left as a full sentence, same wording the Code list uses, not
                // just this abbreviated on-screen label.
                modifier = Modifier.semantics {
                    contentDescription = CodeAccessibility.secondsRemainingContentDescription(secondsLeft)
                },
            )
        } else {
            Text(
                text = "Counter ${entry.counter ?: 0}",
                color = FerrumColors.TextTertiary,
                fontSize = 12.sp,
                modifier = Modifier.semantics {
                    contentDescription = CodeAccessibility.COUNTER_BASED_CONTENT_DESCRIPTION
                },
            )
            // FR-AC-4: the counter-advance fix's user-facing trigger -- until now an HOTP entry's
            // code was frozen forever since nothing ever called `generateHotpCode`. Entry detail
            // has no hide-until-tapped mask (unlike the Code list's row), so
            // [HotpGenerateGate.isApplicable] alone decides whether this is shown.
            if (HotpGenerateGate.isApplicable(entry.otpType)) {
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(onClick = onGenerateHotpCode)
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                        .semantics(mergeDescendants = true) {
                            contentDescription = "Generate new code for ${entry.issuer ?: entry.account}"
                        },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Filled.Refresh,
                        contentDescription = null,
                        tint = FerrumColors.Accent,
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "Generate new code",
                        color = FerrumColors.Accent,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
private fun CopyButton(enabled: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(FerrumColors.SuccessBackground)
            // Design-fidelity pass: Quar's copy button has a `#1c5a2a` 1px stroke around the
            // `#0b2212` fill — missing here before (iOS's equivalent button already has it).
            .border(1.dp, FerrumColors.SuccessBorder, RoundedCornerShape(14.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(vertical = 14.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        androidx.compose.foundation.Image(
            painter = androidx.compose.ui.res.painterResource(com.ferrumsec.authenticator.R.drawable.ic_copy),
            contentDescription = null,
            colorFilter = FerrumIconTint.onSurface,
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
            modifier = Modifier
                .fillMaxWidth()
                // FR-AX-1: without `mergeDescendants`, TalkBack focuses the Switch and the
                // "Favourite" label as two separate stops — the Switch alone reads only
                // "Not checked, switch," with no label. Merging the row (and making the whole
                // row, not just the Switch's own small hit target, toggle it) matches the same
                // fix applied to `SettingsScreen`'s `SettingsToggleRow`.
                .semantics(mergeDescendants = true) {}
                .clickable { onToggleFavorite() }
                .padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = "Favourite", color = FerrumColors.TextPrimary, fontSize = 15.sp)
            Switch(
                checked = entry.favorite,
                onCheckedChange = { onToggleFavorite() },
                colors = com.ferrumsec.authenticator.ui.theme.ferrumSwitchColors,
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
        val algorithmLabel = entry.algorithm.displayName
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
 * the acceptance test literally. [onSave] hands the three edited values back to the caller, which
 * is the one that actually calls [EntryDetailActions.updateEntry] — this dialog itself never
 * touches `VaultHandle`.
 */
@Composable
private fun EditEntryDialog(
    entry: FfiEntry,
    onDismiss: () -> Unit,
    onSave: (issuer: String?, account: String, note: String?) -> Unit,
) {
    var issuer by remember { mutableStateOf(entry.issuer ?: "") }
    var account by remember { mutableStateOf(entry.account) }
    var note by remember { mutableStateOf(entry.note ?: "") }

    // What Save will pass on: a blank issuer or note goes as "none".
    val issuerToSave = issuer.takeIf { it.isNotBlank() }
    val noteToSave = note.takeIf { it.isNotBlank() }

    // The length limits ([FieldLimits]), on exactly what Save passes on, and never by cutting
    // anything. A field left exactly as the vault holds it is not held to its limit — the core
    // does not look at it — so an account saved before the limits existed, with a longer name
    // or note, can still have its other fields edited, and that one shortened. Compared with
    // the entry as the vault reports it now, which is what the core will compare with.
    val issuerProblem = remember(issuerToSave, entry.issuer) {
        FieldLimits.problemWithEdit(FieldLimits.Field.ISSUER, issuerToSave, entry.issuer)
    }
    val accountProblem = remember(account, entry.account) {
        FieldLimits.problemWithEdit(FieldLimits.Field.ACCOUNT, account, entry.account)
    }
    val noteProblem = remember(noteToSave, entry.note) {
        FieldLimits.problemWithEdit(FieldLimits.Field.NOTE, noteToSave, entry.note)
    }
    val fieldsCanBeSaved = issuerProblem == null && accountProblem == null && noteProblem == null

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = FerrumColors.Surface,
        title = { Text(text = "Edit account", color = FerrumColors.TextPrimary) },
        text = {
            // Scrolls: three fields, a note of any length and a message under each of them do
            // not fit a small screen at a large font size, and the dialog does not scroll its
            // content by itself — it clips it. Save and Cancel stay where they are.
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(
                    value = issuer,
                    onValueChange = { issuer = it },
                    label = { Text("Issuer") },
                    singleLine = true,
                    isError = issuerProblem != null,
                    colors = editFieldColors(),
                    modifier = Modifier.fillMaxWidth().fieldProblem(issuerProblem),
                )
                if (issuerProblem != null) FieldProblemText(issuerProblem)
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = account,
                    onValueChange = { account = it },
                    label = { Text("Account") },
                    singleLine = true,
                    isError = accountProblem != null,
                    colors = editFieldColors(),
                    modifier = Modifier.fillMaxWidth().fieldProblem(accountProblem),
                )
                if (accountProblem != null) FieldProblemText(accountProblem)
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("Note") },
                    isError = noteProblem != null,
                    colors = editFieldColors(),
                    keyboardOptions = KeyboardOptions.Default,
                    modifier = Modifier.fillMaxWidth().fieldProblem(noteProblem),
                )
                if (noteProblem != null) FieldProblemText(noteProblem)
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "The secret key and generated code are never changed here.",
                    color = FerrumColors.TextTertiary,
                    fontSize = 12.sp,
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onSave(issuerToSave, account, noteToSave)
                },
                enabled = account.isNotBlank() && fieldsCanBeSaved,
            ) {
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
    // Over its limit: the text stays readable, the outline and label take the message's colour.
    errorBorderColor = FerrumColors.Warning,
    errorLabelColor = FerrumColors.Warning,
    errorTextColor = FerrumColors.TextPrimary,
    errorCursorColor = FerrumColors.Warning,
)

/**
 * FR-OR-5: one entry's otpauth:// URI, rendered as a QR code entirely on-device ([QrCodeGenerator],
 * ZXing). `FLAG_SECURE` is already set once on this single Activity's `Window` in
 * `MainActivity.onCreate`, which covers every Compose destination it hosts including this
 * dialog — no separate per-screen flag is needed (android-platform-security: "a single-Activity
 * Compose app needs it set once at the Activity hosting all sensitive screens"). I2: [uri] is held
 * by the caller only for as long as this dialog is open; [onDismiss] is the only way to close it,
 * and the caller nulls its copy out right there — nothing outlives this dialog, and nothing here
 * logs or otherwise persists it.
 */
@Composable
private fun ShowQrDialog(uri: String, onDismiss: () -> Unit) {
    val qrBitmap = remember(uri) { QrCodeGenerator.generate(uri) }
    // The picture is the secret. When this dialog goes — Done, back, a tap outside, or the
    // vault locking and taking the whole screen with it — its pixels are overwritten.
    DisposableEffect(qrBitmap) {
        onDispose { QrCodeGenerator.wipe(qrBitmap) }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = FerrumColors.Surface,
        title = { Text(text = "Scan to add elsewhere", color = FerrumColors.TextPrimary) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                androidx.compose.foundation.Image(
                    bitmap = qrBitmap,
                    contentDescription = "QR code to add this account in another authenticator app",
                    modifier = Modifier
                        .size(220.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(androidx.compose.ui.graphics.Color.White)
                        .padding(12.dp),
                )
                Spacer(modifier = Modifier.height(14.dp))
                Text(
                    text = "Anyone who scans this can generate codes for this account. Keep it private.",
                    color = FerrumColors.TextSecondary,
                    fontSize = 12.5.sp,
                    textAlign = TextAlign.Center,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(text = "Done", color = FerrumColors.Accent, fontWeight = FontWeight.SemiBold)
            }
        },
    )
}
