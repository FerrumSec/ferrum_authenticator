package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.ferrumsec.authenticator.AppViewModel
import com.ferrumsec.authenticator.DeviceStateUnknownException
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.UnlockDismissedException
import com.ferrumsec.authenticator.VaultKeyStore
import com.ferrumsec.authenticator.VaultUnopenable
import com.ferrumsec.authenticator.VaultUnopenableException
import com.ferrumsec.authenticator.awaitResumed
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import kotlinx.coroutines.launch
import uniffi.ferrum_ffi.FfiVaultException

/**
 * The PRD's dedicated Lock screen (Quar design file artboard `s2`, "2 Lock"), read via
 * `get_scene_context` rather than approximated: Hero mark, "Ferrum Authenticator" / "Locked",
 * a circular Face ID button (`assets/icons/face-id.svg`, converted to
 * `res/drawable/ic_face_id.xml`), "Unlock with Face ID", a green "Use device passcode" link, and a
 * footer, "Codes stay hidden until you unlock." Gates everything per FR-LK-1.
 *
 * This is not a navigation destination. `FerrumApp` composes it *in place of* the whole unlocked
 * app for as long as [AppViewModel.isLocked] — on a cold start, after auto-lock (FR-LK-2), and
 * when the system re-creates the Activity in a new process. So there is no "unlocked" callback
 * to navigate with either: a successful [AppViewModel.unlockVault] opens the vault, `isLocked`
 * turns false because of that, and this screen is simply no longer composed.
 *
 * FR-LK-6 ("no device credential") and FR-LK-4 ("demands the passcode once" after an
 * enrollment change, [VaultKeyStore.lastUnlockForcedPasscode]) are both surfaced here as plain
 * status text, not buried in a generic error.
 *
 * ## A vault that can no longer be opened
 *
 * "Unlock failed. Try again." is only true if trying again can work. When the vault's Keystore
 * key is gone — the screen lock was removed and set again, or the app's data reached a phone it
 * wasn't created on — it cannot, ever ([com.ferrumsec.authenticator.VaultUnopenable]). This
 * screen then stops prompting, says so ([UnopenableVault]), and offers the one thing left to
 * do: erase the vault and start over, behind a confirmation that names what is lost and what is
 * not. That offer is made only for a state the platform or the core reported; a cancelled
 * prompt, a wrong finger, a lockout or any failure nobody classified stays "try again" and never
 * shows it.
 *
 * Nor does a reading the phone could not give. "The key is missing" has to be something the
 * platform said; a Keystore that did not answer, or a file that could not be read, is neither
 * that nor a failed unlock — the screen says it could not check, and checks again when asked.
 * What it shows is re-read every time it appears or the Activity resumes, never carried over
 * from before the app went away; and the unopenable state has its own "Check again", so a
 * verdict can be re-examined without killing the process.
 */
@Composable
fun LockScreen(
    activity: FragmentActivity,
    viewModel: AppViewModel,
) {
    val scope = rememberCoroutineScope()
    var isLoading by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf(LockScreenCopy.LOCKED) }
    var noCredential by remember { mutableStateOf(false) }
    // Real bug a direct user report found: "Unlock with Face ID" was hardcoded, copied straight
    // from the Quar design file's iOS-only copy — wrong on this Samsung device (fingerprint, not
    // Face ID). See VaultKeyStore.biometricLabel's own doc comment for how the real modality is
    // derived from PackageManager's hardware feature flags.
    val biometricLabel = remember(viewModel) { viewModel.vaultKeyStore.biometricLabel() }

    fun attempt(userRequestedPasscodeOnly: Boolean = false) {
        if (isLoading) return
        // What can be known without asking comes first, from a reading taken now. A vault that
        // can never be opened is not something to prompt for — and it is also what "no screen
        // lock" almost always means once a vault exists, which is why this check precedes that
        // one.
        if (viewModel.diagnoseVault() != null) return
        if (viewModel.vaultKeyStore.checkCredentialAvailability() ==
            VaultKeyStore.CredentialAvailability.NoDeviceCredential
        ) {
            noCredential = true
            return
        }
        noCredential = false
        if (viewModel.deviceStateUnknown) {
            // Not a verdict and not a failed unlock: the phone did not say. No prompt — an
            // unlock could not use the answer either — and tapping again asks again.
            statusText = LockScreenCopy.COULD_NOT_CHECK
            return
        }
        isLoading = true
        // Usually "Unlocking…" straight away. If the last session is still writing a save that
        // was under way when the app locked, the unlock waits for it first (no second handle
        // beside one that can still write — `VaultRepository.awaitPreviousSessionEnded`), and
        // this says what it is waiting for until the prompt can come up.
        val finishingLastSave = viewModel.vaultRepository.isPreviousSessionStillEnding
        statusText = if (finishingLastSave) LockScreenCopy.FINISHING_LAST_SAVE else LockScreenCopy.UNLOCKING
        scope.launch {
            try {
                if (finishingLastSave) {
                    // Seconds, for a large import — long enough for the user to leave the app.
                    // If they have, no prompt is asked for until they are back: `unlockVault`
                    // waits for a real ON_RESUME as the last thing before it asks (third
                    // review, 2026-12-11: the prompt used to be requested here from a stopped
                    // Activity, was silently dropped, and this screen stayed disabled — see
                    // `Lifecycle.awaitResumed`). The text below then simply waits with it.
                    viewModel.vaultRepository.awaitPreviousSessionEnded()
                    statusText = LockScreenCopy.UNLOCKING
                }
                viewModel.unlockVault(activity, userRequestedPasscodeOnly)
                statusText = LockScreenCopy.LOCKED
            } catch (e: VaultKeyStore.NoDeviceCredentialException) {
                noCredential = true
            } catch (e: Exception) {
                // The attempt ended without unlocking. What this screen says about that — and
                // it is only ever what it says: see [LockScreenCopy.afterAttemptEndedWith].
                statusText = LockScreenCopy.afterAttemptEndedWith(e)
            } finally {
                // Every way out of an attempt comes through here — unlocked, refused, failed,
                // or cancelled because this screen went away — so the controls are never left
                // off. What that relies on is that an attempt always *ends*: the only thing in
                // it that waits on the system is the prompt, and the prompt is only asked for
                // where it will be shown and answered (see above).
                isLoading = false
            }
        }
    }

    // Real bug a direct user report found (reproduced on a real Samsung One UI device, not just
    // read from the code): this used to fire `attempt()` the instant the screen composed, with no
    // regard for whether this Activity's window had actually regained focus yet. Returning from
    // the background races Compose's recomposition against the Activity's own lifecycle — on some
    // devices/launchers the biometric prompt request lands *before* ON_RESUME, and the system
    // silently drops it: no success, error, or "failed" callback ever fires, so the suspended
    // coroutine in `authenticate()` (VaultKeyStore.kt) never completes, `isLoading` stays stuck
    // `true` forever, and every button on this screen stays permanently disabled — the user is
    // locked out with no way back in except force-stopping the app. Waiting for a real ON_RESUME
    // here, not just first composition, closes that race.
    //
    // `unlockVault` now waits for the same thing itself, as the last step before the prompt, so
    // this wait is no longer what keeps the prompt safe. It stays because `attempt` reads the
    // device first (is the vault openable, is there a screen lock) and sets what this screen
    // says: that reading belongs to the moment the screen is actually in front.
    LaunchedEffect(Unit) {
        activity.lifecycle.awaitResumed()
        attempt()
    }

    // Whatever this screen is showing was read at some earlier moment. Every time the Activity
    // comes back to the front it is read again — without prompting: a verdict reached while the
    // Keystore was not answering must not still be on screen, with its Erase button, after the
    // user has been to Settings and back.
    DisposableEffect(activity, viewModel) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) viewModel.diagnoseVault()
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer) }
    }

    val unopenable = viewModel.vaultUnopenable
    if (unopenable != null) {
        var notice by remember { mutableStateOf<String?>(null) }
        UnopenableVault(
            reason = unopenable,
            notice = notice,
            onCheckAgain = {
                // If the answer is different this time, this branch is simply not composed
                // again and the ordinary Lock screen takes over.
                notice = if (viewModel.diagnoseVault() != null) UnopenableVaultCopy.CHECKED_AGAIN_UNCHANGED else null
            },
            onErase = {
                when (viewModel.eraseUnopenableVault()) {
                    AppViewModel.EraseOutcome.ERASED -> Unit
                    AppViewModel.EraseOutcome.NOT_CONFIRMED -> statusText = LockScreenCopy.ERASE_NOT_CONFIRMED
                    AppViewModel.EraseOutcome.INCOMPLETE -> notice = UnopenableVaultCopy.ERASE_INCOMPLETE
                }
            },
        )
        return
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(
            modifier = Modifier.fillMaxSize().padding(horizontal = 32.dp, vertical = 48.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(modifier = Modifier.height(24.dp))
            HeroMark()
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = "Ferrum Authenticator",
                color = FerrumColors.TextPrimary,
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = if (noCredential) {
                    // Reached only if the vault's key is intact (the check in `attempt` comes
                    // first), which removing a screen lock normally rules out — so no promise
                    // is made here about what setting one again will do.
                    "This phone has no screen lock, and Ferrum can't open your vault without " +
                        "one. Set a screen lock in the phone's Settings, then open Ferrum again."
                } else {
                    statusText
                },
                color = FerrumColors.TextSecondary,
                fontSize = 15.sp,
                textAlign = TextAlign.Center,
            )

            Box(modifier = Modifier.fillMaxSize().weight(1f), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(
                        modifier = Modifier
                            .size(88.dp)
                            .clip(CircleShape)
                            .background(FerrumColors.Surface)
                            .border(width = 2.dp, color = FerrumColors.Accent, shape = CircleShape)
                            .clickable(enabled = !isLoading && !noCredential) { attempt() }
                            .semantics { contentDescription = "Unlock with $biometricLabel" },
                        contentAlignment = Alignment.Center,
                    ) {
                        if (isLoading) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(28.dp),
                                color = FerrumColors.Accent,
                                strokeWidth = 2.dp,
                            )
                        } else {
                            Image(
                                painter = painterResource(R.drawable.ic_face_id),
                                contentDescription = null,
                                colorFilter = FerrumIconTint.onSurface,
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(20.dp))
                    Text(
                        text = "Unlock with $biometricLabel",
                        color = FerrumColors.TextPrimary,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(
                        text = "Use device passcode",
                        color = FerrumColors.Accent,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier
                            .clickable(enabled = !isLoading && !noCredential) { attempt(userRequestedPasscodeOnly = true) }
                            .semantics { contentDescription = "Use device passcode instead" },
                    )
                }
            }

            Text(
                text = "Codes stay hidden until you unlock",
                color = FerrumColors.TextTertiary,
                fontSize = 13.sp,
                textAlign = TextAlign.Center,
            )
        }
    }
}

/**
 * The Lock screen for a vault that can never be opened on this phone — see [LockScreen]'s "A
 * vault that can no longer be opened". No prompt, no retry: an explanation, and one destructive
 * action behind a confirmation.
 *
 * The copy is fixed text and deliberately says the same thing whichever
 * [com.ferrumsec.authenticator.VaultUnopenable] reason applies: what the user needs to know —
 * the accounts can't be recovered here, a backup file can be imported after starting over — does
 * not depend on it, and no platform error text is ever shown (I2).
 */
@Composable
private fun UnopenableVault(
    reason: VaultUnopenable,
    notice: String?,
    onCheckAgain: () -> Unit,
    onErase: () -> Unit,
) {
    var confirming by remember { mutableStateOf(false) }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 32.dp, vertical = 48.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(modifier = Modifier.height(24.dp))
            HeroMark()
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = UnopenableVaultCopy.TITLE,
                color = FerrumColors.TextPrimary,
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = UnopenableVaultCopy.whatHappened(reason),
                color = FerrumColors.TextSecondary,
                fontSize = 15.sp,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = UnopenableVaultCopy.whatNow(reason),
                color = FerrumColors.TextSecondary,
                fontSize = 15.sp,
                textAlign = TextAlign.Center,
            )
            if (notice != null) {
                Spacer(modifier = Modifier.height(16.dp))
                Text(
                    text = notice,
                    color = FerrumColors.TextPrimary,
                    fontSize = 14.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            Spacer(modifier = Modifier.height(24.dp))
            Text(
                text = UnopenableVaultCopy.CHECK_AGAIN_ACTION,
                color = FerrumColors.Accent,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
                modifier = Modifier
                    .clickable(role = Role.Button, onClick = onCheckAgain)
                    .padding(horizontal = 16.dp, vertical = 14.dp),
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = UnopenableVaultCopy.ERASE_ACTION,
                color = FerrumColors.Danger,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
                modifier = Modifier
                    .clickable(role = Role.Button) { confirming = true }
                    .padding(horizontal = 16.dp, vertical = 14.dp),
            )
        }
    }

    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            containerColor = FerrumColors.Surface,
            title = { Text(text = UnopenableVaultCopy.CONFIRM_TITLE, color = FerrumColors.TextPrimary) },
            text = {
                Text(
                    text = UnopenableVaultCopy.CONFIRM_BODY,
                    color = FerrumColors.TextSecondary,
                    fontSize = 14.sp,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirming = false
                        onErase()
                    },
                ) {
                    Text(text = UnopenableVaultCopy.CONFIRM_ERASE, color = FerrumColors.Danger, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirming = false }) {
                    Text(text = UnopenableVaultCopy.CONFIRM_CANCEL, color = FerrumColors.TextSecondary)
                }
            },
        )
    }
}

/**
 * Every word on [UnopenableVault], in one place so a test can pin what the user is told before
 * they erase a vault: what is lost (every account in it) and what is not (a backup file they
 * exported).
 */
internal object UnopenableVaultCopy {
    const val TITLE = "This vault can't be opened on this phone"

    /** The key is gone, or the platform has permanently invalidated it. */
    const val WHAT_HAPPENED =
        "The key that protects your accounts is kept only in this phone's secure hardware, and " +
            "it is no longer there. That happens when the phone's screen lock is removed and " +
            "set up again, or when Ferrum's data is copied or restored to a phone it wasn't " +
            "created on."

    const val WHAT_NOW =
        "Nothing can bring that key back, so the accounts in this vault can't be recovered " +
            "from this phone. If you exported a backup file, you can import it after starting over."

    /**
     * A key is there and the user unlocked with it — and it does not open this vault. The same
     * result is what a damaged vault file gives (the core reports both as a failed decryption),
     * so the text claims neither: saying "the key is no longer there" here would be untrue.
     */
    const val WHAT_HAPPENED_MISMATCH =
        "You unlocked, but the key on this phone no longer opens this vault, or the vault file " +
            "is damaged. Ferrum can't tell which from here, and trying again won't change it."

    const val WHAT_NOW_MISMATCH =
        "Neither can be repaired, so the accounts in this vault can't be recovered from this " +
            "phone. If you exported a backup file, you can import it after starting over."

    fun whatHappened(reason: VaultUnopenable): String = when (reason) {
        VaultUnopenable.KEY_MISSING, VaultUnopenable.KEY_INVALIDATED -> WHAT_HAPPENED
        VaultUnopenable.KEY_MISMATCH -> WHAT_HAPPENED_MISMATCH
    }

    fun whatNow(reason: VaultUnopenable): String = when (reason) {
        VaultUnopenable.KEY_MISSING, VaultUnopenable.KEY_INVALIDATED -> WHAT_NOW
        VaultUnopenable.KEY_MISMATCH -> WHAT_NOW_MISMATCH
    }

    const val CHECK_AGAIN_ACTION = "Check again"
    const val CHECKED_AGAIN_UNCHANGED = "Checked again just now. Nothing has changed."
    const val ERASE_INCOMPLETE = "Some of it couldn't be removed. Nothing else was changed; try again."

    const val ERASE_ACTION = "Erase and start over"

    const val CONFIRM_TITLE = "Erase this vault?"

    const val CONFIRM_BODY =
        "This permanently removes every account stored in Ferrum on this phone. They can't be " +
            "opened here in any case, and this can't be undone.\n\n" +
            "A backup file you exported is not touched. After erasing, set Ferrum up again and " +
            "import it."

    const val CONFIRM_ERASE = "Erase"
    const val CONFIRM_CANCEL = "Cancel"
}

/** The Lock screen's own fixed texts for "the phone did not say". */
internal object LockScreenCopy {
    /** The plain Lock screen: nothing is being tried and nothing has gone wrong. */
    const val LOCKED = "Locked"

    /** An unlock attempt that failed — the prompt reported an error, or the vault did not open. */
    const val UNLOCK_FAILED = "Unlock failed. Try again."

    /**
     * What the Lock screen says after an unlock attempt ended with [failure] instead of
     * unlocking. (A phone with no screen lock is not in here: that is a different screen
     * state, not a line of text.)
     *
     * Four endings are not failures of the attempt, and are not called one:
     * - the attempt proved the vault cannot be opened — `viewModel.vaultUnopenable` now says
     *   so, and the screen shows that instead;
     * - the phone could not be read well enough to try;
     * - the vault locked again under the attempt (nothing an unlock can meet today: it opens a
     *   new handle);
     * - **the user put the prompt away** ([UnlockDismissedException]). They know they did; the
     *   screen goes back to what it said before they tapped.
     *
     * Everything else is [UNLOCK_FAILED], as it always was: a lockout, too many attempts, a
     * sensor error, a vault file that could not be read, the core breaking off.
     *
     * This chooses a sentence and nothing else. Every one of these endings has left the vault
     * locked before this is asked.
     */
    fun afterAttemptEndedWith(failure: Exception): String = when (failure) {
        is VaultUnopenableException -> LOCKED
        is DeviceStateUnknownException -> COULD_NOT_CHECK
        is FfiVaultException.Locked -> LOCKED
        is UnlockDismissedException -> LOCKED
        else -> UNLOCK_FAILED
    }

    const val COULD_NOT_CHECK =
        "Ferrum couldn't check this phone's secure storage just now. Nothing is wrong with " +
            "your vault because of that. Try again."

    const val UNLOCKING = "Unlocking…"

    /** Shown instead of [UNLOCKING] while an unlock waits for the last session's save to land. */
    const val FINISHING_LAST_SAVE = "Finishing a save from before Ferrum locked…"

    const val ERASE_NOT_CONFIRMED =
        "Ferrum checked again and this vault may still open, so nothing was erased. Try unlocking."
}
