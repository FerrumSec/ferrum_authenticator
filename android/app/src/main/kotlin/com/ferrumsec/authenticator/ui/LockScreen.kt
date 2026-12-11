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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.ferrumsec.authenticator.AppViewModel
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.VaultKeyStore
import com.ferrumsec.authenticator.VaultUnopenableException
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import kotlin.coroutines.resume
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine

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
 */
@Composable
fun LockScreen(
    activity: FragmentActivity,
    viewModel: AppViewModel,
) {
    val scope = rememberCoroutineScope()
    var isLoading by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf("Locked") }
    var noCredential by remember { mutableStateOf(false) }
    // Real bug a direct user report found: "Unlock with Face ID" was hardcoded, copied straight
    // from the Quar design file's iOS-only copy — wrong on this Samsung device (fingerprint, not
    // Face ID). See VaultKeyStore.biometricLabel's own doc comment for how the real modality is
    // derived from PackageManager's hardware feature flags.
    val biometricLabel = remember(viewModel) { viewModel.vaultKeyStore.biometricLabel() }

    fun attempt(userRequestedPasscodeOnly: Boolean = false) {
        if (isLoading) return
        // What can be known without asking comes first. A vault that can never be opened is not
        // something to prompt for — and it is also what "no screen lock" almost always means
        // once a vault exists, which is why this check precedes that one.
        if (viewModel.diagnoseVault() != null) return
        if (viewModel.vaultKeyStore.checkCredentialAvailability() ==
            VaultKeyStore.CredentialAvailability.NoDeviceCredential
        ) {
            noCredential = true
            return
        }
        noCredential = false
        isLoading = true
        statusText = "Unlocking…"
        scope.launch {
            try {
                viewModel.unlockVault(activity, userRequestedPasscodeOnly)
                statusText = "Locked"
            } catch (e: VaultUnopenableException) {
                // Not a failed attempt: the attempt proved the vault can't be opened.
                // `viewModel.vaultUnopenable` now says so and this screen shows [UnopenableVault].
                statusText = "Locked"
            } catch (e: VaultKeyStore.NoDeviceCredentialException) {
                noCredential = true
            } catch (e: Exception) {
                statusText = "Unlock failed. Try again."
            } finally {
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
    LaunchedEffect(Unit) {
        awaitResumed(activity)
        attempt()
    }

    if (viewModel.vaultUnopenable != null) {
        UnopenableVault(onErase = { viewModel.eraseUnopenableVault() })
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
private fun UnopenableVault(onErase: () -> Unit) {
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
                text = UnopenableVaultCopy.WHAT_HAPPENED,
                color = FerrumColors.TextSecondary,
                fontSize = 15.sp,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = UnopenableVaultCopy.WHAT_NOW,
                color = FerrumColors.TextSecondary,
                fontSize = 15.sp,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(32.dp))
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

    const val WHAT_HAPPENED =
        "The key that protects your accounts is kept only in this phone's secure hardware, and " +
            "it is no longer there. That happens when the phone's screen lock is removed and " +
            "set up again, or when Ferrum's data is copied or restored to a phone it wasn't " +
            "created on."

    const val WHAT_NOW =
        "Nothing can bring that key back, so the accounts in this vault can't be recovered " +
            "from this phone. If you exported a backup file, you can import it after starting over."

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

/**
 * Suspends until [activity]'s own lifecycle actually reaches `RESUMED` — a plain
 * `LifecycleEventObserver`, not `androidx.lifecycle:lifecycle-runtime-ktx`'s `withResumed` (not a
 * dependency of this module), so as not to add one just for this.  A no-op if already resumed
 * (the common case: the very first time the Lock screen appears, well after `onCreate`), and only
 * actually waits on the return-from-background race this fixes.
 */
private suspend fun awaitResumed(activity: FragmentActivity) {
    if (activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) return
    suspendCancellableCoroutine { continuation ->
        val observer = object : LifecycleEventObserver {
            override fun onStateChanged(source: androidx.lifecycle.LifecycleOwner, event: Lifecycle.Event) {
                if (event == Lifecycle.Event.ON_RESUME) {
                    activity.lifecycle.removeObserver(this)
                    continuation.resume(Unit)
                }
            }
        }
        activity.lifecycle.addObserver(observer)
        continuation.invokeOnCancellation { activity.lifecycle.removeObserver(observer) }
    }
}
