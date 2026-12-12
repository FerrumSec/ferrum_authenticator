package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrumsec.authenticator.AppViewModel
import com.ferrumsec.authenticator.VaultKeyStore
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import kotlinx.coroutines.launch

/**
 * FR-ON-1: three-step onboarding (offline promise, app lock setup, backup explanation), ending on
 * the empty Code list with one Add button. Copy and layout follow `docs/Ferrum Authenticator app
 * screens.png`'s "1 Onboarding" frame (the offline-promise step is shown there verbatim); steps 2
 * and 3 are not separately depicted in that reference image (only one onboarding frame is shown,
 * alongside the separate dedicated "2 Lock" screen, which is S4 scope) — their copy follows the
 * PRD's "First run" flow text directly. See this task's final report for why a live Quar session
 * wasn't available to read the scene graph directly.
 */

@Composable
private fun OnboardingScaffold(
    step: Int,
    headline: String,
    body: String,
    primaryLabel: String,
    onPrimary: () -> Unit,
    primaryEnabled: Boolean = true,
    isLoading: Boolean = false,
    errorText: String? = null,
    /** A second paragraph directly under [body], in the body's own style. */
    note: String? = null,
    belowBodyContent: (@Composable () -> Unit)? = null,
    secondaryContent: (@Composable () -> Unit)? = null,
) {
    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 32.dp, vertical = 48.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // Scrollable, not a fixed-height `Box(weight(1f))`: a real bug hit during S4 manual
            // testing on this project's 640dp-tall test emulator — once the proof-chip content
            // below made this block's natural content taller than the space a `weight(1f)` Box
            // gave it, Compose didn't overflow visibly, it *silently squeezed the last child's
            // measured height down to a couple of px* (confirmed via a uiautomator dump showing a
            // Text node 2px tall instead of its real ~20dp). A fixed-height allotment for
            // variable-length content is exactly the kind of thing that also breaks under a large
            // system font scale (FR-AX-2) even on a normal-height phone, so this is a real
            // robustness fix, not just the proof-chip's fix.
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                HeroMark()
                androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(32.dp))
                Text(
                    text = headline,
                    color = FerrumColors.TextPrimary,
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center,
                )
                androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(16.dp))
                Text(
                    text = body,
                    color = FerrumColors.TextSecondary,
                    fontSize = 15.sp,
                    textAlign = TextAlign.Center,
                )
                if (note != null) {
                    // In the scrolling part of the screen, like the body it follows: however
                    // large the system font, it is the text that scrolls and the step dots and
                    // the button below stay where they are.
                    androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = note,
                        color = FerrumColors.TextSecondary,
                        fontSize = 15.sp,
                        textAlign = TextAlign.Center,
                    )
                }
                if (errorText != null) {
                    androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(16.dp))
                    Text(
                        text = errorText,
                        color = FerrumColors.Warning,
                        fontSize = 14.sp,
                        textAlign = TextAlign.Center,
                    )
                }
                if (belowBodyContent != null) {
                    androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(20.dp))
                    belowBodyContent()
                }
            }

            // Step dots: the design file (`s1`) draws the active step as a wide pill (22x6) and
            // each inactive step as a small circle (6x6), not three same-shaped dots of two sizes.
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (i in 1..3) {
                    Box(
                        modifier = Modifier
                            .size(width = if (i == step) 22.dp else 6.dp, height = 6.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .background(if (i == step) FerrumColors.Accent else FerrumColors.Border),
                    )
                }
            }
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(24.dp))

            Button(
                onClick = onPrimary,
                enabled = primaryEnabled && !isLoading,
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = FerrumColors.Accent,
                    contentColor = FerrumColors.AccentOnDark,
                ),
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
            ) {
                if (isLoading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        color = FerrumColors.AccentOnDark,
                        strokeWidth = 2.dp,
                    )
                } else {
                    Text(text = primaryLabel, fontWeight = FontWeight.SemiBold)
                }
            }

            if (secondaryContent != null) {
                androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(12.dp))
                secondaryContent()
            }
        }
    }
}

@Composable
fun OnboardingStep1(onContinue: () -> Unit, onImportFromAnotherApp: (() -> Unit)? = null) {
    OnboardingScaffold(
        step = 1,
        headline = "Your codes never leave this phone",
        body = "No account. No cloud. No network access. Codes are created and stored on this device only.",
        primaryLabel = "Continue",
        onPrimary = onContinue,
        belowBodyContent = {
            // Design file (`s1_chip`, "Proof chip"): a small pill reinforcing the offline promise
            // with a concrete, checkable claim rather than only a sentence of marketing copy —
            // ties directly to FR-ST-3 ("explains the missing network permission").
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(18.dp))
                    // Themed roles, not the dark palette's hex: the text and dot on this chip
                    // are `Accent`, which is a dark green in the light theme.
                    .background(FerrumColors.SuccessBackground)
                    .border(1.dp, FerrumColors.SuccessBorder, RoundedCornerShape(18.dp))
                    .padding(horizontal = 16.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Box(modifier = Modifier.size(8.dp).clip(CircleShape).background(FerrumColors.Accent))
                Text(
                    text = "Network permission: none",
                    color = FerrumColors.Accent,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        secondaryContent = if (onImportFromAnotherApp != null) {
            {
                androidx.compose.material3.TextButton(onClick = onImportFromAnotherApp) {
                    Text(text = "Import from another app", color = FerrumColors.TextSecondary, fontWeight = FontWeight.SemiBold)
                }
            }
        } else {
            null
        },
    )
}

/**
 * FR-ON-1: "only the app lock step cannot be skipped." This is also where [AppViewModel] triggers
 * the Keystore vault key generation/unlock for the very first time (this sprint's de facto lock
 * gate — full re-lock-on-background/timeout is S4).
 */
@Composable
fun OnboardingStep2(
    activity: FragmentActivity,
    viewModel: AppViewModel,
    onUnlocked: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var isLoading by remember { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }
    var noCredential by remember { mutableStateOf(false) }

    fun attempt() {
        errorText = null
        val availability = viewModel.vaultKeyStore.checkCredentialAvailability()
        if (availability == VaultKeyStore.CredentialAvailability.NoDeviceCredential) {
            noCredential = true
            return
        }
        noCredential = false
        isLoading = true
        scope.launch {
            try {
                viewModel.unlockVault(activity)
                onUnlocked()
            } catch (e: VaultKeyStore.NoDeviceCredentialException) {
                noCredential = true
            } catch (e: Exception) {
                errorText = "Couldn't set up the app lock. Try again."
            } finally {
                isLoading = false
            }
        }
    }

    OnboardingScaffold(
        step = 2,
        headline = "Set up your app lock",
        body = if (noCredential) {
            "Ferrum needs a device passcode or biometric to protect your codes. Set one up in " +
                "your phone's Settings, then come back here."
        } else {
            "Unlock with your fingerprint, face, or device passcode. This step can't be skipped " +
                "— it's what keeps your codes locked to this phone."
        },
        // Said in both states of this step: it is as true, and matters most, for someone who is
        // about to set a screen lock only because Ferrum asked for one.
        note = OnboardingCopy.SCREEN_LOCK_NOTICE,
        primaryLabel = if (noCredential) "Check again" else "Set up app lock",
        onPrimary = { attempt() },
        isLoading = isLoading,
        errorText = errorText,
    )
}

/** Onboarding copy a test pins. */
internal object OnboardingCopy {
    /**
     * Under the body of the step that sets up the app lock (wording approved by the owner; not
     * in the design file yet). The vault key is bound to the phone's screen lock: remove the
     * lock and the platform destroys the key, for good. The Export screen says the same from
     * the other side (`ExportWarnings.BACKUP_IS_THE_ONLY_WAY_BACK`).
     */
    const val SCREEN_LOCK_NOTICE =
        "If you remove this phone's screen lock, Ferrum can no longer open your vault. Keep a backup."
}

@Composable
fun OnboardingStep3(onContinue: () -> Unit) {
    OnboardingScaffold(
        step = 3,
        headline = "Back up before you need it",
        body = "Export is the only backup. Ferrum cannot recover lost codes — there's no account " +
            "and nothing stored in the cloud to restore from.",
        primaryLabel = "Continue",
        onPrimary = onContinue,
    )
}

// S4 note: the real, designed Lock screen (artboard "2 Lock") — Face ID button, "Use device
// passcode" link, auto-lock/re-lock-on-background — now lives in its own file, LockScreen.kt.
// S3's placeholder UnlockScreen() that used to be here was replaced, not extended in place.
