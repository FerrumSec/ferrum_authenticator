package com.ferrum.authenticator.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrum.authenticator.AppViewModel
import com.ferrum.authenticator.VaultKeyStore
import com.ferrum.authenticator.ui.theme.FerrumColors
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
    secondaryContent: (@Composable () -> Unit)? = null,
) {
    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 32.dp, vertical = 48.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(modifier = Modifier.fillMaxWidth().weight(1f), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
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
                    if (errorText != null) {
                        androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(16.dp))
                        Text(
                            text = errorText,
                            color = FerrumColors.Warning,
                            fontSize = 14.sp,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }

            // Step dots, matching the reference image's onboarding page indicator.
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (i in 1..3) {
                    Box(
                        modifier = Modifier
                            .size(if (i == step) 8.dp else 6.dp)
                            .clip(CircleShape)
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
                modifier = Modifier.fillMaxWidth().height(52.dp),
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
fun OnboardingStep1(onContinue: () -> Unit) {
    OnboardingScaffold(
        step = 1,
        headline = "Your codes never leave this phone",
        body = "No account. No cloud. No network access. Codes are created and stored on this device only.",
        primaryLabel = "Continue",
        onPrimary = onContinue,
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
        primaryLabel = if (noCredential) "Check again" else "Set up app lock",
        onPrimary = { attempt() },
        isLoading = isLoading,
        errorText = errorText,
    )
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

/**
 * Minimal re-entry unlock gate for a returning user whose process restarted (the wrapped vault
 * key already exists from a prior onboarding). This is **not** the PRD's dedicated "Lock" screen
 * (artboard "2 Lock", with its own Face ID button and polished layout) — that screen, plus
 * auto-lock/re-lock-on-background, is explicitly S4 scope. This is the minimum needed for the
 * vault to be usable again this sprint, since unwrapping the vault key requires a fresh
 * authentication every process start.
 */
@Composable
fun UnlockScreen(
    activity: FragmentActivity,
    viewModel: AppViewModel,
    onUnlocked: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var isLoading by remember { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }

    fun attempt() {
        errorText = null
        isLoading = true
        scope.launch {
            try {
                viewModel.unlockVault(activity)
                onUnlocked()
            } catch (e: Exception) {
                errorText = "Unlock failed. Try again."
            } finally {
                isLoading = false
            }
        }
    }

    LaunchedEffect(Unit) {
        attempt()
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(
            modifier = Modifier.fillMaxSize().padding(32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            HeroMark()
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(24.dp))
            Text(
                text = "Ferrum Authenticator",
                color = FerrumColors.TextPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
            )
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = if (isLoading) "Unlocking…" else (errorText ?: "Locked"),
                color = FerrumColors.TextSecondary,
                fontSize = 15.sp,
            )
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(24.dp))
            if (!isLoading) {
                TextButton(onClick = { attempt() }) {
                    Text(text = "Unlock", color = FerrumColors.Accent)
                }
            }
        }
    }
}
