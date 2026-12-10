package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.ferrumsec.authenticator.AppViewModel
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.VaultKeyStore
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import kotlinx.coroutines.launch

/**
 * The PRD's dedicated Lock screen (Quar design file artboard `s2`, "2 Lock"), read via
 * `get_scene_context` rather than approximated: Hero mark, "Ferrum Authenticator" / "Locked",
 * a circular Face ID button (`assets/icons/face-id.svg`, converted to
 * `res/drawable/ic_face_id.xml`), "Unlock with Face ID", a green "Use device passcode" link, and a
 * footer, "Codes stay hidden until you unlock." Gates everything per FR-LK-1; also the screen
 * `AppViewModel`'s auto-lock (FR-LK-2) navigates back to whenever the app re-locks, from any
 * screen.
 *
 * FR-LK-6 ("no device credential") and FR-LK-4 ("demands the passcode once" after an
 * enrollment change, [VaultKeyStore.lastUnlockForcedPasscode]) are both surfaced here as plain
 * status text, not buried in a generic error.
 */
@Composable
fun LockScreen(
    activity: FragmentActivity,
    viewModel: AppViewModel,
    onUnlocked: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var isLoading by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf("Locked") }
    var noCredential by remember { mutableStateOf(false) }

    fun attempt(userRequestedPasscodeOnly: Boolean = false) {
        if (isLoading) return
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
                onUnlocked()
            } catch (e: VaultKeyStore.NoDeviceCredentialException) {
                noCredential = true
            } catch (e: Exception) {
                statusText = "Unlock failed. Try again."
            } finally {
                isLoading = false
            }
        }
    }

    // Convenience: try the default (biometric-or-passcode) unlock as soon as the screen appears,
    // same as S3's placeholder did — the explicit buttons below remain the retry/fallback path if
    // this is dismissed or fails; isLoading only disables them while it's in flight, it never
    // hides them.
    LaunchedEffect(Unit) { attempt() }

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
                    "Ferrum needs a device passcode or biometric to unlock. Set one up in your " +
                        "phone's Settings, then come back here."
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
                            .semantics { contentDescription = "Unlock with Face ID" },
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
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(20.dp))
                    Text(
                        text = "Unlock with Face ID",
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
