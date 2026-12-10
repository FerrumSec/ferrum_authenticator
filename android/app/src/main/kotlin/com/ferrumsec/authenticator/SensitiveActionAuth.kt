package com.ferrumsec.authenticator

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/** Cancels whatever [SensitiveActionAuth.authenticate] started, when its coroutine is cancelled. */
fun interface AuthPromptCancelHandle {
    fun cancel()
}

/**
 * FR-LK-5: "re-authenticate for export, QR display and delete... each action prompts even when
 * the app is already unlocked." This is deliberately a separate mechanism from
 * [VaultKeyStore.unlockVaultKey]/[VaultKeyManager] — it does not wrap or unwrap anything (the
 * vault is already open by the time a sensitive action runs), so it needs no
 * [androidx.biometric.BiometricPrompt.CryptoObject] and no Keystore key at all; it is purely "has
 * the user proven their presence again, right now, for this specific action."
 *
 * Nothing in this sprint calls [authenticate] from a real screen yet — Export, Show-QR, and Delete
 * (Entry detail) are explicitly out of this sprint's scope (later sprints build those screens).
 * This exists now so those screens have a ready-made gate to call into rather than each
 * reinventing its own `BiometricPrompt` wiring, and so the gate itself can be tested now (see
 * `SensitiveActionAuthInstrumentedTest`).
 */
object SensitiveActionAuth {

    /**
     * Shows a fresh [BiometricPrompt] (class-3 biometric or device credential — same authenticator
     * set as the main unlock gate) with [title]/[subtitle], and suspends until the user succeeds,
     * fails terminally, or cancels. Returns `true` only on an actual successful authentication;
     * `false` for any error/cancellation (never throws for "the user said no" — that's a normal,
     * expected outcome here, not an exceptional one; the caller just doesn't proceed).
     */
    suspend fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String? = null,
    ): Boolean = runPrompt { onResult ->
        val executor = ContextCompat.getMainExecutor(activity)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onResult(true)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onResult(false)
            }

            override fun onAuthenticationFailed() {
                // A single unrecognized attempt; the prompt stays open for a retry — not terminal.
            }
        }

        val prompt = BiometricPrompt(activity, executor, callback)
        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            )
        if (subtitle != null) {
            infoBuilder.setSubtitle(subtitle)
        }

        prompt.authenticate(infoBuilder.build())
        AuthPromptCancelHandle { prompt.cancelAuthentication() }
    }

    /**
     * Visible for testing: the suspend/resume plumbing alone, independent of
     * [androidx.biometric.BiometricPrompt]'s own types (which aren't practical to construct a real
     * success/failure result for from a test — `AuthenticationResult` isn't meant to be
     * instantiated outside the library). [promptRunner] is handed a `(Boolean) -> Unit` callback to
     * report the eventual yes/no outcome and must return a cancel handle; a test can pass a fake
     * [promptRunner] that calls the callback synchronously (or not at all, to test cancellation)
     * instead of driving a real system dialog — see `SensitiveActionAuthInstrumentedTest`.
     */
    internal suspend fun runPrompt(
        promptRunner: ((Boolean) -> Unit) -> AuthPromptCancelHandle,
    ): Boolean = suspendCancellableCoroutine { continuation ->
        var resolved = false
        val handle = promptRunner { success ->
            if (!resolved) {
                resolved = true
                if (continuation.isActive) {
                    continuation.resume(success)
                }
            }
        }
        continuation.invokeOnCancellation { handle.cancel() }
    }
}
