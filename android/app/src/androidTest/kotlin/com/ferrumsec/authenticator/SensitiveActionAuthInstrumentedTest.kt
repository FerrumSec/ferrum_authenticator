package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tests [SensitiveActionAuth] (FR-LK-5's re-authentication gate for export/show-QR/delete)
 * directly, per this sprint's testing standing rule, since nothing calls it from a real screen
 * yet. Driving an actual [androidx.biometric.BiometricPrompt] dialog isn't exercised here (same
 * live-human-tap limitation as every other `BiometricPrompt` use in this codebase) — instead,
 * [SensitiveActionAuth.runPrompt] (the suspend/resume plumbing, `internal` specifically for this)
 * is fed a fake prompt runner that reports success/failure/cancellation synchronously, proving the
 * exact coroutine logic [SensitiveActionAuth.authenticate] relies on.
 */
@RunWith(AndroidJUnit4::class)
class SensitiveActionAuthInstrumentedTest {

    @Test
    fun successfulAuthentication_resolvesTrue() = runBlocking {
        val result = SensitiveActionAuth.runPrompt { onResult ->
            onResult(true)
            AuthPromptCancelHandle { }
        }
        assertTrue("a successful authentication callback must resolve true", result)
    }

    @Test
    fun failedOrCancelledAuthentication_resolvesFalse_notAnException() = runBlocking {
        val result = SensitiveActionAuth.runPrompt { onResult ->
            onResult(false)
            AuthPromptCancelHandle { }
        }
        assertFalse(
            "a failed/cancelled authentication is a normal outcome here, not a thrown exception",
            result,
        )
    }

    @Test
    fun onlyTheFirstResult_isHonored_aSecondCallbackIsIgnored() = runBlocking {
        var callbackInvocations = 0
        val result = SensitiveActionAuth.runPrompt { onResult ->
            onResult(true)
            onResult(false) // e.g. a late/duplicate platform callback — must not flip the outcome
            callbackInvocations += 2
            AuthPromptCancelHandle { }
        }
        assertTrue(result)
        assertEqualsInt(2, callbackInvocations)
    }

    @Test
    fun cancellation_callsTheCancelHandle() = runBlocking {
        var cancelled = false
        val job = async {
            SensitiveActionAuth.runPrompt { _ ->
                // Never calls onResult — simulates a prompt the user hasn't responded to yet.
                AuthPromptCancelHandle { cancelled = true }
            }
        }
        // Give the coroutine a moment to actually start and register invokeOnCancellation.
        delay(50)
        job.cancel()
        assertTrue("cancelling the awaiting coroutine must call the prompt's cancel handle", cancelled)
    }

    private fun assertEqualsInt(expected: Int, actual: Int) {
        org.junit.Assert.assertEquals(expected, actual)
    }
}
