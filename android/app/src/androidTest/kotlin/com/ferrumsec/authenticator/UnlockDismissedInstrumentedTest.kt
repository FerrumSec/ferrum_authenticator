package com.ferrumsec.authenticator

import androidx.biometric.BiometricPrompt
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.LockScreenCopy
import javax.crypto.AEADBadTagException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Putting the system's unlock prompt away is not a failed unlock, and the Lock screen does not
 * call it one — and nothing else about it changes.
 *
 * Seen in the upgrade rehearsal of 2026-12-13 (and it was the same in the build before): Back
 * on the prompt left "Unlock failed. Try again." on the Lock screen. So did leaving the app
 * with the prompt up. The prompt reports both as `ERROR_USER_CANCELED`; it used to be turned
 * into the same exception as every real error.
 *
 * What is held here: which of the prompt's reports count as the user's own dismissal (two, and
 * no others — a lockout and "too many attempts" keep their message); what the Lock screen says
 * after each way an attempt can end; and that a dismissed prompt leaves the vault exactly as
 * locked as any other attempt that did not succeed. The prompt itself cannot be driven from a
 * test; the live check on the emulator is in the round's report.
 */
@RunWith(AndroidJUnit4::class)
class UnlockDismissedInstrumentedTest {

    private val scratch = ScratchVault("dismissed")

    @After
    fun tearDown() {
        scratch.tearDown()
    }

    @Test
    fun onlyTheUsersOwnDismissal_countsAsOne_andEveryOtherReportOfThePromptStaysAFailure() {
        assertTrue("Back on the prompt; leaving the app with it up", UnlockPrompt.wasDismissedByUser(BiometricPrompt.ERROR_USER_CANCELED))
        assertTrue("the prompt's own Cancel", UnlockPrompt.wasDismissedByUser(BiometricPrompt.ERROR_NEGATIVE_BUTTON))

        val failures = mapOf(
            "too many attempts" to BiometricPrompt.ERROR_LOCKOUT,
            "too many attempts, until the passcode is used" to BiometricPrompt.ERROR_LOCKOUT_PERMANENT,
            "the system withdrew the prompt" to BiometricPrompt.ERROR_CANCELED,
            "the sensor timed out" to BiometricPrompt.ERROR_TIMEOUT,
            "the sensor is unavailable" to BiometricPrompt.ERROR_HW_UNAVAILABLE,
            "the sensor could not process it" to BiometricPrompt.ERROR_UNABLE_TO_PROCESS,
            "no space" to BiometricPrompt.ERROR_NO_SPACE,
            "a vendor error" to BiometricPrompt.ERROR_VENDOR,
            "nothing enrolled" to BiometricPrompt.ERROR_NO_BIOMETRICS,
            "no sensor" to BiometricPrompt.ERROR_HW_NOT_PRESENT,
            "no screen lock" to BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL,
            "a security update is required" to BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED,
        )
        for ((what, code) in failures) assertFalse("$what is not the user dismissing the prompt", UnlockPrompt.wasDismissedByUser(code))
        // And nothing the platform may add later is one by default.
        for (code in -5..64) {
            val expected = code == BiometricPrompt.ERROR_USER_CANCELED || code == BiometricPrompt.ERROR_NEGATIVE_BUTTON
            assertEquals("code $code", expected, UnlockPrompt.wasDismissedByUser(code))
        }
    }

    @Test
    fun theLockScreen_saysLockedAfterADismissedPrompt_andUnlockFailedAfterARealFailure() {
        assertEquals("Locked", LockScreenCopy.afterAttemptEndedWith(UnlockDismissedException()))

        // What the prompt's other reports arrive as, and every other failure of an attempt.
        val failed = "Unlock failed. Try again."
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(SecurityException("BiometricPrompt error 7: Too many attempts. Try again later.")))
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(SecurityException("BiometricPrompt error 9: Too many attempts.")))
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(IllegalStateException("BiometricPrompt succeeded without a CryptoObject")))
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(FfiVaultException.Io("x")))
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(FfiVaultException.Malformed("x")))
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(AEADBadTagException()))
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(CoreBrokeOffException()))
        assertEquals(failed, LockScreenCopy.afterAttemptEndedWith(RuntimeException()))

        // The endings that were already not called failures stay as they were.
        assertEquals("Locked", LockScreenCopy.afterAttemptEndedWith(VaultUnopenableException(VaultUnopenable.KEY_MISMATCH)))
        assertEquals("Locked", LockScreenCopy.afterAttemptEndedWith(FfiVaultException.Locked()))
        assertEquals(LockScreenCopy.COULD_NOT_CHECK, LockScreenCopy.afterAttemptEndedWith(DeviceStateUnknownException()))
        assertEquals("Locked", LockScreenCopy.LOCKED)
        assertEquals(failed, LockScreenCopy.UNLOCK_FAILED)
    }

    @Test
    fun aDismissedPrompt_unlocksNothing_provesNothing_andLeavesTheNextAttemptAsItWas() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        val fileBefore = scratch.vaultFile.readBytes()
        val wrappedBefore = scratch.wrapPrefsFile.readBytes()
        assertTrue(viewModel.isLocked)

        // The prompt is asked for and the user puts it away: no key comes back.
        var keyAskedFor = 0
        val ended = try {
            runBlocking(Dispatchers.Main) {
                viewModel.unlockVault(awaitHostResumed = {}, obtainKey = {
                    keyAskedFor += 1
                    throw UnlockDismissedException()
                })
            }
            null
        } catch (e: Exception) {
            e
        }

        assertTrue("it reaches the Lock screen as what it is", ended is UnlockDismissedException)
        assertEquals(1, keyAskedFor)
        assertTrue("still locked", viewModel.isLocked)
        assertFalse(viewModel.vaultRepository.isOpen())
        assertNull("no verdict about the vault: nothing was tried on it", viewModel.vaultUnopenable)
        assertFalse(viewModel.deviceStateUnknown)
        assertArrayEquals(fileBefore, scratch.vaultFile.readBytes())
        assertArrayEquals(wrappedBefore, scratch.wrapPrefsFile.readBytes())
        assertTrue(scratch.hasKeystoreKey())
        // It is not evidence of anything, to either of the two places that weigh a failure.
        assertNull(UnlockFailures.afterAuthenticatedUnwrap(UnlockDismissedException()))
        assertEquals("Locked", LockScreenCopy.afterAttemptEndedWith(ended!!))

        // The next attempt is an ordinary one: the right key opens the vault.
        runBlocking(Dispatchers.Main) {
            viewModel.unlockVault(awaitHostResumed = {}, obtainKey = { scratch.vaultKey.copyOf() })
        }
        assertFalse(viewModel.isLocked)
        assertEquals(1, viewModel.vaultRepository.requireHandle().listEntries().size)
    }
}
