package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Regression coverage for the white-screen-on-resume bug: `EntryDetailScreen`,
 * `ExportScreen`, and `PlaintextExportScreen` each had a `LaunchedEffect(Unit) { onBack() }`
 * that fired whenever their own "nothing left to show" condition went true — gated only on that
 * condition, never on whether the whole app had just auto-locked out from under them. When the
 * vault auto-locked (FR-LK-2's "Immediately" default) while one of those screens was on top,
 * that local `onBack()` landed on the exact same frame as `FerrumApp`'s own
 * `LaunchedEffect(viewModel.isLocked)` navigating to the Lock screen with its own
 * `popUpTo(0) { inclusive = true }` — two back-stack mutations racing corrupted
 * `NavHostController` into a blank, unresponsive screen that needed a force-kill (not a crash;
 * nothing throws, which is also why this never showed up in logcat as an exception).
 *
 * [ScreenExitGuard.shouldPopBackForVanishedState] is the one gate all three screens now share.
 *
 * Since then the Lock screen has stopped being a navigation destination (`FerrumApp` composes it
 * in place of the whole navigation host while the app is locked), so that particular pair of
 * racing navigations can no longer happen. The guard and these tests stay: a closed vault still
 * means "this screen is about to be discarded, don't navigate from it".
 */
@RunWith(AndroidJUnit4::class)
class ScreenExitGuardInstrumentedTest {

    @Test
    fun vaultStillOpen_meansThisScreensOwnVanishedStateIsGenuine_soItShouldPopBack() {
        // The vault is still open — an entry really was deleted/merged away (EntryDetailScreen),
        // or the user really did decline re-auth (Export/PlaintextExport) — this screen's own
        // job to leave, and nothing else is navigating it away on this frame.
        assertTrue(
            "a vanished state with the vault still open must be handled locally (pop back)",
            ScreenExitGuard.shouldPopBackForVanishedState(vaultStillOpen = true),
        )
    }

    @Test
    fun vaultClosed_meansTheLockScreenIsAlreadyTakingOver_soThisScreenMustNotPop() {
        // The vault closing is exactly what made this screen's local "vanished" condition go
        // true in the first place (the entry lookup/re-auth both key off vault state) — and a
        // closed vault means FerrumApp is replacing this screen with the Lock screen. Popping
        // here too is what once raced a second navigation and corrupted the back stack.
        assertFalse(
            "a vanished state caused by the vault closing must be left to FerrumApp's lock " +
                "gate — this screen must not also mutate the back stack",
            ScreenExitGuard.shouldPopBackForVanishedState(vaultStillOpen = false),
        )
    }
}
