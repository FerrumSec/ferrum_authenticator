package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.Routes
import com.ferrumsec.authenticator.ui.ScreenScopedSecrets
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.validateManualEntry

/**
 * Seed-bearing state held in [AppViewModel] goes when the screen it belongs to stops being the
 * one on top ([ScreenScopedSecrets]) — by any exit, including the system's back, which used to
 * leave an unsaved account's secret in memory until the next lock — and on every lock.
 */
@RunWith(AndroidJUnit4::class)
class ScreenScopedSecretsInstrumentedTest {

    private val scratch = ScratchVault("screensecrets")

    @After
    fun tearDown() = scratch.tearDown()

    private val everyRoute = listOf(
        Routes.ONBOARDING_1, Routes.ONBOARDING_2, Routes.ONBOARDING_3, Routes.CODE_LIST,
        Routes.ADD_ACCOUNT, Routes.SCAN_QR, Routes.MANUAL_ENTRY, Routes.CONFIRM_ENTRY,
        Routes.SETTINGS, Routes.EXPORT, Routes.IMPORT, Routes.IMPORT_GOOGLE_AUTH,
        Routes.IMPORT_PLAIN_LIST, Routes.IMPORT_OTHER_APPS, Routes.PLAINTEXT_EXPORT,
        Routes.ENTRY_DETAIL, Routes.ABOUT, Routes.OFFLINE_EXPLANATION, Routes.CLOCK_DRIFT_HELP,
    )

    private fun draft(): FfiEntryDraft = validateManualEntry(
        otpType = FfiOtpType.TOTP,
        issuer = "Example",
        account = "alice@example.com",
        secretBase32 = "JBSWY3DPEHPK3PXP",
        algorithm = FfiAlgorithm.SHA1,
        digits = 6u,
        periodSecs = 30UL,
        counter = null,
    )

    /** A vault that is open: the only state in which either value can be held at all. */
    private fun unlockedViewModel(): AppViewModel {
        val viewModel = scratch.returningUserViewModel()
        scratch.onMain { viewModel.openVault(scratch.vaultKey) }
        return viewModel
    }

    private fun outcome(): ImportOutcome =
        ImportOutcome.FerrumVault(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), total = 1u, skipped = emptyList())

    // ---- The rule ------------------------------------------------------------------------

    @Test
    fun thePendingDraft_belongsToConfirmEntry_andNowhereElse() {
        assertEquals(
            listOf(Routes.CONFIRM_ENTRY),
            everyRoute.filter { ScreenScopedSecrets.keepsPendingDraft(it) },
        )
        assertFalse(ScreenScopedSecrets.keepsPendingDraft(null))
    }

    @Test
    fun theImportOutcome_belongsToTheImportScreens_andNowhereElse() {
        assertEquals(
            listOf(Routes.IMPORT, Routes.IMPORT_GOOGLE_AUTH, Routes.IMPORT_PLAIN_LIST, Routes.IMPORT_OTHER_APPS),
            everyRoute.filter { ScreenScopedSecrets.keepsImportOutcome(it) },
        )
        assertFalse(ScreenScopedSecrets.keepsImportOutcome(null))
    }

    // ---- Applied to the real ViewModel -----------------------------------------------------

    @Test
    fun arrivingAtConfirmEntry_keepsTheDraft() {
        val viewModel = unlockedViewModel()
        scratch.onMain {
            viewModel.setPendingDraftFrom(PendingDraft(draft()))
            ScreenScopedSecrets.onDestinationShown(Routes.CONFIRM_ENTRY, viewModel)
        }

        assertNotNull(viewModel.pendingDraft)
    }

    @Test
    fun leavingConfirmEntry_byAnyRoute_dropsTheDraft() {
        // The system's back from Confirm entry lands on whichever screen opened it. None of
        // those called clearPendingDraft: only the screen's own Save and Cancel did.
        for (landedOn in listOf(Routes.MANUAL_ENTRY, Routes.SCAN_QR, Routes.CODE_LIST, Routes.ADD_ACCOUNT)) {
            val viewModel = unlockedViewModel()
            scratch.onMain {
                viewModel.setPendingDraftFrom(PendingDraft(draft()))
                ScreenScopedSecrets.onDestinationShown(Routes.CONFIRM_ENTRY, viewModel)
                ScreenScopedSecrets.onDestinationShown(landedOn, viewModel)
            }

            assertNull("after landing on $landedOn", viewModel.pendingDraft)
        }
    }

    @Test
    fun theImportOutcome_staysWithinTheImportScreens_andGoesWhenTheyAreLeft() {
        val viewModel = unlockedViewModel()
        scratch.onMain {
            viewModel.recordImportOutcome(outcome())
            ScreenScopedSecrets.onDestinationShown(Routes.IMPORT_PLAIN_LIST, viewModel)
            ScreenScopedSecrets.onDestinationShown(Routes.IMPORT, viewModel)
        }
        assertNotNull("back on the Import screen, where its result card is drawn", viewModel.lastImportOutcome)

        scratch.onMain { ScreenScopedSecrets.onDestinationShown(Routes.SETTINGS, viewModel) }
        assertNull(viewModel.lastImportOutcome)
    }

    @Test
    fun arrivingAtConfirmEntry_fromAnImportScreen_dropsTheOutcome_andKeepsTheDraft() {
        val viewModel = unlockedViewModel()
        scratch.onMain {
            viewModel.recordImportOutcome(outcome())
            viewModel.setPendingDraftFrom(PendingDraft(draft()))
            ScreenScopedSecrets.onDestinationShown(Routes.CONFIRM_ENTRY, viewModel)
        }

        assertNotNull(viewModel.pendingDraft)
        assertNull(viewModel.lastImportOutcome)
    }

    @Test
    fun aLock_dropsBoth_whateverScreenIsShowing() {
        val viewModel = unlockedViewModel()
        scratch.onMain {
            viewModel.setPendingDraftFrom(PendingDraft(draft()))
            viewModel.recordImportOutcome(outcome())
            viewModel.lockVault()
        }

        assertNull(viewModel.pendingDraft)
        assertNull(viewModel.lastImportOutcome)
    }

    @Test
    fun aDraftOrAnOutcome_thatArrivesOverALockedVault_isNotHeld() {
        // A scan that finishes validating, or an import that finishes, just after the lock.
        val viewModel = unlockedViewModel()
        scratch.onMain {
            viewModel.lockVault()
            viewModel.setPendingDraftFrom(PendingDraft(draft()))
            viewModel.recordImportOutcome(outcome())
        }

        assertNull("a seed must not be put behind the Lock screen", viewModel.pendingDraft)
        assertNull(viewModel.lastImportOutcome)
    }

    @Test
    fun aPendingDraft_saysNothingAboutItself() {
        // The record inside is a generated data class whose toString() prints the secret.
        // Whatever formats the holder — a template, a log line, a state object's own
        // toString() — gets this instead.
        val held = PendingDraft(draft())

        assertEquals("PendingDraft(<redacted>)", held.toString())
        assertFalse("$held".contains("JBSWY3DPEHPK3PXP"))
        assertFalse(androidx.compose.runtime.mutableStateOf<PendingDraft?>(held).toString().contains("JBSWY3DPEHPK3PXP"))
    }

    @Test
    fun aHeldLink_isNotScreenScoped_itWaitsThroughALock() {
        // The owner's decision: a link opened from another app stays held across a lock, so it
        // can be offered once the vault is open. It is deliberately not dropped here.
        val viewModel = scratch.newViewModel()
        scratch.onMain {
            viewModel.handleDeepLinkUri("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP")
            ScreenScopedSecrets.onDestinationShown(Routes.SETTINGS, viewModel)
            viewModel.lockVault()
        }

        assertTrue(viewModel.pendingDeepLinkUri != null)
    }
}
