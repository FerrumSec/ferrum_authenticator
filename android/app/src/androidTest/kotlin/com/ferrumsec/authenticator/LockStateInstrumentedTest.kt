package com.ferrumsec.authenticator

import android.os.Bundle
import android.os.Parcel
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.SessionSavedState
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.validateManualEntry

/**
 * I8, FR-LK-1: "locked" is derived from two facts — there is a vault on this phone, and it is
 * not open — and is therefore true from the first moment of any new `AppViewModel`, with nothing
 * having to set it.
 *
 * The bug these guard against (confirmed on a Samsung A51): unlock, Home, the process is killed,
 * reopen from Recents — and the app showed an empty "No accounts yet" code list instead of the
 * Lock screen. A stored `isLocked = false` in a brand-new `AppViewModel` sat under a navigation
 * back stack the system had restored.
 *
 * "A vault on this phone" is read off the device (a wrapped key or a vault file), not off the
 * onboarding flag; the second group of tests pins the cases where those two disagree.
 *
 * Everything runs against real `AppViewModel`s over a [ScratchVault] — real native vault
 * handle, real preference files, real Keystore — never the app's own vault, preferences or
 * Keystore aliases.
 *
 * What is *not* covered here is the Compose half — that `FerrumApp` composes the Lock screen in
 * place of the navigation host when `isLocked` is true. That needs a UI test harness this
 * project doesn't have (no `compose-ui-test` dependency); it is verified by hand on a device.
 */
@RunWith(AndroidJUnit4::class)
class LockStateInstrumentedTest {

    private val scratch = ScratchVault("lockstate")
    private val vaultKey get() = scratch.vaultKey

    @After
    fun tearDown() = scratch.tearDown()

    private fun onMain(block: () -> Unit) = scratch.onMain(block)

    /** A first run: nothing on the device, onboarding not done. */
    private fun firstRunViewModel(): AppViewModel = scratch.newViewModel()

    /** Onboarding done and a vault set up on the device; the app has just been started. */
    private fun returningViewModel(): AppViewModel = scratch.returningUserViewModel()

    /** What onboarding's app-lock step does, minus the prompt: a wrapped key appears, the vault opens. */
    private fun AppViewModel.completeAppLockStep() {
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        onMain { openVault(vaultKey) }
    }

    // --- The rule itself --------------------------------------------------------------------

    @Test
    fun lockedMeans_aVaultOnThisPhone_thatIsNotOpen_andNothingElse() {
        assertTrue(LockState.isLocked(vaultOnDevice = true, vaultOpen = false))
        assertFalse(LockState.isLocked(vaultOnDevice = true, vaultOpen = true))
        assertFalse(LockState.isLocked(vaultOnDevice = false, vaultOpen = false))
        assertFalse(LockState.isLocked(vaultOnDevice = false, vaultOpen = true))
    }

    @Test
    fun theUnlockedUiStarts_whereTheVaultAndTheFlagSayItShould() {
        // A closed vault while not locked means there is no vault: a first run, flag or no flag.
        assertEquals(LockState.EntryScreen.ONBOARDING, LockState.entryScreen(onboardingComplete = false, vaultOpen = false))
        assertEquals(LockState.EntryScreen.ONBOARDING, LockState.entryScreen(onboardingComplete = true, vaultOpen = false))
        assertEquals(LockState.EntryScreen.CODE_LIST, LockState.entryScreen(onboardingComplete = true, vaultOpen = true))
        assertEquals(
            "onboarding left after the app-lock step resumes at the step still unseen",
            LockState.EntryScreen.ONBOARDING_BACKUP_STEP,
            LockState.entryScreen(onboardingComplete = false, vaultOpen = true),
        )
    }

    // --- From the first moment of a new ViewModel ---------------------------------------------

    @Test
    fun aBrandNewViewModel_overAnExistingVault_isLocked_beforeAnythingHasRun() {
        val viewModel = returningViewModel()

        assertTrue(
            "a new AppViewModel has a closed vault, so it must be locked without anything " +
                "having to lock it — this is the state a restored Activity starts in",
            viewModel.isLocked,
        )
        assertFalse(viewModel.vaultRepository.isOpen())
        assertNull("and an intact vault is not reported as anything else", viewModel.vaultUnopenable)
    }

    @Test
    fun aBrandNewViewModel_onAFirstRun_isNotLocked_soOnboardingCanBeShown() {
        val viewModel = firstRunViewModel()

        assertFalse(viewModel.isOnboardingComplete())
        assertFalse("there is nothing to lock away before there is a vault", viewModel.isLocked)
        assertEquals(LockState.EntryScreen.ONBOARDING, viewModel.entryScreen)
    }

    @Test
    fun freshViewModel_plusStateRestoredFromAnUnlockedSession_isLocked_andRestoresNoneOfIt() {
        // "Process 1": set up, unlocked, somewhere deep in the app. Its UI state is saved
        // under its session, exactly as UnlockedSessionHost saves it.
        val before = returningViewModel()
        onMain { before.openVault(vaultKey) }
        assertFalse(before.isLocked)
        val savedByOldProcess = SessionSavedState.wrap(
            sessionId = before.uiSession.id,
            values = mapOf("nav" to listOf<Any?>("codeList", "settings")),
        )

        // The process dies. Nothing calls lockVault(); the old ViewModel is simply gone.
        // "Process 2": the system re-creates the Activity with that saved state and a brand-new
        // AppViewModel (same preferences on disk, same vault file).
        val after = scratch.newViewModel()

        assertTrue(
            "fresh ViewModel + restored state must be LOCKED: the restored state says nothing " +
                "about whether the vault is open, and it isn't",
            after.isLocked,
        )
        assertNotEquals(
            "a new process must not share a UI session with the one whose state it was handed",
            before.uiSession.id,
            after.uiSession.id,
        )
        assertNull(
            "state saved by the old session must not be restored while locked",
            SessionSavedState.valuesFor(savedByOldProcess, after.uiSession.id),
        )

        // And not after unlocking either: passing the Lock screen starts from the code list.
        onMain { after.openVault(vaultKey) }
        assertFalse(after.isLocked)
        assertEquals(LockState.EntryScreen.CODE_LIST, after.entryScreen)
        assertNull(
            "state saved by the old session must not be restored after the unlock either — " +
                "no resurrecting a restored deep destination",
            SessionSavedState.valuesFor(savedByOldProcess, after.uiSession.id),
        )
    }

    // --- First run is decided from the device, not from the flag ------------------------------------

    @Test
    fun theOnboardingFlagAlone_onAPhoneWithNoVault_isStillAFirstRun() {
        // The app's preferences reached this phone without its vault (a restore, say). The flag
        // used to send this straight to the Lock screen and then to an empty code list, with
        // no word that codes do not transfer.
        scratch.setOnboardingFlag(true)
        val viewModel = scratch.newViewModel()

        assertFalse(
            "a flag that describes a vault which is positively not here is dropped, so the " +
                "onboarding that follows does not skip its backup step",
            viewModel.isOnboardingComplete(),
        )
        assertFalse("no vault on the phone: nothing to lock, whatever the flag says", viewModel.isLocked)
        assertEquals(LockState.EntryScreen.ONBOARDING, viewModel.entryScreen)
        assertNull(viewModel.vaultUnopenable)
    }

    @Test
    fun aVaultOnThePhone_withoutTheOnboardingFlag_isLocked_notSentBackThroughOnboarding() {
        // Onboarding was left after the app-lock step, then the app was killed. Everything that
        // has a vault goes through the Lock screen — the one place that can tell a vault that
        // will open from one that never will.
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        val viewModel = scratch.newViewModel()

        assertFalse(viewModel.isOnboardingComplete())
        assertTrue(viewModel.isLocked)

        onMain { viewModel.openVault(vaultKey) }
        assertEquals(
            "and once unlocked, onboarding resumes at the step the user had not seen",
            LockState.EntryScreen.ONBOARDING_BACKUP_STEP,
            viewModel.entryScreen,
        )
    }

    @Test
    fun aVaultFileAlone_alsoCountsAsAVaultOnThePhone() {
        scratch.writeVaultFile()
        val viewModel = scratch.newViewModel()

        assertTrue("a vault file with nothing to open it is still not a first run", viewModel.isLocked)
    }

    // --- Following the vault ----------------------------------------------------------------

    @Test
    fun openingTheVault_unlocks_closingItLocks_withNoFlagInBetween() {
        val viewModel = returningViewModel()
        assertTrue(viewModel.isLocked)

        onMain { viewModel.openVault(vaultKey) }
        assertFalse("an open vault is 'unlocked'", viewModel.isLocked)

        onMain { viewModel.lockVault() }
        assertTrue("lockVault() closes the vault, which is what locks", viewModel.isLocked)
    }

    @Test
    fun closingTheVaultBehindTheViewModelsBack_stillReadsAsLocked() {
        // Derived, not tracked: even a close that never went through lockVault() is reflected.
        val viewModel = returningViewModel()
        onMain { viewModel.openVault(vaultKey) }
        assertFalse(viewModel.isLocked)

        onMain { viewModel.vaultRepository.lock() }
        assertTrue(viewModel.isLocked)
    }

    @Test
    fun lockVault_dropsThePendingDraft_becauseItCarriesASeed() {
        val viewModel = returningViewModel()
        onMain { viewModel.openVault(vaultKey) }
        val draft = validateManualEntry(
            otpType = FfiOtpType.TOTP,
            issuer = "Example",
            account = "alice@example.com",
            secretBase32 = "JBSWY3DPEHPK3PXP",
            algorithm = FfiAlgorithm.SHA1,
            digits = 6u,
            periodSecs = 30UL,
            counter = null,
        )
        onMain { viewModel.setPendingDraftFrom(PendingDraft(draft)) }
        assertNotNull(viewModel.pendingDraft)

        onMain { viewModel.lockVault() }

        assertNull("a typed/scanned secret must not sit in memory behind the Lock screen", viewModel.pendingDraft)
    }

    @Test
    fun lockVault_dropsTheLastImportOutcome_becauseItCanCarryTextFromTheImportedFile() {
        val viewModel = returningViewModel()
        onMain {
            viewModel.openVault(vaultKey)
            viewModel.recordImportOutcome(
                ImportOutcome.PlainOtpauthList(
                    report = FfiMergeReport(added = 1u, updated = 0u, skipped = 0u),
                    badLines = emptyList(),
                ),
            )
        }
        assertNotNull(viewModel.lastImportOutcome)

        onMain { viewModel.lockVault() }

        assertNull("an import's result card must not survive behind the Lock screen", viewModel.lastImportOutcome)
    }

    /** Stands in for a destination's ViewModel living in the session's store. */
    class ProbeViewModel : ViewModel() {
        var cleared = false
            private set

        override fun onCleared() {
            cleared = true
        }
    }

    @Test
    fun lockVault_clearsTheSessionsViewModels_atTheLock_notAtTheNextUnlock() {
        val viewModel = returningViewModel()
        lateinit var probe: ProbeViewModel
        onMain {
            viewModel.openVault(vaultKey)
            probe = ViewModelProvider(viewModel.uiSession)[ProbeViewModel::class.java]
        }
        assertFalse(probe.cleared)

        onMain { viewModel.lockVault() }

        assertTrue(
            "a session's ViewModels must not outlive the lock that ends it — and the next " +
                "unlock may be hours away, or never",
            probe.cleared,
        )
    }

    @Test
    fun aLockWithNoVaultOnThePhone_doesNotClearTheOnboardingSessionsViewModels() {
        // The first steps of onboarding, before the app lock is set up: there is nothing to
        // lock, the app isn't locked afterwards, those screens stay up, and their navigation
        // state lives in this store.
        val viewModel = firstRunViewModel()
        lateinit var probe: ProbeViewModel
        onMain {
            probe = ViewModelProvider(viewModel.uiSession)[ProbeViewModel::class.java]
            viewModel.lockVault() // the app went to the background on step 1
        }

        assertFalse(viewModel.isLocked)
        assertFalse("the onboarding session is still on screen", probe.cleared)
    }

    @Test
    fun theSessionThatReplacesALockedOne_startsWithAnEmptyStore() {
        val viewModel = returningViewModel()
        lateinit var before: ProbeViewModel
        lateinit var after: ProbeViewModel
        onMain {
            viewModel.openVault(vaultKey)
            before = ViewModelProvider(viewModel.uiSession)[ProbeViewModel::class.java]
            viewModel.lockVault()
            viewModel.openVault(vaultKey)
            after = ViewModelProvider(viewModel.uiSession)[ProbeViewModel::class.java]
        }

        assertTrue(before.cleared)
        assertFalse(after.cleared)
        assertNotEquals("nothing is carried from one session's store into the next", before, after)
    }

    // --- Onboarding ---------------------------------------------------------------------------

    @Test
    fun backgroundingOnOnboardingStep3_locks_andTheUnlockResumesOnboardingThere() {
        val viewModel = firstRunViewModel()

        // Step 2: the app lock is set up, which puts a wrapped key on the phone and opens the vault.
        assertFalse(viewModel.isLocked)
        viewModel.completeAppLockStep()
        assertFalse(viewModel.isLocked)

        // Step 3 is showing; the user leaves the app and "Immediately" auto-lock closes the vault.
        onMain { viewModel.lockVault() }
        assertTrue(
            "there is a vault now, so a closed one is LOCKED — the old code left the user on an " +
                "onboarding step and then showed a code list with no vault behind it",
            viewModel.isLocked,
        )

        // They come back and unlock: onboarding is still unfinished, and it resumes at step 3.
        onMain { viewModel.openVault(vaultKey) }
        assertFalse(viewModel.isLocked)
        assertEquals(LockState.EntryScreen.ONBOARDING_BACKUP_STEP, viewModel.entryScreen)

        onMain { viewModel.setOnboardingComplete() }
        assertFalse(viewModel.isLocked)
        assertEquals(LockState.EntryScreen.CODE_LIST, viewModel.entryScreen)
    }

    @Test
    fun finishingOnboarding_withTheVaultStillOpen_goesStraightOn_unlocked() {
        val viewModel = firstRunViewModel()
        viewModel.completeAppLockStep()

        onMain { viewModel.setOnboardingComplete() }

        assertFalse(viewModel.isLocked)
        assertTrue(viewModel.isOnboardingComplete())
        assertTrue(
            "the flag is persisted for the next process",
            scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false),
        )
    }

    // --- UI sessions: what may be restored into what --------------------------------------------

    @Test
    fun passingTheLockScreen_startsANewUiSession_everyTime() {
        val viewModel = returningViewModel()
        val whileLocked = viewModel.uiSession

        onMain { viewModel.openVault(vaultKey) }
        val first = viewModel.uiSession
        assertNotEquals("unlocking from the Lock screen starts a new session", whileLocked.id, first.id)

        onMain { viewModel.lockVault() }
        onMain { viewModel.openVault(vaultKey) }
        val second = viewModel.uiSession
        assertNotEquals("so does the next unlock after a re-lock", first.id, second.id)
    }

    @Test
    fun onboardingsOwnUnlock_keepsTheSession_soTheOnboardingStepsAreNotThrownAway() {
        val viewModel = firstRunViewModel()
        val session = viewModel.uiSession

        viewModel.completeAppLockStep() // step 2, no Lock screen was showing

        assertSame(
            "opening the vault mid-onboarding is not 'passing the Lock screen' and must not " +
                "reset the UI the user is in the middle of",
            session,
            viewModel.uiSession,
        )
    }

    @Test
    fun withinOneSession_savedStateIsRestored_asOnARotation() {
        val viewModel = returningViewModel()
        onMain { viewModel.openVault(vaultKey) }
        val values = mapOf("nav" to listOf<Any?>("codeList", "settings"))

        val saved = SessionSavedState.wrap(viewModel.uiSession.id, values)

        // Same AppViewModel, no lock in between: a rotation or theme change.
        assertEquals(values, SessionSavedState.valuesFor(saved, viewModel.uiSession.id))
    }

    @Test
    fun afterARelock_stateSavedByTheEarlierSession_isNotRestored() {
        val viewModel = returningViewModel()
        onMain { viewModel.openVault(vaultKey) }
        val saved = SessionSavedState.wrap(viewModel.uiSession.id, mapOf("nav" to listOf<Any?>("manualEntry")))

        // Lock, then unlock again — e.g. the app was left on Manual entry and came back.
        onMain { viewModel.lockVault() }
        onMain { viewModel.openVault(vaultKey) }

        assertNull(
            "what the session before the lock saved must not come back in the session after it",
            SessionSavedState.valuesFor(saved, viewModel.uiSession.id),
        )
    }

    @Test
    fun savedState_thatIsNotOurs_orIsMalformed_isIgnored() {
        assertNull(SessionSavedState.valuesFor(null, "s"))
        assertNull(SessionSavedState.valuesFor("not a map", "s"))
        assertNull(SessionSavedState.valuesFor(hashMapOf("session" to "s"), "s"))
        assertNull(SessionSavedState.valuesFor(hashMapOf("values" to hashMapOf<String, List<Any?>>()), "s"))
    }

    @Test
    fun savedState_survivesTheParcel_itHasToCrossToSurviveProcessDeath() {
        // The Activity's saved state is parcelled every time the Activity stops. This is the
        // shape the navigation host's state actually has: Bundles inside lists inside a map.
        val navState = Bundle().apply { putString("route", "settings") }
        val saved = SessionSavedState.wrap("session-1", mapOf("nav" to listOf<Any?>(navState), "scroll" to listOf<Any?>(42)))

        val parcel = Parcel.obtain()
        val restored = try {
            parcel.writeValue(saved)
            parcel.setDataPosition(0)
            parcel.readValue(javaClass.classLoader)
        } finally {
            parcel.recycle()
        }

        val values = SessionSavedState.valuesFor(restored, "session-1")
        assertNotNull("the same session must get its values back after a parcel round trip", values)
        assertEquals(listOf<Any?>(42), values!!["scroll"])
        assertEquals("settings", (values["nav"]!![0] as Bundle).getString("route"))
        assertNull("and another session still must not", SessionSavedState.valuesFor(restored, "session-2"))
    }

    // --- Auto-lock, wired through the real ViewModel ----------------------------------------------

    @Test
    fun leavingTheApp_underImmediately_locks() {
        val viewModel = returningViewModel()
        onMain {
            viewModel.settingsRepository.setAutoLockTiming(AutoLockTiming.IMMEDIATELY)
            viewModel.openVault(vaultKey)
            viewModel.onStop(ProcessLifecycleOwner.get())
        }
        assertTrue(viewModel.isLocked)
    }

    @Test
    fun openingOneOfTheAppsOwnPickers_doesNotLock_andTheVaultIsStillOpenOnReturn() {
        val viewModel = returningViewModel()
        onMain {
            viewModel.settingsRepository.setAutoLockTiming(AutoLockTiming.IMMEDIATELY)
            viewModel.openVault(vaultKey)

            viewModel.ownPickerAutoLock.pickerLaunching()
            viewModel.onStop(ProcessLifecycleOwner.get()) // the document picker covers the app
        }
        assertFalse("the picker round trip must not lock the vault under it", viewModel.isLocked)

        scratch.clock += 45_000L
        onMain {
            viewModel.onStart(ProcessLifecycleOwner.get())
            viewModel.ownPickerAutoLock.pickerReturned()
        }
        assertFalse("back from the picker within the grace: the import can use the vault", viewModel.isLocked)
        assertTrue(viewModel.vaultRepository.isOpen())

        // ...and the exception is over: the next time the app is left, it locks as usual.
        onMain { viewModel.onStop(ProcessLifecycleOwner.get()) }
        assertTrue(viewModel.isLocked)
    }

    @Test
    fun walkingAwayFromAnOpenPicker_pastTheGrace_locksOnReturn() {
        val viewModel = returningViewModel()
        onMain {
            viewModel.settingsRepository.setAutoLockTiming(AutoLockTiming.IMMEDIATELY)
            viewModel.openVault(vaultKey)
            viewModel.ownPickerAutoLock.pickerLaunching()
            viewModel.onStop(ProcessLifecycleOwner.get())
        }
        assertFalse(viewModel.isLocked)

        scratch.clock += AutoLockPolicy.OWN_PICKER_GRACE_MILLIS
        onMain { viewModel.onStart(ProcessLifecycleOwner.get()) }

        assertTrue("an open picker must not keep the vault open indefinitely", viewModel.isLocked)
    }
}
