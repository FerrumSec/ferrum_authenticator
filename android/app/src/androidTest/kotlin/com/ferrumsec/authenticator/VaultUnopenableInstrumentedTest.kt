package com.ferrumsec.authenticator

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.UnopenableVaultCopy
import java.io.File
import java.io.IOException
import javax.crypto.AEADBadTagException
import javax.crypto.IllegalBlockSizeException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiVaultException

/**
 * The Keystore dead end, and the way out of it.
 *
 * A vault whose Keystore key is gone — the screen lock was removed and set again, or the app's
 * data reached a phone it was not created on — used to answer every unlock with "Unlock failed.
 * Try again." for ever; when the alias was merely missing the unlock path even generated a new,
 * unrelated key first, so the prompt succeeded and the unwrap failed. These tests pin the three
 * things that replace that:
 *
 * 1. the line between a vault that can never be opened and an unlock that merely failed
 *    ([UnlockFailures]) — drawn conservatively, because being on the "never" side is what
 *    allows an erase. (What the *device* shows without an attempt, and what counts as the
 *    platform saying it, is `DeviceVaultStateInstrumentedTest`'s subject.)
 * 2. that nothing on the unlock path creates a key, and that the app notices an unopenable
 *    vault without prompting where it can;
 * 3. the erase: what it removes, what it leaves, and that it refuses a vault that can be opened.
 *
 * Everything runs on a [ScratchVault]: scratch Keystore aliases, scratch files. The production
 * alias and the app's own vault are never touched. What cannot be driven from a test is the
 * `BiometricPrompt` itself and a real [KeyPermanentlyInvalidatedException] (that needs the
 * device's screen lock removed); both are covered by the live check on a device or emulator.
 */
@RunWith(AndroidJUnit4::class)
class VaultUnopenableInstrumentedTest {

    private val scratch = ScratchVault("unopenable")

    @After
    fun tearDown() = scratch.tearDown()

    private fun onMain(block: () -> Unit) = scratch.onMain(block)

    // --- 1. The line between "never" and "try again" ------------------------------------------------

    @Test
    fun afterAnAuthenticatedUnwrap_onlyAFailedTagIsPermanent() {
        assertEquals(VaultUnopenable.KEY_MISMATCH, UnlockFailures.afterAuthenticatedUnwrap(AEADBadTagException("tag mismatch")))

        // The platform saying the prompt's authentication didn't reach the key, a Keystore
        // hiccup, or anything unforeseen: not a statement about the key. Try again.
        assertNull(UnlockFailures.afterAuthenticatedUnwrap(IllegalBlockSizeException("Key user not authenticated")))
        assertNull(UnlockFailures.afterAuthenticatedUnwrap(UserNotAuthenticatedException()))
        assertNull(UnlockFailures.afterAuthenticatedUnwrap(SecurityException("BiometricPrompt error 10: cancelled")))
        assertNull(UnlockFailures.afterAuthenticatedUnwrap(IOException("keystore unavailable")))
        assertNull(UnlockFailures.afterAuthenticatedUnwrap(IllegalStateException("anything else")))
    }

    @Test
    fun ofTheCoresVerdicts_onlyAFailedDecryptionIsPermanent() {
        assertEquals(VaultUnopenable.KEY_MISMATCH, UnlockFailures.afterOpeningWith(FfiVaultException.Tampered()))

        assertNull("an I/O error may pass", UnlockFailures.afterOpeningWith(FfiVaultException.Io("x")))
        assertNull(
            "a vault from a newer version can still be opened by updating — never offer to erase it",
            UnlockFailures.afterOpeningWith(FfiVaultException.UnsupportedVersion(99u)),
        )
        assertNull(UnlockFailures.afterOpeningWith(FfiVaultException.Malformed("x")))
        assertNull(UnlockFailures.afterOpeningWith(FfiVaultException.UnsupportedFormat("x")))
        assertNull(UnlockFailures.afterOpeningWith(FfiVaultException.UnsupportedCipher("x")))
        assertNull(UnlockFailures.afterOpeningWith(FfiVaultException.InvalidKeyLength(31u)))
    }

    @Test
    fun theCoreReallyAnswersAWrongKeyWithTampered() {
        // The premise of the test above, checked against the real core through JNI: a vault
        // file sealed under one key, opened with another.
        scratch.writeVaultFile()
        val someOtherKey = ByteArray(32) { 0x5A }

        assertThrows(FfiVaultException.Tampered::class.java) {
            VaultRepository(scratch.vaultFile).open(someOtherKey)
        }
    }

    @Test
    fun aKeystoreKeyThatDidNotWrapTheBlob_reallyFailsWithABadTag() {
        // What the old unlock path manufactured when the alias was missing: a new key under the
        // same alias, then an unwrap of the old blob with it. Real Keystore, real AES/GCM.
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        val iv = android.util.Base64.decode(scratch.wrapPrefs().getString("iv", null), android.util.Base64.NO_WRAP)
        val ciphertext = android.util.Base64.decode(scratch.wrapPrefs().getString("ciphertext", null), android.util.Base64.NO_WRAP)

        val replacementKey = scratch.plantKeystoreKey() // same alias: replaces the key that wrapped it
        val failure = assertThrows(Exception::class.java) {
            VaultKeyWrapping.unwrap(scratch.decryptCipher(replacementKey, iv), VaultKeyWrapping.WrappedVaultKey(iv, ciphertext))
        }

        assertTrue("expected a GCM tag failure, got ${failure.javaClass.name}", failure is AEADBadTagException)
        assertEquals(VaultUnopenable.KEY_MISMATCH, UnlockFailures.afterAuthenticatedUnwrap(failure))
    }

    @Test
    fun theSameKey_unwrapsWhatItWrapped() {
        // The other half of that premise: with the right key the scratch setup is a working one.
        val key = scratch.plantKeystoreKey()
        scratch.plantWrappedKeyUnder(key)
        val iv = android.util.Base64.decode(scratch.wrapPrefs().getString("iv", null), android.util.Base64.NO_WRAP)
        val ciphertext = android.util.Base64.decode(scratch.wrapPrefs().getString("ciphertext", null), android.util.Base64.NO_WRAP)

        val unwrapped = VaultKeyWrapping.unwrap(scratch.decryptCipher(key, iv), VaultKeyWrapping.WrappedVaultKey(iv, ciphertext))

        assertTrue(unwrapped.contentEquals(scratch.vaultKey))
    }

    // --- 2. Nothing is created on the way to an unlock; the state is noticed without a prompt -------

    @Test
    fun diagnosingAVaultWhoseKeyIsMissing_reportsIt_andCreatesNoKey() {
        scratch.plantWrappedKey()
        scratch.writeVaultFile()
        assertFalse(scratch.hasKeystoreKey())

        assertEquals(
            DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_MISSING),
            scratch.keyManager().readFacts().assessment,
        )

        assertFalse(
            "looking must not make a key — a new key under the old alias is how the dead end used to be hidden",
            scratch.hasKeystoreKey(),
        )
    }

    @Test
    fun theKeyStoresOwnCheck_createsNothing_either() {
        val keyStore = scratch.keyStore()

        assertEquals(KeystoreKeyState.ABSENT, keyStore.readVaultKey(ByteArray(12)))
        assertFalse(scratch.hasKeystoreKey())

        scratch.plantKeystoreKey()
        assertEquals("an intact key shows no fault", KeystoreKeyState.USABLE, scratch.keyStore().readVaultKey(ByteArray(12) { 3 }))
    }

    @Test
    fun aVaultFile_withNoWrappedKey_isUnopenable_whateverTheKeystoreHolds() {
        scratch.writeVaultFile()
        scratch.plantKeystoreKey()

        assertEquals(
            DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_MISSING),
            scratch.keyManager().readFacts().assessment,
        )
    }

    @Test
    fun anIntactSetup_andAFirstRun_bothDiagnoseClean() {
        assertEquals("first run: nothing on the phone", DeviceVaultAssessment.FirstRun, scratch.keyManager().readFacts().assessment)

        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        assertEquals(DeviceVaultAssessment.Openable, scratch.keyManager().readFacts().assessment)
    }

    @Test
    fun aNewViewModel_overAVaultWithNoKey_knowsAtOnce_withoutAnyPrompt() {
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKey()
        scratch.writeVaultFile()

        val viewModel = scratch.newViewModel()

        assertTrue(viewModel.isLocked)
        assertEquals(
            "the Lock screen's first frame must already be the explanation, not a prompt nobody can satisfy",
            VaultUnopenable.KEY_MISSING,
            viewModel.vaultUnopenable,
        )
    }

    @Test
    fun theStateIsReChecked_whenAskedAgain_becauseItCanChangeWhileTheAppIsAway() {
        // The app was fine when it went to the background; the screen lock was then removed,
        // and the platform took the key with it.
        val viewModel = scratch.returningUserViewModel()
        assertNull(viewModel.vaultUnopenable)

        java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(scratch.vaultKeyAlias)

        var found: VaultUnopenable? = null
        onMain { found = viewModel.diagnoseVault() }
        assertEquals(VaultUnopenable.KEY_MISSING, found)
        assertEquals(VaultUnopenable.KEY_MISSING, viewModel.vaultUnopenable)
    }

    @Test
    fun aKeyTheCoreRejects_afterAuthentication_isRecordedAsPermanent() {
        // The user authenticated, a key was unwrapped — and it does not open this vault file.
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        val keyThatDoesNotOpenIt = ByteArray(32) { 0x11 }

        var thrown: Throwable? = null
        onMain { thrown = runCatching { viewModel.openAfterAuthentication(keyThatDoesNotOpenIt) }.exceptionOrNull() }

        assertTrue(thrown is VaultUnopenableException)
        assertEquals(VaultUnopenable.KEY_MISMATCH, (thrown as VaultUnopenableException).reason)
        assertEquals(VaultUnopenable.KEY_MISMATCH, viewModel.vaultUnopenable)
        assertTrue(viewModel.isLocked)
    }

    @Test
    fun aMismatchProvedByAnUnlock_isNotForgotten_byALookThatCannotSeeIt() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        onMain { runCatching { viewModel.openAfterAuthentication(ByteArray(32) { 0x11 }) } }
        assertEquals(VaultUnopenable.KEY_MISMATCH, viewModel.vaultUnopenable)

        // The Lock screen diagnoses before every prompt. All the pieces are present, so there
        // is nothing to see — but forgetting what the unlock proved would only send the user
        // round the same prompt to the same result.
        onMain { viewModel.diagnoseVault() }

        assertEquals(VaultUnopenable.KEY_MISMATCH, viewModel.vaultUnopenable)
    }

    @Test
    fun aSuccessfulOpen_clearsNothingItShouldNot_andLeavesNoFault() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()

        onMain { viewModel.openAfterAuthentication(scratch.vaultKey) }

        assertFalse(viewModel.isLocked)
        assertNull(viewModel.vaultUnopenable)
    }

    // --- 3. Erase and start over -----------------------------------------------------------------

    private fun unopenableViewModel(): AppViewModel {
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKey()
        scratch.writeVaultFile()
        scratch.plantDetectionKey()
        File(scratch.vaultFile.path + ".tmp").writeBytes(byteArrayOf(1, 2, 3)) // an interrupted save's leftover
        return scratch.newViewModel()
    }

    @Test
    fun erasing_removesEveryTraceOfTheVault_andReturnsToAFirstRun() {
        val viewModel = unopenableViewModel()
        onMain {
            viewModel.settingsRepository.setLastExportTimestamp(1_700_000_000L)
            viewModel.settingsRepository.setLastImportChangeTimestamp(1_700_000_250L)
            viewModel.settingsRepository.setLastBannerDismissedTimestamp(1_700_000_500L)
        }
        val sessionBefore = viewModel.uiSession

        var erased: AppViewModel.EraseOutcome? = null
        onMain { erased = viewModel.eraseUnopenableVault() }

        assertEquals(AppViewModel.EraseOutcome.ERASED, erased)
        assertFalse("the vault file", scratch.vaultFile.exists())
        assertFalse("the core's temporary file beside it", File(scratch.vaultFile.path + ".tmp").exists())
        assertFalse("the wrapped key", scratch.keyManager().hasWrappedKey())
        assertFalse("the wrapped key's file itself, not just its contents", scratch.wrapPrefsFile.exists())
        assertFalse("the Keystore key", scratch.hasKeystoreKey())
        assertFalse("the enrolment detector's key", scratch.hasDetectionKey())
        assertFalse("the detector's pending state", scratch.keyStore().isEnrollmentChangePending())
        assertFalse("the onboarding flag", scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false))
        assertNull("when the erased vault was last backed up", scratch.settings().lastExportTimestamp)
        assertNull("when an import last changed the erased vault", scratch.settings().lastImportChangeTimestamp)
        assertNull(scratch.settings().lastBannerDismissedTimestamp)

        assertFalse("nothing on the phone, so nothing to lock: onboarding", viewModel.isLocked)
        assertFalse(viewModel.isOnboardingComplete())
        assertEquals(LockState.EntryScreen.ONBOARDING, viewModel.entryScreen)
        assertNull(viewModel.vaultUnopenable)
        assertNotEquals("the onboarding that follows is a new UI session", sessionBefore.id, viewModel.uiSession.id)
        assertEquals(DeviceVaultAssessment.FirstRun, scratch.keyManager().readFacts().assessment)
    }

    @Test
    fun erasing_keepsTheUsersSettings() {
        val viewModel = unopenableViewModel()
        onMain {
            viewModel.settingsRepository.setAutoLockTiming(AutoLockTiming.FIVE_MINUTES)
            viewModel.settingsRepository.setAppearanceMode(AppearanceMode.DARK)
            viewModel.settingsRepository.setClipboardClearSeconds(30)
            viewModel.eraseUnopenableVault()
        }

        val settings = scratch.settings()
        assertEquals(AutoLockTiming.FIVE_MINUTES, settings.autoLockTiming)
        assertEquals(AppearanceMode.DARK, settings.appearanceMode)
        assertEquals(30, settings.clipboardClearSeconds)
    }

    @Test
    fun erasing_isRefused_forAVaultThatCanStillBeOpened() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        assertNull(viewModel.vaultUnopenable)

        var erased: AppViewModel.EraseOutcome? = null
        onMain { erased = viewModel.eraseUnopenableVault() }

        assertEquals(
            "there is no path that erases a vault an authentication could still open",
            AppViewModel.EraseOutcome.NOT_CONFIRMED,
            erased,
        )
        assertTrue(scratch.vaultFile.exists())
        assertTrue(scratch.keyManager().hasWrappedKey())
        assertTrue(scratch.hasKeystoreKey())
        assertTrue(viewModel.isLocked)

        // And the vault is in fact still there to be opened.
        onMain { viewModel.openAfterAuthentication(scratch.vaultKey) }
        assertFalse(viewModel.isLocked)
    }

    @Test
    fun erasing_isRefused_whileTheVaultIsOpen() {
        val open = scratch.returningUserViewModel()
        var erased: AppViewModel.EraseOutcome? = null
        onMain {
            open.openVault(scratch.vaultKey)
            erased = open.eraseUnopenableVault()
        }
        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erased)
        assertTrue(open.vaultRepository.isOpen())
    }

    @Test
    fun erasing_isRefused_onAFirstRun_whereThereIsNothingToErase() {
        val firstRun = scratch.newViewModel()
        var erased: AppViewModel.EraseOutcome? = null
        onMain { erased = firstRun.eraseUnopenableVault() }
        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erased)
    }

    // --- 3b. The order of the erase, and what an interruption leaves -------------------------------

    @Test
    fun anEraseThatCannotRemoveTheVaultFile_leavesAnUnopenableVault_andCanBeRunAgain() {
        // Every other step done, the vault file still there: the state a crash just before the
        // last step leaves. It must read as "a vault that cannot be opened" — never as an empty
        // phone, and never as a vault that opens.
        val viewModel = unopenableViewModel()
        onMain { viewModel.settingsRepository.setLastExportTimestamp(1_700_000_000L) }
        assertTrue(scratch.vaultDir.setWritable(false)) // nothing in it can be deleted now

        var outcome: AppViewModel.EraseOutcome? = null
        try {
            onMain { outcome = viewModel.eraseUnopenableVault() }
        } finally {
            scratch.vaultDir.setWritable(true)
        }

        assertEquals(AppViewModel.EraseOutcome.INCOMPLETE, outcome)
        assertTrue("the vault file could not be removed", scratch.vaultFile.exists())
        // ...and everything ordered before it already was:
        assertFalse("the wrapped key went first", scratch.wrapPrefsFile.exists())
        assertFalse(scratch.hasKeystoreKey())
        assertFalse(scratch.hasDetectionKey())
        assertNull("the old vault's backup date went before the vault file", scratch.settings().lastExportTimestamp)
        assertFalse(scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false))

        // What is left is still locked, still unopenable — in this process and in a new one.
        assertTrue(viewModel.isLocked)
        assertEquals(VaultUnopenable.KEY_MISSING, viewModel.vaultUnopenable)
        val afterRestart = scratch.newViewModel()
        assertTrue(afterRestart.isLocked)
        assertEquals(VaultUnopenable.KEY_MISSING, afterRestart.vaultUnopenable)

        // And the erase, run again, finishes.
        onMain { outcome = afterRestart.eraseUnopenableVault() }
        assertEquals(AppViewModel.EraseOutcome.ERASED, outcome)
        assertFalse(scratch.vaultFile.exists())
        assertFalse(afterRestart.isLocked)
    }

    @Test
    fun anEraseThatCannotRemoveTheWrappedKey_removesNothingElse() {
        // The wrapped key goes first, and if it will not go the erase stops there: with the
        // vault file still in place, the phone still reads as what it was. (Removing the vault
        // file first would leave, on an interruption, a key with nothing to open — and for a
        // vault whose key merely did not fit, an empty vault that opens.)
        val viewModel = unopenableViewModel()
        onMain { viewModel.settingsRepository.setLastExportTimestamp(1_700_000_000L) }
        val preferencesDir = scratch.wrapPrefsFile.parentFile!!
        assertTrue(preferencesDir.setWritable(false)) // nothing in it can be deleted now

        var outcome: AppViewModel.EraseOutcome? = null
        try {
            onMain { outcome = viewModel.eraseUnopenableVault() }
        } finally {
            preferencesDir.setWritable(true)
        }

        assertEquals(AppViewModel.EraseOutcome.INCOMPLETE, outcome)
        assertTrue("the wrapped key could not be removed", scratch.keyManager().hasWrappedKey())
        assertTrue("so the vault file was not touched", scratch.vaultFile.exists())
        assertTrue("nor the detector key", scratch.hasDetectionKey())
        assertEquals("nor the record of its backup", 1_700_000_000L, scratch.settings().lastExportTimestamp)
        assertTrue(scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false))
        assertTrue(viewModel.isLocked)
        assertEquals(VaultUnopenable.KEY_MISSING, viewModel.vaultUnopenable)
    }

    @Test
    fun everyStateAnInterruptedEraseCanLeave_isStillUnopenable_orACleanFirstRun() {
        // The order: wrapped key, Keystore keys, the records about the vault, the vault file.
        // Each prefix of it, as the next launch would find it.
        fun freshUnopenable() {
            scratch.setOnboardingFlag(true)
            scratch.plantWrappedKey()
            scratch.writeVaultFile()
            scratch.plantKeystoreKey()
            scratch.settings().setLastExportTimestamp(1_700_000_000L)
        }
        val keyStoreApi = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        // After step 1: no wrapped key.
        freshUnopenable()
        assertTrue(scratch.keyManager().deleteWrappedKey())
        assertEquals(DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_MISSING), scratch.keyManager().readFacts().assessment)

        // After step 2: no Keystore key either.
        keyStoreApi.deleteEntry(scratch.vaultKeyAlias)
        assertEquals(DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_MISSING), scratch.keyManager().readFacts().assessment)

        // After step 3: the records are gone too. Still a vault file with no key: locked, and
        // the erase is offered again — the cleared flag does not send this to onboarding.
        scratch.settings().clearBackupHistory()
        scratch.setOnboardingFlag(false)
        val beforeLastStep = scratch.newViewModel()
        assertTrue(beforeLastStep.isLocked)
        assertEquals(VaultUnopenable.KEY_MISSING, beforeLastStep.vaultUnopenable)

        // After step 4: nothing. A first run, with nothing of the old vault's left to mislead.
        assertTrue(VaultRepository(scratch.vaultFile).deleteVaultFile())
        val afterLastStep = scratch.newViewModel()
        assertFalse(afterLastStep.isLocked)
        assertEquals(LockState.EntryScreen.ONBOARDING, afterLastStep.entryScreen)
        assertNull(scratch.settings().lastExportTimestamp)
    }

    @Test
    fun recordsOfAVaultThatIsNoLongerThere_areForgotten_whenTheDeviceReadsAsAFirstRun() {
        // Whatever left them — an erase from a build that removed the vault file first, say:
        // "onboarding complete" and a backup date, on a phone with positively no vault.
        scratch.setOnboardingFlag(true)
        scratch.settings().setLastExportTimestamp(1_700_000_000L)

        val viewModel = scratch.newViewModel()

        assertFalse(viewModel.isLocked)
        assertFalse("a new vault's onboarding must not skip its backup step", viewModel.isOnboardingComplete())
        assertNull("a new, empty vault must not show the old one's backup date", scratch.settings().lastExportTimestamp)
    }

    @Test
    fun theRecordOfAnImport_isForgottenWithTheVaultItWasAbout_evenWhenItIsTheOnlyRecordLeft() {
        // A vault that was only ever imported into and never exported, and is no longer there:
        // "an import changed the vault at T" is about that vault. Left behind, it would make a
        // new, empty vault's reminder speak of a change nobody made to it.
        scratch.setOnboardingFlag(true)
        scratch.settings().setLastImportChangeTimestamp(1_700_000_000L)

        scratch.newViewModel()

        assertNull(scratch.settings().lastImportChangeTimestamp)
        assertFalse(scratch.settings().hasBackupHistory)
    }

    @Test
    fun afterAnErase_aNewVaultCanBeSetUp_andItIsNotMistakenForTheOldOne() {
        val viewModel = unopenableViewModel()
        onMain { viewModel.eraseUnopenableVault() }

        // Onboarding's app-lock step, minus the prompt: a new key, a new wrapped key, a new vault.
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        onMain { viewModel.openVault(scratch.vaultKey) }

        assertFalse(viewModel.isLocked)
        assertNull(viewModel.vaultUnopenable)
        assertEquals(
            "the erase put onboarding back to the start; its last step is still ahead",
            LockState.EntryScreen.ONBOARDING_BACKUP_STEP,
            viewModel.entryScreen,
        )
        assertEquals(0, viewModel.vaultRepository.requireHandle().listEntries().size)
    }

    // --- What the user is told ---------------------------------------------------------------------

    @Test
    fun theScreenSaysWhatHappened_andTheConfirmationNamesWhatIsLostAndWhatIsNot() {
        assertEquals("This vault can't be opened on this phone", UnopenableVaultCopy.TITLE)
        // The two ordinary ways it happens.
        assertTrue(UnopenableVaultCopy.WHAT_HAPPENED.contains("screen lock is removed and set up again"))
        assertTrue(UnopenableVaultCopy.WHAT_HAPPENED.contains("copied or restored to a phone it wasn't created on"))
        assertTrue(UnopenableVaultCopy.WHAT_NOW.contains("can't be recovered from this phone"))
        assertTrue(UnopenableVaultCopy.WHAT_NOW.contains("exported a backup file"))

        assertEquals("Erase and start over", UnopenableVaultCopy.ERASE_ACTION)
        assertEquals("Erase this vault?", UnopenableVaultCopy.CONFIRM_TITLE)
        assertTrue("what is lost", UnopenableVaultCopy.CONFIRM_BODY.contains("every account stored in Ferrum on this phone"))
        assertTrue(UnopenableVaultCopy.CONFIRM_BODY.contains("can't be undone"))
        assertTrue("what is not", UnopenableVaultCopy.CONFIRM_BODY.contains("A backup file you exported is not touched"))
    }

    @Test
    fun aKeyThatDoesNotFit_isNotDescribedAsAKeyThatIsGone() {
        // The key is there and the user unlocked with it; and a damaged vault file gives the
        // very same result. "It is no longer there" would be untrue.
        for (reason in listOf(VaultUnopenable.KEY_MISSING, VaultUnopenable.KEY_INVALIDATED)) {
            assertEquals(UnopenableVaultCopy.WHAT_HAPPENED, UnopenableVaultCopy.whatHappened(reason))
            assertEquals(UnopenableVaultCopy.WHAT_NOW, UnopenableVaultCopy.whatNow(reason))
        }
        val mismatch = UnopenableVaultCopy.whatHappened(VaultUnopenable.KEY_MISMATCH)
        assertEquals(
            "You unlocked, but the key on this phone no longer opens this vault, or the vault file " +
                "is damaged. Ferrum can't tell which from here, and trying again won't change it.",
            mismatch,
        )
        assertFalse(mismatch.contains("no longer there"))
        assertFalse(mismatch.contains("screen lock is removed"))
        assertFalse(UnopenableVaultCopy.whatNow(VaultUnopenable.KEY_MISMATCH).contains("bring that key back"))
        assertTrue(UnopenableVaultCopy.whatNow(VaultUnopenable.KEY_MISMATCH).contains("exported a backup file"))

        assertEquals("Check again", UnopenableVaultCopy.CHECK_AGAIN_ACTION)
    }
}
