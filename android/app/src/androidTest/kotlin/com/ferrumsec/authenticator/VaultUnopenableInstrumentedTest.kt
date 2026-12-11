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
import org.junit.Assert.assertSame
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
 *    allows an erase;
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
    fun whatCanBeSeenWithoutPrompting_missingPiecesArePermanent_everythingElseIsNot() {
        // Nothing on the phone at all: a first run, not a broken vault.
        assertNull(UnlockFailures.diagnose(vaultFileExists = false, wrappedKeyExists = false, keystoreKeyExists = false))
        assertNull(UnlockFailures.diagnose(vaultFileExists = false, wrappedKeyExists = false, keystoreKeyExists = true))

        // A wrapped key with no Keystore key to unwrap it — with or without a vault file yet.
        assertEquals(
            VaultUnopenable.KEY_MISSING,
            UnlockFailures.diagnose(vaultFileExists = true, wrappedKeyExists = true, keystoreKeyExists = false),
        )
        assertEquals(
            VaultUnopenable.KEY_MISSING,
            UnlockFailures.diagnose(vaultFileExists = false, wrappedKeyExists = true, keystoreKeyExists = false),
        )

        // A vault file with no wrapped key: the vault key is gone whatever the Keystore holds.
        assertEquals(
            VaultUnopenable.KEY_MISSING,
            UnlockFailures.diagnose(vaultFileExists = true, wrappedKeyExists = false, keystoreKeyExists = true),
        )
        assertEquals(
            VaultUnopenable.KEY_MISSING,
            UnlockFailures.diagnose(vaultFileExists = true, wrappedKeyExists = false, keystoreKeyExists = false),
        )

        // All the pieces present: nothing to say without an unlock attempt.
        assertNull(UnlockFailures.diagnose(vaultFileExists = true, wrappedKeyExists = true, keystoreKeyExists = true))
        assertNull(UnlockFailures.diagnose(vaultFileExists = false, wrappedKeyExists = true, keystoreKeyExists = true))
    }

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

    @Test
    fun aPermanentlyInvalidatedKey_isReportedAsThat_andNoOtherFailureIs() {
        val keyStore = scratch.keyStore()

        val (cipher, fault) = keyStore.cipherOrInvalidated { throw KeyPermanentlyInvalidatedException() }
        assertNull(cipher)
        assertEquals(VaultUnopenable.KEY_INVALIDATED, fault)

        // Deliberately not a broad catch: an unrelated Keystore failure must stay an error.
        val unrelated = IllegalStateException("keystore unavailable")
        val thrown = assertThrows(IllegalStateException::class.java) { keyStore.cipherOrInvalidated { throw unrelated } }
        assertSame(unrelated, thrown)
        assertThrows(UserNotAuthenticatedException::class.java) {
            keyStore.cipherOrInvalidated { throw UserNotAuthenticatedException() }
        }
    }

    // --- 2. Nothing is created on the way to an unlock; the state is noticed without a prompt -------

    @Test
    fun diagnosingAVaultWhoseKeyIsMissing_reportsIt_andCreatesNoKey() {
        scratch.plantWrappedKey()
        scratch.writeVaultFile()
        assertFalse(scratch.hasKeystoreKey())

        assertEquals(VaultUnopenable.KEY_MISSING, scratch.keyManager().diagnose())

        assertFalse(
            "looking must not make a key — a new key under the old alias is how the dead end used to be hidden",
            scratch.hasKeystoreKey(),
        )
    }

    @Test
    fun theKeyStoresOwnCheck_createsNothing_either() {
        val keyStore = scratch.keyStore()

        assertEquals(VaultUnopenable.KEY_MISSING, keyStore.vaultKeyFault(ByteArray(12)))
        assertFalse(scratch.hasKeystoreKey())

        scratch.plantKeystoreKey()
        assertNull("an intact key shows no fault", scratch.keyStore().vaultKeyFault(ByteArray(12) { 3 }))
    }

    @Test
    fun aVaultFile_withNoWrappedKey_isUnopenable_whateverTheKeystoreHolds() {
        scratch.writeVaultFile()
        scratch.plantKeystoreKey()

        assertEquals(VaultUnopenable.KEY_MISSING, scratch.keyManager().diagnose())
    }

    @Test
    fun anIntactSetup_andAFirstRun_bothDiagnoseClean() {
        assertNull("first run: nothing on the phone", scratch.keyManager().diagnose())
        assertFalse(scratch.keyManager().hasVaultOnDevice())

        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        assertNull(scratch.keyManager().diagnose())
        assertTrue(scratch.keyManager().hasVaultOnDevice())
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
            viewModel.settingsRepository.setLastBannerDismissedTimestamp(1_700_000_500L)
        }
        val sessionBefore = viewModel.uiSession

        var erased = false
        onMain { erased = viewModel.eraseUnopenableVault() }

        assertTrue(erased)
        assertFalse("the vault file", scratch.vaultFile.exists())
        assertFalse("the core's temporary file beside it", File(scratch.vaultFile.path + ".tmp").exists())
        assertFalse("the wrapped key", scratch.keyManager().hasWrappedKey())
        assertFalse("the Keystore key", scratch.hasKeystoreKey())
        assertFalse("the enrolment detector's key", scratch.hasDetectionKey())
        assertFalse("the detector's pending state", scratch.keyStore().isEnrollmentChangePending())
        assertFalse("the onboarding flag", scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false))
        assertNull("when the erased vault was last backed up", scratch.settings().lastExportTimestamp)
        assertNull(scratch.settings().lastBannerDismissedTimestamp)

        assertFalse("nothing on the phone, so nothing to lock: onboarding", viewModel.isLocked)
        assertFalse(viewModel.isOnboardingComplete())
        assertEquals(LockState.EntryScreen.ONBOARDING, viewModel.entryScreen)
        assertNull(viewModel.vaultUnopenable)
        assertNotEquals("the onboarding that follows is a new UI session", sessionBefore.id, viewModel.uiSession.id)
        assertFalse(scratch.keyManager().hasVaultOnDevice())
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

        var erased = true
        onMain { erased = viewModel.eraseUnopenableVault() }

        assertFalse("there is no path that erases a vault an authentication could still open", erased)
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
        var erased = true
        onMain {
            open.openVault(scratch.vaultKey)
            erased = open.eraseUnopenableVault()
        }
        assertFalse(erased)
        assertTrue(open.vaultRepository.isOpen())
    }

    @Test
    fun erasing_isRefused_onAFirstRun_whereThereIsNothingToErase() {
        val firstRun = scratch.newViewModel()
        var erased = true
        onMain { erased = firstRun.eraseUnopenableVault() }
        assertFalse(erased)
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
}
