package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * What one test leaves behind must never be what the next test finds — however late it is
 * written.
 *
 * On 2026-12-13 a full run of the suite failed once, in
 * `ImportChoicesInstrumentedTest.anImportThatAsks_isRecordedWhenItsAnswerChangesTheVault_…`:
 * "nothing is recorded while the questions are up expected null, but was:<1797167970>". Nothing
 * in that test had recorded anything. The number was the second in which a test two before it
 * (`aGoogleCodeThatAsks_…`) had finished an import through its view model — whose settings, like
 * every setter of `SettingsRepository`, are written with `SharedPreferences.apply()`.
 *
 * `apply()` changes the value in memory at once and writes the file later: the platform holds
 * the write back for about 100 ms. [ScratchVault] used to give every test of a class the same
 * preference file names and "start clean" by deleting those files
 * (`Context.deleteSharedPreferences`). Deleting a file does not cancel a write that is still
 * queued for it — and a queued write that finds no file writes one, with everything the earlier
 * test had set. So: test A records at t; A's clean-up deletes the file; the next test starts and
 * deletes it again; at t + 100 ms the queued write puts A's file back; the next view model made
 * under that name reads it. Whether that happens is a matter of milliseconds, which is why the
 * suite had passed before and failed on a busy machine.
 *
 * The same went for anything else a straggler of an earlier test writes after its test is over —
 * a view model that is still being told of an import, a handle that is still inside a save — as
 * long as it wrote to a name the next test also used.
 *
 * [ScratchVault] now gives each of its instances names of its own (so nothing written under one
 * test's names is ever read by another) and, when it is torn down, makes the platform finish
 * every queued write before it deletes the files (so they are not put back). Each test here
 * does what the failing run did — or the straggler's version of it — with the timing taken out
 * of it: the late write is waited for, every time.
 */
@RunWith(AndroidJUnit4::class)
class ScratchVaultIsolationInstrumentedTest {

    private val made = mutableListOf<ScratchVault>()

    @After
    fun tearDown() {
        made.forEach { it.tearDown() }
    }

    /** As a test class makes one: every test of a class passes the same tag. */
    private fun scratchOfTheNextTest() = ScratchVault("isolation").also { made += it }

    /** Longer than the platform holds an `apply()` back (100 ms), with room for a slow machine. */
    private fun untilQueuedWritesHaveLanded() = Thread.sleep(600)

    private fun draft(account: String) = validateManualEntry(
        otpType = FfiOtpType.TOTP,
        issuer = "Example",
        account = account,
        secretBase32 = "JBSWY3DPEHPK3PXP",
        algorithm = FfiAlgorithm.SHA1,
        digits = 6u,
        periodSecs = 30uL,
        counter = null,
    )

    @Test
    fun whatATestsViewModelRecordedAsItEnded_isNotThereForTheNextTest_whenItsWriteLandsLate() {
        // The run that failed, in order. A test ends with an import recorded by its view model,
        // over an open vault — as there it was. (Over no vault at all the app itself forgets
        // such records, with a synchronous write, and the late one never happens.)
        val earlier = scratchOfTheNextTest()
        earlier.writeVaultFile()
        earlier.setOnboardingFlag(true)
        val viewModel = earlier.newViewModel()
        earlier.onMain {
            viewModel.openVault(earlier.vaultKey.copyOf())
            viewModel.settingsRepository.setLastImportChangeTimestamp(1_797_167_970L)
            viewModel.settingsRepository.setLastExportTimestamp(1_797_167_000L)
            viewModel.settingsRepository.setHideCodesUntilTapped(true)
            // Also written with apply(): onboarding finished, and the enrolment detector's flag.
            viewModel.setOnboardingComplete()
            viewModel.vaultKeyStore.markEnrollmentChangePending()
        }
        // ...is cleaned up at once...
        earlier.tearDown()
        // ...and the next test of the same class starts.
        val next = scratchOfTheNextTest()
        untilQueuedWritesHaveLanded()

        // What the next test reads when it first looks — before any view model of its own
        // could tidy anything away.
        val settings = next.settings()
        assertNull("the earlier test's import record", settings.lastImportChangeTimestamp)
        assertNull("its export date", settings.lastExportTimestamp)
        assertFalse(settings.hasBackupHistory)
        assertFalse("its preferences", settings.hideCodesUntilTapped)
        assertFalse("its onboarding flag", next.appPrefs().contains(AppViewModel.KEY_ONBOARDING_COMPLETE))
        assertFalse("its enrolment detector's state", next.keyStore().isEnrollmentChangePending())
        // And as the failing test read it: through a view model over a vault of its own.
        next.writeVaultFile()
        assertNull(next.newViewModel().settingsRepository.lastImportChangeTimestamp)
    }

    @Test
    fun aStragglerOfAnEarlierTest_thatWritesAfterTheNextOneHasBegun_writesNothingTheNextOneReads() {
        // A view model that outlives its test — an import still on its way back when the test
        // ended — and records it afterwards.
        val earlier = scratchOfTheNextTest()
        earlier.writeVaultFile()
        earlier.setOnboardingFlag(true)
        val straggler = earlier.newViewModel()
        earlier.onMain { straggler.openVault(earlier.vaultKey.copyOf()) }
        earlier.tearDown()
        // The next test has begun: its clean start has been made.
        val next = scratchOfTheNextTest()

        earlier.onMain {
            straggler.settingsRepository.setLastImportChangeTimestamp(1_797_167_970L)
            straggler.setOnboardingComplete()
        }
        untilQueuedWritesHaveLanded()

        // Only now does the next test first look at its settings — the order in which a
        // straggler's write is found, if it can be found at all.
        assertNull(next.settings().lastImportChangeTimestamp)
        assertFalse(next.appPrefs().contains(AppViewModel.KEY_ONBOARDING_COMPLETE))
        next.writeVaultFile()
        assertNull(next.newViewModel().settingsRepository.lastImportChangeTimestamp)
    }

    @Test
    fun aHandleOfAnEarlierTest_thatIsStillSaving_doesNotPutAVaultWhereTheNextTestLooks() {
        val earlier = scratchOfTheNextTest()
        val straggler = VaultHandle(earlier.vaultFile.absolutePath, earlier.vaultKey.copyOf())
        try {
            straggler.addEntry(draft("alice"))
            earlier.tearDown()
            val next = scratchOfTheNextTest()

            // The save that was still on its way. It may fail — its directory is gone — or it
            // may write its file again; either way that is the earlier test's business.
            try {
                straggler.addEntry(draft("bob"))
            } catch (e: FfiVaultException.Io) {
                // nowhere to write
            }

            assertFalse("the next test starts with no vault file", next.vaultFile.exists())
            assertNotEquals(earlier.vaultFile.absolutePath, next.vaultFile.absolutePath)
            // And what the next test then makes is its own: one account, under its own key.
            next.writeVaultFile()
            VaultHandle(next.vaultFile.absolutePath, next.vaultKey.copyOf()).use { ownVault ->
                assertEquals(listOf("alice@example.com"), ownVault.listEntries().map { it.account })
            }
        } finally {
            straggler.close()
        }
    }

    @Test
    fun withinOneTest_theNamesStayTheSame_soThatANewViewModelIsTheSamePhoneRestarted() {
        // What the isolation must not break: within a test, a second view model, a second
        // settings object or a second key manager is "the app started again", and finds what
        // the first one left.
        val scratch = scratchOfTheNextTest()
        scratch.settings().setLastImportChangeTimestamp(1_800_000_000L)
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKey()
        scratch.writeVaultFile()

        assertEquals(1_800_000_000L, scratch.settings().lastImportChangeTimestamp)
        assertTrue(scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false))
        assertTrue(scratch.keyManager().hasWrappedKey())
        assertTrue(scratch.wrapPrefsFile.exists())
        assertTrue(scratch.vaultFile.exists())
        assertEquals(1_800_000_000L, scratch.newViewModel().settingsRepository.lastImportChangeTimestamp)

        // And torn down, nothing of it is left on the device — also not a moment later.
        val files = listOf(scratch.wrapPrefsFile, scratch.vaultFile, scratch.vaultDir)
        scratch.tearDown()
        untilQueuedWritesHaveLanded()
        for (file in files) assertFalse("${file.name} is left behind", file.exists())
        val left = scratch.wrapPrefsFile.parentFile?.list().orEmpty().filter { it.startsWith("ferrum_scratch_isolation") }
        assertEquals("preference files left behind", emptyList<String>(), left)
    }
}
