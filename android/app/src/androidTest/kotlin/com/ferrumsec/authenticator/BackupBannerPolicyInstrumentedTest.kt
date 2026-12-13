package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [BackupBannerPolicy] (FR-EX-2's dismiss-and-reappear-after-30-days timing), tested with an
 * injected fake clock — no live 30-day wait, per this sprint's testing standing rule, same pattern
 * as `AutoLockPolicyInstrumentedTest`.
 */
@RunWith(AndroidJUnit4::class)
class BackupBannerPolicyInstrumentedTest {

    @Test
    fun nothingChangedSinceLastExport_neverShows_regardlessOfDismissal() {
        val policy = BackupBannerPolicy(now = { 0L })
        assertFalse(policy.shouldShow(hasChangedSinceLastExport = false, lastDismissedAtUnixSeconds = null))
        assertFalse(policy.shouldShow(hasChangedSinceLastExport = false, lastDismissedAtUnixSeconds = 0L))
    }

    @Test
    fun changedSinceLastExport_andNeverDismissed_shows() {
        val policy = BackupBannerPolicy(now = { 1_000L })
        assertTrue(policy.shouldShow(hasChangedSinceLastExport = true, lastDismissedAtUnixSeconds = null))
    }

    @Test
    fun changedSinceLastExport_dismissedJustNow_isSuppressed() {
        var clock = 0L
        val policy = BackupBannerPolicy(now = { clock })

        // Dismissed right now.
        val dismissedAt = clock
        clock += 60 // a minute later, well under 30 days
        assertFalse(
            "a just-dismissed banner must stay hidden",
            policy.shouldShow(hasChangedSinceLastExport = true, lastDismissedAtUnixSeconds = dismissedAt),
        )
    }

    @Test
    fun changedSinceLastExport_dismissedJustUnder30DaysAgo_staysSuppressed() {
        var clock = 0L
        val policy = BackupBannerPolicy(now = { clock })
        val dismissedAt = clock
        clock = BackupBannerPolicy.THIRTY_DAYS_SECONDS - 1
        assertFalse(
            policy.shouldShow(hasChangedSinceLastExport = true, lastDismissedAtUnixSeconds = dismissedAt),
        )
    }

    @Test
    fun changedSinceLastExport_dismissedExactly30DaysAgo_reappears() {
        var clock = 0L
        val policy = BackupBannerPolicy(now = { clock })
        val dismissedAt = clock
        clock = BackupBannerPolicy.THIRTY_DAYS_SECONDS
        assertTrue(
            "exactly the 30-day boundary must count as 'reappear' (>=)",
            policy.shouldShow(hasChangedSinceLastExport = true, lastDismissedAtUnixSeconds = dismissedAt),
        )
    }

    @Test
    fun changedSinceLastExport_dismissedWellOver30DaysAgo_reappears() {
        var clock = 0L
        val policy = BackupBannerPolicy(now = { clock })
        val dismissedAt = clock
        clock = BackupBannerPolicy.THIRTY_DAYS_SECONDS * 3
        assertTrue(
            policy.shouldShow(hasChangedSinceLastExport = true, lastDismissedAtUnixSeconds = dismissedAt),
        )
    }

    // ---- "Has the vault changed since the last export?" — the core's answer, or an import's ----------
    //
    // Owner's decision of 2026-12-13: the app remembers when an import last changed the vault,
    // because an account an import adds from a Ferrum backup keeps the file's dates and the
    // core does not count it.

    private fun changed(coreSaysChanged: Boolean, importAt: Long?, exportAt: Long?) =
        BackupBannerPolicy.changedSinceLastExport(coreSaysChanged, lastImportChangeAt = importAt, lastExportAt = exportAt)

    @Test
    fun theCoresYes_isAYes_whateverTheImportRecordSays() {
        assertTrue(changed(true, importAt = null, exportAt = null))
        assertTrue(changed(true, importAt = null, exportAt = 1_000L))
        assertTrue(changed(true, importAt = 500L, exportAt = 1_000L))
        // Both true of the same import — another app's file is dated at its import — is one
        // yes, not two: there is nothing to count twice.
        assertTrue(changed(true, importAt = 2_000L, exportAt = 1_000L))
    }

    @Test
    fun anImportAfterTheLastExport_makesTheReminderSpeak_whenTheCoreSeesNoChange() {
        // The case the record exists for: accounts restored from an old backup.
        assertTrue(changed(false, importAt = 2_000L, exportAt = 1_000L))
        // ...and on a phone that has never exported at all.
        assertTrue(changed(false, importAt = 2_000L, exportAt = null))
    }

    @Test
    fun aLaterExport_quietsIt_byBeingLater_withNothingCleared() {
        val importAt = 2_000L
        assertTrue(changed(false, importAt, exportAt = 1_000L))
        // The export after the import. The import's record is still there, and no longer says
        // anything.
        assertFalse(changed(false, importAt, exportAt = 2_500L))
        // In the same second: the comparison is the core's own, `>`, so the same second is not
        // "after" — exactly as an account edited in the second of an export does not count.
        assertFalse(changed(false, importAt, exportAt = 2_000L))
    }

    @Test
    fun noImportRecord_andNoChangeTheCoreSees_isNoReminder() {
        assertFalse(changed(false, importAt = null, exportAt = null))
        assertFalse(changed(false, importAt = null, exportAt = 1_000L))
    }

    @Test
    fun aClockThatWasSetBack_isTreatedAsTheCoresOwnDatesAre_theImportDoesNotCount() {
        // What "last export at" already does about it, which is nothing: a change dated before
        // the last export is not seen, whoever reports it. Exported at 5,000; the clock goes
        // back; an import is recorded at 3,000.
        assertFalse(changed(false, importAt = 3_000L, exportAt = 5_000L))
    }

    @Test
    fun theAnswer_feedsTheSameDismissAndReturnTiming_asTheCoresAlone() {
        var clock = 10_000L
        val policy = BackupBannerPolicy(now = { clock })
        val importOnly = changed(false, importAt = 2_000L, exportAt = 1_000L)

        assertTrue(policy.shouldShow(importOnly, lastDismissedAtUnixSeconds = null))
        assertFalse("dismissed a minute ago", policy.shouldShow(importOnly, lastDismissedAtUnixSeconds = clock - 60))
        clock += BackupBannerPolicy.THIRTY_DAYS_SECONDS
        assertTrue("and back after 30 days", policy.shouldShow(importOnly, lastDismissedAtUnixSeconds = 10_000L - 60))
    }
}
