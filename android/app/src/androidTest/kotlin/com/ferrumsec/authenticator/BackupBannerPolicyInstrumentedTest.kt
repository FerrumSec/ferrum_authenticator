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
}
