package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tests [AutoLockPolicy] (FR-LK-2's timing decision) with an injected fake clock — no live
 * multi-minute wait, per this sprint's testing standing rule — including the one exception to
 * auto-lock, the round trip through one of the app's own document pickers, and its two-minute
 * bound.
 */
@RunWith(AndroidJUnit4::class)
class AutoLockPolicyInstrumentedTest {

    @Test
    fun immediately_locksRightAwayOnBackground_withoutWaitingForForeground() {
        val policy = AutoLockPolicy(now = { 0L })
        assertTrue(
            "AutoLockTiming.IMMEDIATELY must report 'lock now' the instant the app backgrounds",
            policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun oneMinute_doesNotLockOnForeground_ifLessThanAMinuteElapsed() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        assertFalse(
            "a non-immediate timing must not report 'lock now' on backgrounding itself",
            policy.onBackground(AutoLockTiming.ONE_MINUTE),
        )

        clock = 30_000L // 30s later — still under the 1-minute idle window
        assertFalse(
            "returning before the idle window elapsed must not trigger a lock",
            policy.onForeground(AutoLockTiming.ONE_MINUTE),
        )
    }

    @Test
    fun oneMinute_locksOnForeground_onceTheIdleWindowElapsed() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.onBackground(AutoLockTiming.ONE_MINUTE)
        clock = 61_000L // 61s later — past the 1-minute idle window
        assertTrue(
            "returning after the idle window elapsed must trigger a lock",
            policy.onForeground(AutoLockTiming.ONE_MINUTE),
        )
    }

    @Test
    fun fiveMinutes_exactBoundary_countsAsElapsed() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.onBackground(AutoLockTiming.FIVE_MINUTES)
        clock = AutoLockTiming.FIVE_MINUTES.millis // exactly the boundary
        assertTrue(
            "an elapsed time exactly equal to the configured window must count as 'elapsed' (>=)",
            policy.onForeground(AutoLockTiming.FIVE_MINUTES),
        )
    }

    @Test
    fun onForeground_withoutAPriorOnBackground_neverLocks() {
        val policy = AutoLockPolicy(now = { 999_999L })
        assertFalse(
            "a foreground event with nothing recorded (e.g. fresh process) must not spuriously lock",
            policy.onForeground(AutoLockTiming.ONE_MINUTE),
        )
    }

    @Test
    fun onForeground_consumesTheRecordedTimestamp_soARepeatCallDoesNotReLock() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.onBackground(AutoLockTiming.ONE_MINUTE)
        clock = 120_000L
        assertTrue(policy.onForeground(AutoLockTiming.ONE_MINUTE))

        // A second, unrelated foreground call (e.g. another ON_START without a matching ON_STOP)
        // must not re-fire using the same, now-consumed timestamp.
        assertFalse(
            "onForeground must clear its recorded timestamp after reporting once",
            policy.onForeground(AutoLockTiming.ONE_MINUTE),
        )
    }

    @Test
    fun switchingToImmediately_doesNotLeaveAStaleTimestampBehind() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        // Background under a 5-minute policy (records a timestamp)...
        policy.onBackground(AutoLockTiming.FIVE_MINUTES)
        // ...then a later background under IMMEDIATELY (e.g. the user changed the Settings row in
        // between) must not leave that earlier timestamp around to spuriously fire later.
        clock = 10_000L
        assertTrue(policy.onBackground(AutoLockTiming.IMMEDIATELY))

        clock = 20_000L
        assertFalse(
            "an IMMEDIATELY background must not leave a stale timestamp for a later onForeground",
            policy.onForeground(AutoLockTiming.FIVE_MINUTES),
        )
    }

    // --- Clock ------------------------------------------------------------------------------

    @Test
    fun aClockThatRunsBackwards_countsAsExpired_notAsNoTimePassed() {
        // The default clock (SystemClock.elapsedRealtime) is monotonic, so this cannot happen in
        // production — which is the point of using it rather than the wall clock, where setting
        // the device time back an hour made an expired idle window look fresh. The policy still
        // refuses to read "negative time away" as "no time away".
        var clock = 500_000L
        val policy = AutoLockPolicy(now = { clock })

        policy.onBackground(AutoLockTiming.FIVE_MINUTES)
        clock = 100_000L
        assertTrue(
            "a negative elapsed time must lock, never be treated as inside the idle window",
            policy.onForeground(AutoLockTiming.FIVE_MINUTES),
        )
    }

    @Test
    fun defaultClock_measuresRealElapsedTime_withoutAnInjectedOne() {
        // Smoke test of the production default (no clock passed): a round trip of a few
        // milliseconds is inside a one-minute window, and is not "negative".
        val policy = AutoLockPolicy()
        assertFalse(policy.onBackground(AutoLockTiming.ONE_MINUTE))
        assertFalse(policy.onForeground(AutoLockTiming.ONE_MINUTE))
    }

    // --- The app's own pickers ----------------------------------------------------------------

    @Test
    fun ownPicker_underImmediately_doesNotLockOnTheWayOut_norOnAPromptReturn() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        assertFalse(
            "opening one of the app's own pickers must not lock, even under 'Immediately' — " +
                "this is the import/export-killing bug",
            policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )

        clock = 40_000L // 40 s choosing a file
        assertFalse(
            "returning from the app's own picker inside the grace period must not lock",
            policy.onForeground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun ownPicker_awayForTheWholeGrace_locksOnReturn() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        policy.onBackground(AutoLockTiming.IMMEDIATELY)

        clock = AutoLockPolicy.OWN_PICKER_GRACE_MILLIS // exactly the bound
        assertTrue(
            "a picker left open for the full grace period must end in a locked vault (>=)",
            policy.onForeground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun ownPicker_justUnderTheGrace_doesNotLock_justOverDoes() {
        var clock = 0L
        val under = AutoLockPolicy(now = { clock })
        under.beginOwnPickerRoundTrip()
        under.onBackground(AutoLockTiming.IMMEDIATELY)
        clock = AutoLockPolicy.OWN_PICKER_GRACE_MILLIS - 1
        assertFalse(under.onForeground(AutoLockTiming.IMMEDIATELY))

        clock = 0L
        val over = AutoLockPolicy(now = { clock })
        over.beginOwnPickerRoundTrip()
        over.onBackground(AutoLockTiming.IMMEDIATELY)
        clock = AutoLockPolicy.OWN_PICKER_GRACE_MILLIS + 1
        assertTrue(over.onForeground(AutoLockTiming.IMMEDIATELY))
    }

    @Test
    fun ownPicker_graceIsTwoMinutes() {
        // Pinned on purpose: this number is the whole bound on "the vault stays open behind a
        // picker", so changing it should be a decision, not a side effect. (It was five minutes;
        // the owner's decision of 2026-12-11 made it two.)
        assertEquals(120_000L, AutoLockPolicy.OWN_PICKER_GRACE_MILLIS)
    }

    @Test
    fun ownPicker_coversOneRoundTripOnly_theNextBackgroundLocksAgain() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        policy.onBackground(AutoLockTiming.IMMEDIATELY)
        clock = 10_000L
        policy.onForeground(AutoLockTiming.IMMEDIATELY)
        policy.endOwnPickerRoundTrip() // the picker's result callback

        clock = 20_000L
        assertTrue(
            "the suspension must not outlive the picker round trip it was started for",
            policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun ownPicker_isClearedByTheNextForeground_evenIfNoResultEverArrives() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        assertTrue(policy.isOwnPickerRoundTripPending)
        policy.onBackground(AutoLockTiming.IMMEDIATELY)
        clock = 5_000L
        policy.onForeground(AutoLockTiming.IMMEDIATELY)
        // No endOwnPickerRoundTrip(): e.g. the screen that launched the picker is gone.

        assertFalse(
            "coming back to the foreground must end the round trip on its own",
            policy.isOwnPickerRoundTripPending,
        )
        clock = 6_000L
        assertTrue(
            "with no result callback, the next ordinary background must still lock",
            policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun ownPicker_endedWithoutEverLeavingTheApp_leavesNothingBehind() {
        // The picker was cancelled before this app was ever stopped (or its launch failed): the
        // result callback ends the round trip, and the next real background is an ordinary one.
        val policy = AutoLockPolicy(now = { 0L })

        policy.beginOwnPickerRoundTrip()
        policy.endOwnPickerRoundTrip()

        assertFalse(policy.isOwnPickerRoundTripPending)
        assertTrue(policy.onBackground(AutoLockTiming.IMMEDIATELY))
    }

    @Test
    fun ownPicker_resultArrivingBeforeTheForegroundEvent_stillGetsTheGrace() {
        // Ordering robustness: whichever of "result callback" and "process ON_START" the
        // platform delivers first, the trip that was *started* for a picker is judged as one.
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        policy.onBackground(AutoLockTiming.IMMEDIATELY)
        clock = 30_000L
        policy.endOwnPickerRoundTrip()
        assertFalse(policy.onForeground(AutoLockTiming.IMMEDIATELY))
    }

    @Test
    fun ownPicker_underAOneMinuteSetting_isAlsoHeldForTheGrace_notTheOneMinute() {
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        assertFalse(policy.onBackground(AutoLockTiming.ONE_MINUTE))
        clock = 90_000L // a minute and a half in the picker: past the 1-minute setting, inside the grace
        assertFalse(
            "a file import must be able to finish under the 1-minute setting too",
            policy.onForeground(AutoLockTiming.ONE_MINUTE),
        )
    }

    @Test
    fun ownPicker_underAFiveMinuteSetting_keepsTheUsersOwnLongerWindow() {
        // The grace is a floor for picker trips, not a ceiling: someone who chose five minutes
        // must not find the app locked after two just because the trip was to a file picker.
        var clock = 0L
        val insideTheirWindow = AutoLockPolicy(now = { clock })
        insideTheirWindow.beginOwnPickerRoundTrip()
        assertFalse(insideTheirWindow.onBackground(AutoLockTiming.FIVE_MINUTES))
        clock = 180_000L // three minutes: past the two-minute grace, inside their five
        assertFalse(insideTheirWindow.onForeground(AutoLockTiming.FIVE_MINUTES))

        clock = 0L
        val pastTheirWindow = AutoLockPolicy(now = { clock })
        pastTheirWindow.beginOwnPickerRoundTrip()
        pastTheirWindow.onBackground(AutoLockTiming.FIVE_MINUTES)
        clock = AutoLockTiming.FIVE_MINUTES.millis
        assertTrue(pastTheirWindow.onForeground(AutoLockTiming.FIVE_MINUTES))
    }

    @Test
    fun ownPicker_aClockThatRunsBackwards_stillLocks() {
        var clock = 500_000L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        policy.onBackground(AutoLockTiming.IMMEDIATELY)
        clock = 100_000L
        assertTrue(policy.onForeground(AutoLockTiming.IMMEDIATELY))
    }

    @Test
    fun withoutAnOwnPicker_immediatelyStillLocksOnBackground_afterAnEarlierPickerTrip() {
        // Regression guard for the default path: nothing about the picker exception changes
        // what "Immediately" means for an ordinary trip to the background.
        var clock = 0L
        val policy = AutoLockPolicy(now = { clock })

        policy.beginOwnPickerRoundTrip()
        policy.onBackground(AutoLockTiming.IMMEDIATELY)
        clock = 1_000L
        policy.onForeground(AutoLockTiming.IMMEDIATELY)
        policy.endOwnPickerRoundTrip()

        assertTrue(policy.onBackground(AutoLockTiming.IMMEDIATELY))
        clock = 2_000L
        assertFalse(
            "an ordinary 'Immediately' background records nothing for the foreground to re-lock on",
            policy.onForeground(AutoLockTiming.IMMEDIATELY),
        )
    }
}
