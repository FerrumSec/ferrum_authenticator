package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tests [AutoLockPolicy] (FR-LK-2's timing decision) with an injected fake clock — no live
 * multi-minute wait, per this sprint's testing standing rule. [AutoLockPolicy] has no Android
 * dependency at all, so these could be plain JUnit, but they live alongside the rest of this
 * sprint's instrumented suite for consistency.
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
}
