package com.ferrumsec.authenticator

import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import androidx.test.ext.junit.runners.AndroidJUnit4

/**
 * [TickerLoop] is the loop `CodeListScreen`'s per-second countdown ticker runs inside a
 * `LaunchedEffect`. These tests cover the user-reported "countdown freezes permanently, no
 * crash" bug's underlying mechanics directly (short real delays, not Compose itself — see
 * `CodeListScreen`'s own comment on why its `LaunchedEffect` is now keyed on the vault's
 * open/closed state rather than a fixed `Unit`):
 *
 * 1. the loop itself ticks monotonically and keeps going on its own, indefinitely, until its
 *    coroutine is actually cancelled (never silently stops on its own);
 * 2. once cancelled, it really does stop — no further ticks arrive, ever; and
 * 3. a fresh call always starts a fresh, independent count from `0`,
 *
 * which together are exactly what `CodeListScreen` relies on when it restarts this loop (a new
 * `LaunchedEffect` key on every vault-open/closed transition) to self-heal regardless of
 * whatever left a previous instance stuck.
 */
@RunWith(AndroidJUnit4::class)
class TickerLoopInstrumentedTest {

    private val intervalMillis = 20L

    @Test
    fun run_ticksMonotonically_untilItsOwnCoroutineIsCancelled() = runBlocking {
        val ticks = CopyOnWriteArrayList<Long>()
        val job = launch(Dispatchers.Default) {
            TickerLoop.run(intervalMillis = intervalMillis) { ticks.add(it) }
        }

        // Let several intervals elapse — the first tick is synchronous (before any delay), so
        // waiting a bit over 5 intervals should collect at least 5 ticks.
        kotlinx.coroutines.delay(intervalMillis * 6)
        job.cancelAndJoin()

        assertTrue("expected at least 5 ticks after ~6 intervals, got ${ticks.size}", ticks.size >= 5)
        assertEquals("ticks must be in order starting at 0", (0L until ticks.size.toLong()).toList(), ticks)
    }

    @Test
    fun run_stopsForGoodOnceCancelled_noTicksArriveAfterward() = runBlocking {
        val ticks = CopyOnWriteArrayList<Long>()
        val job = launch(Dispatchers.Default) {
            TickerLoop.run(intervalMillis = intervalMillis) { ticks.add(it) }
        }

        kotlinx.coroutines.delay(intervalMillis * 3)
        job.cancelAndJoin()
        val countRightAfterCancel = ticks.size

        // If cancellation didn't really stop it (the exact "coroutine still alive but nothing
        // listens" shape of bug this loop must not have), more ticks would show up here.
        kotlinx.coroutines.delay(intervalMillis * 5)
        assertEquals(
            "no further ticks must ever arrive once the loop's coroutine is cancelled",
            countRightAfterCancel,
            ticks.size,
        )
    }

    @Test
    fun run_aFreshCall_alwaysStartsOverAtZero_independentOfAnyPriorRun() = runBlocking {
        val firstRunTicks = CopyOnWriteArrayList<Long>()
        val firstJob = launch(Dispatchers.Default) {
            TickerLoop.run(intervalMillis = intervalMillis) { firstRunTicks.add(it) }
        }
        kotlinx.coroutines.delay(intervalMillis * 4)
        firstJob.cancelAndJoin()
        assertTrue(firstRunTicks.isNotEmpty())

        // Simulates `CodeListScreen`'s restart-key change (a lock/unlock cycle): a brand-new
        // call, as if nothing before it ever ran.
        val secondRunTicks = CopyOnWriteArrayList<Long>()
        val secondJob = launch(Dispatchers.Default) {
            TickerLoop.run(intervalMillis = intervalMillis) { secondRunTicks.add(it) }
        }
        kotlinx.coroutines.delay(intervalMillis * 4)
        secondJob.cancelAndJoin()

        assertEquals(
            "a fresh run must start its own counter at 0, not continue from a prior run's count",
            0L,
            secondRunTicks.first(),
        )
    }

    /** Sanity check that nothing about [CoroutineScope]/[kotlinx.coroutines.delay] usage above is misread. */
    @Test
    fun run_firstTickIsSynchronous_beforeAnyDelayElapses() = runBlocking {
        val ticks = CopyOnWriteArrayList<Long>()
        val job = launch(Dispatchers.Default) {
            TickerLoop.run(intervalMillis = intervalMillis) { ticks.add(it) }
        }
        // No delay at all here — the loop's very first `onTick(0)` call happens before its first
        // `delay`, so this should already be non-empty almost immediately.
        kotlinx.coroutines.delay(5L)
        job.cancelAndJoin()
        assertTrue("the first tick (0) must fire before any delay elapses", ticks.isNotEmpty())
        assertEquals(0L, ticks.first())
    }
}
