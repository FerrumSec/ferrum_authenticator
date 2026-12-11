package com.ferrumsec.authenticator

import kotlinx.coroutines.delay

/**
 * The once-a-second loop behind the Code list's per-row countdown (`CodeListScreen`'s
 * `LaunchedEffectOneSecondTicker`), pulled out into a plain `suspend` function so its core
 * behavior — ticks monotonically forever until its own coroutine is cancelled, never throws on
 * its own, and a fresh call always starts a fresh, independent count from `0` — is unit-testable
 * without a full Compose test harness (see `TickerLoopInstrumentedTest`).
 *
 * User-reported bug this exists to guard against: the countdown sometimes freezes permanently
 * (no crash, the rest of the Code list stays responsive) after a background/foreground +
 * re-authentication cycle. `CodeListScreen` now keys its `LaunchedEffect` on the vault's own
 * open/closed state (not a fixed `Unit`) specifically so a lock/unlock cycle is guaranteed to
 * cancel whatever instance of this loop was running and start a brand-new one — this function's
 * own job is only to make sure that "a brand-new one" always actually ticks, which these tests
 * confirm directly.
 */
object TickerLoop {
    suspend fun run(intervalMillis: Long = 1_000L, onTick: (counter: Long) -> Unit): Nothing {
        var counter = 0L
        while (true) {
            onTick(counter)
            counter += 1
            delay(intervalMillis)
        }
    }
}
