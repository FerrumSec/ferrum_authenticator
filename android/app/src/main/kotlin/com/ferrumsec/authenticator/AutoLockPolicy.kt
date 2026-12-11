package com.ferrumsec.authenticator

import android.os.SystemClock

/** FR-LK-2's three choices, default [IMMEDIATELY]. [millis] is the idle window before auto-lock. */
enum class AutoLockTiming(val millis: Long, val label: String) {
    IMMEDIATELY(0L, "Immediately"),
    ONE_MINUTE(60_000L, "1 minute"),
    FIVE_MINUTES(300_000L, "5 minutes"),
}

/**
 * The pure timing decision behind FR-LK-2 ("auto-lock on leaving the app or after a chosen idle
 * time"), deliberately independent of Android's `Lifecycle`/`ProcessLifecycleOwner` types so it
 * can be unit-tested with an injected clock instead of a live multi-minute wait (see
 * `AutoLockPolicyInstrumentedTest`). [AppViewModel] is the only caller in production: it forwards
 * `ProcessLifecycleOwner`'s `onStop`/`onStart` events here and locks the vault when told to.
 *
 * This does **not** run a live timer while the app is backgrounded — Android can freeze or kill a
 * backgrounded process at any time, so a running `Handler`/coroutine delay is not a reliable way
 * to enforce an idle timeout. Instead, the moment the app goes to background is recorded; the
 * elapsed time is checked once, when the app actually comes back to the foreground. A process
 * that dies in between needs nothing from this class: the vault handle dies with it, and
 * [AppViewModel.isLocked] is derived from "is the vault open", so the new process starts locked.
 *
 * ## The clock
 *
 * [now] must be monotonic. The default is [SystemClock.elapsedRealtime] — milliseconds since
 * boot, counting deep sleep — and not the wall clock, which the user (or anyone holding the
 * unlocked phone) can set backwards to make an expired idle window look fresh again. A negative
 * elapsed time cannot happen with a monotonic clock; if one is ever observed it is treated as
 * "expired", never as "no time has passed".
 *
 * ## The app's own pickers
 *
 * The system document picker is another app's full-screen activity, so opening one to import or
 * export a file looks exactly like the user leaving: without an exception, the default
 * "Immediately" setting locks the vault under the picker and the import or export that opened it
 * can never complete. [beginOwnPickerRoundTrip] marks the *next* trip to the background as one of
 * those: it does not lock on the way out, and on the way back it locks only if the app was away
 * for [OWN_PICKER_GRACE_MILLIS] or longer (two minutes) — so walking away from an open picker
 * still ends with a locked vault. A user who chose a longer idle window than that keeps their
 * own: a picker trip is never locked *sooner* than an ordinary trip to the background would be. The mark covers one round trip: [endOwnPickerRoundTrip] clears it when the
 * picker's result arrives, and [onForeground] clears it regardless, in case no result ever does.
 *
 * Nothing but a picker this app launched itself may use this (see `ui/OwnPickerLauncher.kt`, the
 * only caller) — it is not a general "don't lock right now" switch.
 *
 * Not thread-safe: every call is expected on the main thread, which is where
 * `ProcessLifecycleOwner` and the activity-result callbacks both run.
 */
class AutoLockPolicy(private val now: () -> Long = SystemClock::elapsedRealtime) {

    private var backgroundedAtMillis: Long? = null

    /** Set by [beginOwnPickerRoundTrip]; decides how the next [onBackground] is treated. */
    private var ownPickerRoundTripPending = false

    /** Whether the background trip currently in progress was started for one of our own pickers. */
    private var backgroundedForOwnPicker = false

    /** `true` between [beginOwnPickerRoundTrip] and whichever of the two clearing events comes first. */
    val isOwnPickerRoundTripPending: Boolean get() = ownPickerRoundTripPending

    /** Call immediately before launching one of the app's own system pickers. */
    fun beginOwnPickerRoundTrip() {
        ownPickerRoundTripPending = true
    }

    /** Call when that picker's result callback runs (or its launch failed outright). */
    fun endOwnPickerRoundTrip() {
        ownPickerRoundTripPending = false
    }

    /**
     * Call when the whole app goes to the background (`ON_STOP` on the process lifecycle).
     * Returns `true` if the vault should be locked right now — [AutoLockTiming.IMMEDIATELY], and
     * not on the way to one of the app's own pickers. Otherwise records the moment for
     * [onForeground] to measure from and returns `false`.
     */
    fun onBackground(timing: AutoLockTiming): Boolean {
        if (ownPickerRoundTripPending) {
            backgroundedForOwnPicker = true
            backgroundedAtMillis = now()
            return false
        }
        backgroundedForOwnPicker = false
        return if (timing == AutoLockTiming.IMMEDIATELY) {
            backgroundedAtMillis = null
            true
        } else {
            backgroundedAtMillis = now()
            false
        }
    }

    /**
     * Call when the app returns to the foreground (`ON_START` on the process lifecycle). Returns
     * `true` if the idle window elapsed since the matching [onBackground] call — [timing]'s own
     * window normally; for a trip to one of the app's own pickers, [OWN_PICKER_GRACE_MILLIS] or
     * [timing]'s window, whichever is longer — meaning the caller should lock now, before the
     * user sees anything (I8). Always
     * clears the recorded moment and the own-picker mark, so neither can carry over into a later,
     * unrelated trip to the background.
     */
    fun onForeground(timing: AutoLockTiming): Boolean {
        val wasForOwnPicker = backgroundedForOwnPicker
        backgroundedForOwnPicker = false
        ownPickerRoundTripPending = false

        val backgroundedAt = backgroundedAtMillis ?: return false
        backgroundedAtMillis = null

        val elapsed = now() - backgroundedAt
        if (elapsed < 0) return true
        val window = if (wasForOwnPicker) maxOf(timing.millis, OWN_PICKER_GRACE_MILLIS) else timing.millis
        return elapsed >= window
    }

    companion object {
        /**
         * How long the app may sit behind one of its own pickers before returning counts as an
         * expired idle window. Long enough to find a file; short enough that a phone put down
         * with a picker open is locked when it is picked up again.
         */
        const val OWN_PICKER_GRACE_MILLIS = 2 * 60_000L
    }
}
