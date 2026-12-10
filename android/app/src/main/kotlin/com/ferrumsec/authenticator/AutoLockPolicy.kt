package com.ferrumsec.authenticator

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
 * elapsed time is checked once, when the app actually comes back to the foreground. This is
 * exactly as correct for "lock after N idle minutes" and survives the process being paused or
 * (if the process dies and this object is recreated with a fresh [backgroundedAtMillis] of
 * `null`) defaults to the safer "nothing to compare against, so [onForeground] reports no lock" —
 * which is fine in practice because a process death during background already drops the unlocked
 * `VaultHandle`/wrapped-key session (I2/I5), so there is nothing left unlocked to protect by the
 * time such a process is relaunched anyway.
 */
class AutoLockPolicy(private val now: () -> Long = System::currentTimeMillis) {

    @Volatile
    private var backgroundedAtMillis: Long? = null

    /**
     * Call when the whole app goes to the background (`ON_STOP` on the process lifecycle).
     * Returns `true` if [timing] means "lock right now" ([AutoLockTiming.IMMEDIATELY]); otherwise
     * records the timestamp for [onForeground] to compare against later and returns `false`.
     */
    fun onBackground(timing: AutoLockTiming): Boolean {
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
     * `true` if [timing]'s idle window elapsed since the matching [onBackground] call (meaning the
     * caller should lock now, before the user sees anything — I8). Always clears the recorded
     * timestamp, so a single elapsed check isn't repeated on the next, unrelated foreground event.
     */
    fun onForeground(timing: AutoLockTiming): Boolean {
        val backgroundedAt = backgroundedAtMillis ?: return false
        backgroundedAtMillis = null
        return (now() - backgroundedAt) >= timing.millis
    }
}
