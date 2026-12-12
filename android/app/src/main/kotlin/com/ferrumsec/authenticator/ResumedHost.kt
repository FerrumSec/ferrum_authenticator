package com.ferrumsec.authenticator

import android.os.Handler
import android.os.Looper
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Suspends until this lifecycle — the Activity a system prompt is about to be shown from — is
 * `RESUMED`, and returns at once if it already is. Call it on the main thread, as the last
 * thing before asking for the prompt.
 *
 * ## Why a prompt has to wait for this
 *
 * `BiometricPrompt.authenticate` asked of an Activity that is not in front does not fail: it
 * does nothing. For a stopped Activity that is the library's own code (androidx.biometric
 * 1.1.0, `authenticateInternal`: once `FragmentManager.isStateSaved()` it logs "Unable to start
 * authentication. Called after onSaveInstanceState()." and returns). No prompt appears, and no
 * success, error or cancel callback ever comes — so the coroutine waiting for one never ends,
 * the Lock screen's "busy" flag is never cleared, and every control on it stays disabled until
 * the Activity is re-created or the app force-stopped. That was found twice:
 *
 * - on a real Samsung, where the Lock screen's first, automatic attempt ran as soon as the
 *   screen composed — which, on the way back from the background, can be before `ON_RESUME`;
 * - in review (2026-12-11), on the path where an unlock first waits for the last session's save
 *   to land (`VaultRepository.awaitPreviousSessionEnded`, "Finishing a save from before Ferrum
 *   locked…"): the user leaves the app during that wait, the wait ends, and the prompt was then
 *   asked for from a stopped Activity.
 *
 * `AppViewModel.unlockVault` therefore waits here immediately before it asks for the vault key,
 * after everything else it may have to wait for — so the rule holds for every caller and every
 * wait, including ones added later, rather than at each place that happens to remember it.
 *
 * ## The loop
 *
 * `ON_RESUME` is the news that the lifecycle was resumed, not a promise that it still is when
 * this coroutine next runs (it is resumed by a dispatch). So the state is read again each time,
 * and if the Activity has been paused in the meantime the wait starts over.
 *
 * A plain `LifecycleEventObserver`, not `lifecycle-runtime-ktx`'s `withResumed`: that artifact
 * is not a dependency of this module, and this is all of it that is needed.
 */
internal suspend fun Lifecycle.awaitResumed() {
    while (!currentState.isAtLeast(Lifecycle.State.RESUMED)) {
        suspendCancellableCoroutine { continuation ->
            val observer = object : LifecycleEventObserver {
                override fun onStateChanged(source: LifecycleOwner, event: Lifecycle.Event) {
                    if (event == Lifecycle.Event.ON_RESUME) {
                        removeObserver(this)
                        continuation.resume(Unit)
                    }
                }
            }
            addObserver(observer)
            // Whoever stops waiting — the screen went away — leaves nothing behind. Observers
            // may only be touched on the main thread; a cancellation can come from any.
            continuation.invokeOnCancellation {
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    removeObserver(observer)
                } else {
                    Handler(Looper.getMainLooper()).post { removeObserver(observer) }
                }
            }
        }
    }
}
