package com.ferrumsec.authenticator.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.SaveableStateRegistry
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import com.ferrumsec.authenticator.UiSession

/**
 * The saved-state half of "an unlocked session is its own host": everything the unlocked UI
 * saves (the navigation back stack, each destination's scroll position, ...) goes into the
 * Activity's saved instance state as **one** value stamped with the [UiSession.id] that saved
 * it, and comes back out only for that same id.
 *
 * Same id means the same `AppViewModel` and no lock in between — a rotation, a theme or
 * font-scale change. Any other id is a later session (the app was locked and unlocked again) or
 * another process altogether (the system killed the app and is restoring its task), and for
 * those the saved state is discarded whole: the new session starts on the code list instead of
 * resurrecting wherever the old one happened to be. Plain data in, plain data out, so the rule
 * can be tested without a UI.
 */
internal object SessionSavedState {
    private const val KEY_SESSION_ID = "session"
    private const val KEY_VALUES = "values"

    /** What [sessionId]'s UI saved, in a shape the Activity's saved-state `Bundle` can carry. */
    fun wrap(sessionId: String, values: Map<String, List<Any?>>): HashMap<String, Any?> =
        hashMapOf(KEY_SESSION_ID to sessionId, KEY_VALUES to HashMap(values))

    /** The values [saved] holds if [sessionId] is the session that saved them; otherwise `null`. */
    @Suppress("UNCHECKED_CAST")
    fun valuesFor(saved: Any?, sessionId: String): Map<String, List<Any?>>? {
        val wrapped = saved as? Map<*, *> ?: return null
        if (wrapped[KEY_SESSION_ID] != sessionId) return null
        return wrapped[KEY_VALUES] as? Map<String, List<Any?>>
    }
}

/**
 * Hosts the unlocked UI ([content] — the navigation host and every screen under it) as a scope
 * of its own, [session], rather than as part of the Activity. `FerrumApp` composes this *instead
 * of* the Lock screen, never alongside it, so three things the navigation host would otherwise
 * borrow from the Activity are supplied here and end with the session:
 *
 * - **Saved state** — a private [SaveableStateRegistry], saved and restored through
 *   [SessionSavedState], so nothing saved by another session or another process is restored.
 * - **Lifecycle** — an owner that follows the Activity's while this is composed and is
 *   *destroyed* when it leaves. To the navigation controller that is its host being destroyed,
 *   the same thing that happens when an Activity finishes: every back-stack entry is torn down
 *   (which, among other things, releases the camera if the scanner was open) and nothing of the
 *   old controller stays registered on the Activity. Without this, each lock would strand a
 *   navigation controller observing the Activity with its top destination still "resumed".
 * - **ViewModels** — [session]'s own store, so destinations' ViewModels live exactly as long as
 *   the session: across rotations, not across a lock.
 *
 * When the session ends the Lock screen takes this composable's place in the same frame, with
 * no transition: nothing unlocked is left composed underneath it (I8).
 */
@Composable
internal fun UnlockedSessionHost(session: UiSession, content: @Composable () -> Unit) {
    // Belt and braces: the Lock screen is always composed between two sessions, which already
    // discards this subtree — but if a new session ever arrived without that, `key` still would.
    key(session.id) {
        val parentRegistry = LocalSaveableStateRegistry.current
        val parentLifecycle = LocalLifecycleOwner.current.lifecycle

        val registry = remember(parentRegistry) {
            SaveableStateRegistry(
                restoredValues = SessionSavedState.valuesFor(
                    saved = parentRegistry?.consumeRestored(SAVED_STATE_KEY),
                    sessionId = session.id,
                ),
                canBeSaved = { value -> parentRegistry?.canBeSaved(value) ?: true },
            )
        }
        DisposableEffect(parentRegistry, registry) {
            val entry = parentRegistry?.registerProvider(SAVED_STATE_KEY) {
                SessionSavedState.wrap(session.id, registry.performSave())
            }
            onDispose { entry?.unregister() }
        }

        // Declared before [content] so that it starts following the Activity before the
        // navigation host attaches to it, and — effects being disposed in reverse order — is
        // destroyed only after the navigation host's own effects have been disposed.
        val lifecycleOwner = remember { SessionLifecycleOwner() }
        DisposableEffect(parentLifecycle, lifecycleOwner) {
            lifecycleOwner.follow(parentLifecycle)
            onDispose { lifecycleOwner.end() }
        }

        CompositionLocalProvider(
            LocalSaveableStateRegistry provides registry,
            LocalLifecycleOwner provides lifecycleOwner,
            LocalViewModelStoreOwner provides session,
            content = content,
        )
    }
}

private const val SAVED_STATE_KEY = "ferrum:unlocked-session"

/** Mirrors a parent lifecycle until [end], then is destroyed for good. Main thread only. */
private class SessionLifecycleOwner : LifecycleOwner {
    private val registry = LifecycleRegistry(this)
    private var parent: Lifecycle? = null
    private val follower = LifecycleEventObserver { _, event -> registry.handleLifecycleEvent(event) }

    override val lifecycle: Lifecycle get() = registry

    fun follow(parentLifecycle: Lifecycle) {
        parent?.removeObserver(follower)
        parent = parentLifecycle
        // Adding an observer replays the parent's history up to its current state.
        parentLifecycle.addObserver(follower)
    }

    fun end() {
        parent?.removeObserver(follower)
        parent = null
        // A lifecycle that was never created has no "destroyed" to move to (and nothing observed
        // it); one the parent already destroyed is already there.
        if (registry.currentState.isAtLeast(Lifecycle.State.CREATED)) {
            registry.currentState = Lifecycle.State.DESTROYED
        }
    }
}
