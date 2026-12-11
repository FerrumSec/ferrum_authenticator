package com.ferrumsec.authenticator

/**
 * Whether a screen's own "nothing left here, leave" [androidx.compose.runtime.LaunchedEffect]
 * should call its own `onBack()`/`popBackStack()` right now, or do nothing because the app has
 * just locked and the whole unlocked UI is about to be replaced by the Lock screen.
 *
 * Several screens each have exactly one `LaunchedEffect(Unit) { onBack() }` for "the thing I was
 * showing just vanished, so there's nothing safe to render — leave": `EntryDetailScreen` when its
 * specific entry resolves to null, `ExportScreen`/`PlaintextExportScreen` when their re-
 * authentication gate reports failure/cancellation. All three conditions can also become true at
 * exactly the moment the whole app auto-locks (`AppViewModel.lockVault`, FR-LK-2's "immediately"
 * default): the vault closing makes `EntryDetailScreen`'s entry lookup resolve to null, and a
 * `BiometricPrompt` showing on top of an about-to-background activity is cancelled by the system
 * right as `onStop` locks the vault, which reports [SensitiveActionAuth.authenticate] failure on
 * the Export screens.
 *
 * In that case leaving is not this screen's business. A closed vault means the app is locked
 * (`LockState`), and `FerrumApp` shows the Lock screen *instead of* the navigation host these
 * screens live in — the host, its back stack and this screen are all discarded together, and the
 * next session starts from the code list. When the Lock screen was still a navigation
 * destination, a local `onBack()` here raced the app-level "navigate to Lock, clearing the back
 * stack" on the same frame, and the two back-stack mutations together left a blank, unresponsive
 * screen (not a crash — nothing throws). That navigation no longer exists, but the rule it
 * taught does: only pop when the vault is still open, because only then is the vanished state
 * really this screen's own (its entry was deleted/merged away, or the user's auth attempt was
 * really denied).
 */
object ScreenExitGuard {
    fun shouldPopBackForVanishedState(vaultStillOpen: Boolean): Boolean = vaultStillOpen
}
