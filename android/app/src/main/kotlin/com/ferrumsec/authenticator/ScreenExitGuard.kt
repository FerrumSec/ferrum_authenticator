package com.ferrumsec.authenticator

/**
 * Whether a screen's own "nothing left here, leave" [androidx.compose.runtime.LaunchedEffect]
 * should call its own `onBack()`/`popBackStack()` right now, or defer entirely to `FerrumApp`'s
 * own `LaunchedEffect(viewModel.isLocked)`.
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
 * `FerrumApp`'s own `LaunchedEffect(viewModel.isLocked)` is *already* calling
 * `navController.navigate(Routes.LOCK) { popUpTo(0) { inclusive = true } }` on that very same
 * frame — a second, independent back-stack mutation (this screen's own `onBack()`) landing
 * alongside it races `NavHostController`'s internal back-stack bookkeeping and corrupts it into a
 * blank, unresponsive screen (not a crash — nothing throws). Gating each of those three local
 * "leave" decisions on the vault still being open avoids the race: once it's closed,
 * `FerrumApp`'s effect already owns navigating this screen away, so doing nothing here is
 * correct, not a missed case — and if the vault is still open, the vanished state really is this
 * screen's own business (its entry was deleted/merged away, or the user's auth attempt was really
 * denied) and popping is exactly right.
 */
object ScreenExitGuard {
    fun shouldPopBackForVanishedState(vaultStillOpen: Boolean): Boolean = vaultStillOpen
}
