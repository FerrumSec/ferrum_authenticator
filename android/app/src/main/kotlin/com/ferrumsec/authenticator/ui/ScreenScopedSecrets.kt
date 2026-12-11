package com.ferrumsec.authenticator.ui

import com.ferrumsec.authenticator.AppViewModel

/**
 * Seed-bearing state that outlives a single composable belongs to a screen, and goes when that
 * screen does — not only when the vault next locks.
 *
 * Two things in [AppViewModel] are of that kind:
 * - the pending draft (it carries the new account's secret) belongs to Confirm entry. Save and
 *   Cancel already dropped it; leaving by the system's back did not, so the secret of an account
 *   the user had decided not to add stayed in memory until the next lock;
 * - the last import's outcome (descriptions of what an imported file held) belongs to the
 *   Import screen and the screens reached from it. Nothing dropped it short of a lock.
 *
 * "Dropped" is all that can be done for either: they are Kotlin objects holding `String`s, which
 * cannot be overwritten in place. Dropping the last reference is what makes them collectable.
 *
 * The rule is applied from one place — the navigation controller's destination listener in
 * `FerrumApp`, which is told synchronously, on the main thread, whenever the screen on top
 * changes. [AppViewModel.lockVault] drops both regardless of the screen.
 */
internal object ScreenScopedSecrets {

    private val importFlow = setOf(
        Routes.IMPORT,
        Routes.IMPORT_GOOGLE_AUTH,
        Routes.IMPORT_PLAIN_LIST,
        Routes.IMPORT_OTHER_APPS,
    )

    /** Whether the pending draft may stay while [route] is the screen on top. */
    fun keepsPendingDraft(route: String?): Boolean = route == Routes.CONFIRM_ENTRY

    /** Whether the last import's outcome may stay while [route] is the screen on top. */
    fun keepsImportOutcome(route: String?): Boolean = route in importFlow

    /** [route] is now the screen on top: drop whatever does not belong to it. */
    fun onDestinationShown(route: String?, viewModel: AppViewModel) {
        if (!keepsPendingDraft(route)) viewModel.clearPendingDraft()
        if (!keepsImportOutcome(route)) viewModel.clearImportOutcome()
    }
}
