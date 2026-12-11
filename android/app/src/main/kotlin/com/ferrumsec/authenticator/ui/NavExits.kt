package com.ferrumsec.authenticator.ui

import androidx.navigation.NavBackStackEntry
import androidx.navigation.NavController

/**
 * How a screen leaves: pop **its own** destination, at most once.
 *
 * `navController.popBackStack()` does not mean "close this screen". It means "pop whatever is on
 * top right now" — so a screen that asks to leave twice closes itself and then the screen it was
 * opened from. Two requests are easy to come by, because a destination stays composed, and its
 * effects keep running, for the whole of its exit animation:
 *
 * - Entry detail, after a delete. The delete handler leaves; the screen's one-second ticker then
 *   notices its entry no longer exists and its "nothing left to show" branch leaves again. The
 *   second pop took the code list with it and left an empty navigation host — the owner's
 *   "shows the updated list for a moment, then moves to the clean white screen".
 * - Any back arrow, tapped twice before the first tap's animation has finished.
 *
 * [leave] makes every such exit idempotent by naming the destination that is leaving: it pops
 * only while [entry] is still the current back-stack entry. Once that destination has been
 * popped — or something else has been pushed above it, such as Confirm entry for an
 * `otpauth://` link that arrived meanwhile — a further request finds a different entry on top
 * and does nothing.
 *
 * The check is deliberately the entry's *identity*, not its lifecycle state. A legitimate exit
 * can be requested while the destination is not RESUMED — the delete's own exit runs straight
 * after a `BiometricPrompt`, before the Activity has necessarily been resumed again — and gating
 * on RESUMED would drop it and strand the user on a screen for an account that is gone.
 *
 * Every plain "go back" in `FerrumApp`'s graph goes through this. The exits that name where they
 * are going — `popBackStack(Routes.CODE_LIST, inclusive = false)` — are idempotent already.
 *
 * @return `true` if this call popped [entry]; `false` if there was nothing of its to pop.
 *   (Not `popBackStack()`'s own result, which is also `false` when the entry it popped was the
 *   last one on the stack.)
 */
internal fun NavController.leave(entry: NavBackStackEntry): Boolean {
    if (currentBackStackEntry?.id != entry.id) return false
    popBackStack()
    return true
}
