package com.ferrumsec.authenticator

import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import java.util.UUID

/**
 * I8 ("locked means nothing is visible") as one rule, with no state of its own.
 *
 * The app is locked exactly when onboarding has been completed and the vault is not open. That is
 * a *derivation*, not a flag that something has to remember to set: a brand-new process, or an
 * Activity re-created from saved state with a brand-new [AppViewModel], has a closed vault and is
 * therefore locked from its first frame, whatever screen the previous process was showing when
 * it died. (The bug this replaces: a `var isLocked = false` that only [AppViewModel.lockVault]
 * ever set, under a navigation back stack the system restored — so a force-stopped app reopened
 * on an "unlocked" code list with no vault behind it.)
 *
 * Before onboarding completes there is nothing to lock away — no vault has been unlocked through
 * the Lock screen yet, and the onboarding steps show no code or secret — so the app is not
 * locked then, vault open or not. The same rule covers the awkward middle: the vault is opened
 * in step 2, and if the app is backgrounded on step 3 (auto-lock closes it) the user is still on
 * an onboarding step when they return; finishing that step flips "onboarding complete" to true
 * with the vault closed, which is "locked" — the Lock screen, not a code list with nothing in it.
 */
object LockState {
    fun isLocked(onboardingComplete: Boolean, vaultOpen: Boolean): Boolean =
        onboardingComplete && !vaultOpen

    /**
     * Whether a held `otpauth://` link may be acted on now (FR-AC-7): only in the unlocked app
     * proper — never over the Lock screen, and never in the middle of onboarding, where there is
     * no code list for the Confirm-entry screen to return to.
     */
    fun canOpenDeepLink(onboardingComplete: Boolean, vaultOpen: Boolean): Boolean =
        onboardingComplete && vaultOpen
}

/**
 * One unlocked stretch of UI: everything the navigation host needs a *host* for — an identity
 * for its saved state and a place for its destinations' ViewModels — scoped to "since the Lock
 * screen was last passed" rather than to the Activity.
 *
 * [AppViewModel] replaces its session every time the vault is unlocked from the locked state, so:
 * - UI state saved under one session's [id] (the back stack, scroll positions) is only ever
 *   restored into that same session — i.e. across a rotation or theme change — and never into the
 *   session after a re-lock, nor into a new process, whose `AppViewModel` has a different [id];
 * - the destinations' ViewModels survive configuration changes (this object lives in the
 *   Activity-retained `AppViewModel`) but not the session: [close] clears them, and
 *   `AppViewModel.lockVault` calls it the moment a lock ends the session — not later, at the
 *   next unlock.
 *
 * [id] is random, not a counter: the first session of a new process must not collide with the
 * first session of the process whose saved state it was handed.
 */
class UiSession internal constructor() : ViewModelStoreOwner {
    val id: String = UUID.randomUUID().toString()

    override val viewModelStore: ViewModelStore = ViewModelStore()

    internal fun close() {
        viewModelStore.clear()
    }
}
