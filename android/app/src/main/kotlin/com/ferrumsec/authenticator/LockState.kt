package com.ferrumsec.authenticator

import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import java.util.UUID

/**
 * I8 ("locked means nothing is visible") as one rule, with no state of its own.
 *
 * The app is locked exactly when there is a vault on this phone and it is not open. That is a
 * *derivation*, not a flag that something has to remember to set: a brand-new process, or an
 * Activity re-created from saved state with a brand-new [AppViewModel], has a closed vault and is
 * therefore locked from its first frame, whatever screen the previous process was showing when
 * it died. (The bug this replaces: a `var isLocked = false` that only [AppViewModel.lockVault]
 * ever set, under a navigation back stack the system restored — so a force-stopped app reopened
 * on an "unlocked" code list with no vault behind it.)
 *
 * "A vault on this phone" is read off the device — [VaultKeyManager.readFacts], judged by
 * [vaultOnDevice] — and not off the "onboarding complete" preference, which says only which
 * explanations the user has been shown. (The preference decides one thing only: which side a
 * reading that could not be taken falls on.) The two come apart in exactly the cases that
 * matter:
 *
 * - **The flag says done, the device is empty** (the app's preferences reached this phone
 *   without its vault). That is a first run and gets onboarding; the flag alone used to send it
 *   to the Lock screen and then to an empty code list with no word that codes don't transfer.
 * - **The flag says not done, the device has a vault** (onboarding was left after the app-lock
 *   step). That is locked. The Lock screen is the one place that can tell a vault that will open
 *   from one that never will, so everything that has a vault goes through it.
 */
object LockState {
    fun isLocked(vaultOnDevice: Boolean, vaultOpen: Boolean): Boolean =
        vaultOnDevice && !vaultOpen

    /**
     * Whether the Lock screen stands between the user and the app, given what a reading of the
     * device found ([DeviceVaultAssessment]):
     *
     * - a first run — positively nothing here — has nothing to lock;
     * - a vault, openable or not, is behind the Lock screen (which either prompts or explains);
     * - a reading that could not be taken falls back on whether onboarding was ever finished.
     *   If it was, there is a vault somewhere behind the failure, and the Lock screen is where
     *   "try again" lives. If it was not, onboarding shows nothing that needs hiding — and its
     *   setup step refuses to create anything until the device can be read.
     */
    fun vaultOnDevice(assessment: DeviceVaultAssessment, onboardingComplete: Boolean): Boolean = when (assessment) {
        DeviceVaultAssessment.FirstRun -> false
        DeviceVaultAssessment.Openable, is DeviceVaultAssessment.Unopenable -> true
        DeviceVaultAssessment.Undetermined -> onboardingComplete
    }

    /**
     * Why the vault on this phone can never be opened, or `null`: what the device itself shows,
     * or — when every piece is there — a mismatch an authenticated attempt proved against
     * exactly those pieces ([MismatchProof]). Never anything else, and never from a reading
     * that could not be taken.
     */
    fun unopenable(assessment: DeviceVaultAssessment, mismatchProofHolds: Boolean): VaultUnopenable? = when (assessment) {
        is DeviceVaultAssessment.Unopenable -> assessment.reason
        DeviceVaultAssessment.Openable -> if (mismatchProofHolds) VaultUnopenable.KEY_MISMATCH else null
        DeviceVaultAssessment.FirstRun, DeviceVaultAssessment.Undetermined -> null
    }

    /**
     * Whether a held `otpauth://` link may be acted on now (FR-AC-7): only in the unlocked app
     * proper — never over the Lock screen, and never in the middle of onboarding, where there is
     * no code list for the Confirm-entry screen to return to.
     */
    fun canOpenDeepLink(onboardingComplete: Boolean, vaultOpen: Boolean): Boolean =
        onboardingComplete && vaultOpen

    /** Where the unlocked UI starts when it is (re)built — see [entryScreen]. */
    enum class EntryScreen { ONBOARDING, ONBOARDING_BACKUP_STEP, CODE_LIST }

    /**
     * Where a newly built unlocked UI begins. It is only ever built while the app is not locked,
     * so a closed vault here means there is no vault at all: a first run, which gets the whole
     * of onboarding whatever the flag says. With the vault open, the flag decides — and if
     * onboarding was left after its app-lock step (the vault exists, so that step is done), it
     * resumes at the one step still unseen rather than asking for the app lock to be "set up"
     * again straight after the user has unlocked with it.
     */
    fun entryScreen(onboardingComplete: Boolean, vaultOpen: Boolean): EntryScreen = when {
        !vaultOpen -> EntryScreen.ONBOARDING
        onboardingComplete -> EntryScreen.CODE_LIST
        else -> EntryScreen.ONBOARDING_BACKUP_STEP
    }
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
