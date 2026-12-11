package com.ferrumsec.authenticator

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import uniffi.ferrum_ffi.FfiEntryDraft

/**
 * What a screen is handed so it can open one of the app's own system pickers without the default
 * "Immediately" auto-lock closing the vault underneath it — see [AutoLockPolicy]'s "The app's own
 * pickers". Deliberately two narrow calls rather than access to the policy: the only thing a
 * screen can say is "my picker is opening" and "my picker's result is back". Screens do not call
 * these directly either; `ui/OwnPickerLauncher.kt` pairs them around every launch.
 */
interface OwnPickerAutoLock {
    /**
     * Whether the vault is open right now. A picker is only ever opened on behalf of an open
     * vault, and its result is only ever handed to one — `ui/OwnPickerLauncher.kt` checks this
     * on both sides of the round trip.
     */
    val isVaultOpen: Boolean

    /** Immediately before `launch(...)`. */
    fun pickerLaunching()

    /** When the result callback runs, or the launch itself failed. */
    fun pickerReturned()
}

/**
 * Session-scoped state shared across the app's screens: the unlocked [VaultRepository] (or lack
 * of one), the in-flight [FfiEntryDraft] a Confirm-entry screen needs after a scan or manual entry
 * but before [uniffi.ferrum_ffi.VaultHandle.addEntry] is actually called (FR-AC-5: nothing is
 * written until the user confirms), and (S4) [settingsRepository] plus whole-app auto-lock.
 *
 * Implements [DefaultLifecycleObserver] and registers itself on
 * [ProcessLifecycleOwner]'s lifecycle (not a per-`Activity` callback — a per-Activity `onStop`
 * also fires on ordinary in-app navigation between Compose destinations hosted by the same single
 * `Activity`, which would false-trigger a lock on every screen change; `ProcessLifecycleOwner`
 * only fires `onStop`/`onStart` when the *whole app* leaves/returns to the foreground, per
 * `android-platform-security`'s FR-LK-2 guidance) so auto-lock (FR-LK-2) works regardless of which
 * screen the user was on when they left.
 *
 * The primary constructor takes its collaborators so tests can point a ViewModel at a scratch
 * vault file, a scratch preferences file and a fake clock; the app itself only ever uses the
 * `(Application)` one, which is also the one `by viewModels()` finds.
 */
class AppViewModel internal constructor(
    application: Application,
    val vaultRepository: VaultRepository,
    private val appPrefs: SharedPreferences,
    private val autoLockPolicy: AutoLockPolicy,
) : AndroidViewModel(application), DefaultLifecycleObserver {

    constructor(application: Application) : this(
        application,
        VaultRepository(application),
        application.getSharedPreferences(APP_PREFS_NAME, Context.MODE_PRIVATE),
        AutoLockPolicy(),
    )

    val vaultKeyStore = VaultKeyStore(application)
    val vaultKeyManager = VaultKeyManager(application, vaultKeyStore)
    val settingsRepository = SettingsRepository(application)

    /**
     * The draft a Confirm-entry screen is showing. Holds `secretBase32`, so it is dropped on
     * every lock ([lockVault]) as well as on save/cancel — a typed or scanned seed must not sit
     * in memory behind the Lock screen (I2).
     */
    var pendingDraft by mutableStateOf<FfiEntryDraft?>(null)
        private set

    /** The id of the entry most recently added, so the Code list can highlight it (PRD's "Add by QR" flow). */
    var lastAddedEntryId by mutableStateOf<String?>(null)
        private set

    /**
     * S5: the most recently finished import, for the Import screen's "Last import" result card
     * (`s7`'s design) to render when the user returns to it from any of the three sub-flows.
     * `null` until the first import this session (or ever, if the process was just started).
     */
    var lastImportOutcome by mutableStateOf<ImportOutcome?>(null)
        private set

    fun recordImportOutcome(outcome: ImportOutcome) {
        lastImportOutcome = outcome
    }

    /**
     * S6/FR-AC-7: the raw string from an `otpauth://` link opened from another app, set by
     * [MainActivity] and held here — untouched, unparsed — until [takePendingDeepLink] hands it
     * over. Whatever the app is doing when the link arrives (not running, locked, mid-onboarding),
     * the link waits; it never puts a screen on top of the Lock screen (I8).
     */
    var pendingDeepLinkUri by mutableStateOf<String?>(null)
        private set

    /** A fixed, non-interpolated message for a deep link that didn't parse — never the raw link text (I2). */
    var deepLinkError by mutableStateOf<String?>(null)
        private set

    fun handleDeepLinkUri(uri: String) {
        pendingDeepLinkUri = uri
    }

    /**
     * `true` only in the unlocked app proper — see [LockState.canOpenDeepLink]. Read by
     * `FerrumApp`'s deep-link effect as a key, so the effect re-runs when this turns true.
     */
    val canOpenDeepLink: Boolean
        get() = LockState.canOpenDeepLink(onboardingComplete, vaultRepository.isOpen())

    /**
     * Hands the held link over **once**: returns it and forgets it in the same call, and only
     * while [canOpenDeepLink] — otherwise returns `null` and keeps holding it. The caller parses
     * what it gets through `core/ffi`'s `parseOtpauth` and shows Confirm entry; because the link
     * is already forgotten by then, no later recomposition, rotation or unlock can replay it,
     * whether the user saved the account or cancelled.
     */
    fun takePendingDeepLink(): String? {
        if (!canOpenDeepLink) return null
        val uri = pendingDeepLinkUri ?: return null
        pendingDeepLinkUri = null
        return uri
    }

    fun reportDeepLinkError(message: String) {
        deepLinkError = message
    }

    fun dismissDeepLinkError() {
        deepLinkError = null
    }

    private var onboardingComplete by mutableStateOf(appPrefs.getBoolean(KEY_ONBOARDING_COMPLETE, false))

    /**
     * I8/FR-LK-1/FR-LK-3: `true` whenever nothing unlocked may be visible. Derived, on every
     * read, from the two facts it depends on — see [LockState] — and both are Compose snapshot
     * state, so `FerrumApp` recomposes the moment either changes. There is deliberately no
     * setter and no stored flag: nothing can leave this `false` over a closed vault.
     */
    val isLocked: Boolean
        get() = LockState.isLocked(onboardingComplete, vaultRepository.isOpen())

    /**
     * The current unlocked stretch of UI — see [UiSession]. Replaced each time the Lock screen is
     * passed, so nothing the navigation host saved or retained before a lock (or in a previous
     * process) is carried into what comes after it.
     */
    var uiSession by mutableStateOf(UiSession())
        private set

    /** The only handle screens get on auto-lock: mark one of the app's own pickers as opening/returned. */
    val ownPickerAutoLock: OwnPickerAutoLock = object : OwnPickerAutoLock {
        override val isVaultOpen: Boolean get() = vaultRepository.isOpen()
        override fun pickerLaunching() = autoLockPolicy.beginOwnPickerRoundTrip()
        override fun pickerReturned() = autoLockPolicy.endOwnPickerRoundTrip()
    }

    init {
        ProcessLifecycleOwner.get().lifecycle.addObserver(this)
    }

    // The policy is consulted on every background/foreground pair, open vault or not: it keeps
    // per-trip state (the recorded moment, the own-picker mark) that has to be cleared on the way
    // back in either case. Locking an already-closed vault is a no-op.
    override fun onStop(owner: LifecycleOwner) {
        if (autoLockPolicy.onBackground(settingsRepository.autoLockTiming)) {
            lockVault()
        }
    }

    override fun onStart(owner: LifecycleOwner) {
        if (autoLockPolicy.onForeground(settingsRepository.autoLockTiming)) {
            lockVault()
        }
    }

    override fun onCleared() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(this)
        uiSession.close()
    }

    fun setPendingDraftFrom(draft: FfiEntryDraft) {
        pendingDraft = draft
    }

    fun clearPendingDraft() {
        pendingDraft = null
    }

    fun markAdded(entryId: String) {
        lastAddedEntryId = entryId
        pendingDraft = null
    }

    fun isOnboardingComplete(): Boolean = onboardingComplete

    fun setOnboardingComplete() {
        onboardingComplete = true
        appPrefs.edit().putBoolean(KEY_ONBOARDING_COMPLETE, true).apply()
    }

    /**
     * Runs the wrap/unwrap key flow (one [androidx.biometric.BiometricPrompt] authentication,
     * possibly forced to passcode-only by the S4 two-key FR-LK-4 detector — see
     * [VaultKeyStore.lastUnlockForcedPasscode]), opens the vault with the resulting 32 raw bytes,
     * then immediately overwrites this process's only copy of those bytes — nothing secret
     * outlives this call (I2/I5).
     */
    suspend fun unlockVault(activity: FragmentActivity, userRequestedPasscodeOnly: Boolean = false) {
        val keyBytes = vaultKeyManager.getOrCreateVaultKey(activity, userRequestedPasscodeOnly)
        try {
            openVault(keyBytes)
        } finally {
            keyBytes.fill(0)
        }
    }

    /**
     * Everything [unlockVault] does once it holds the key. Opening the vault is what unlocks the
     * app — [isLocked] follows from it; nothing else is set here to say so. If this open is the
     * one that passes the Lock screen (as opposed to onboarding's first unlock, where no Lock
     * screen was showing), the UI starts a fresh [UiSession]: the code list, not wherever a
     * previous session or a previous process had been.
     *
     * `internal` so tests can open a scratch vault without a live `BiometricPrompt`.
     */
    internal fun openVault(vaultKey: ByteArray) {
        val passingTheLockScreen = isLocked
        vaultRepository.open(vaultKey)
        if (passingTheLockScreen) {
            uiSession.close()
            uiSession = UiSession()
        }
    }

    /**
     * FR-LK-2/FR-LK-3/I8: close the vault and wipe the in-memory session key. [isLocked] follows
     * from the vault being closed. Everything else that belonged to the unlocked stretch goes
     * with it:
     * - [pendingDraft] — it carries a seed;
     * - [lastImportOutcome] — its skipped-record and bad-line descriptions are text taken from
     *   the imported file, and have no business sitting in memory behind the Lock screen;
     * - the [UiSession]'s ViewModels, if this lock ends the session (i.e. the app is now locked,
     *   and the Lock screen is replacing the session's UI). Not when the vault is closed
     *   mid-onboarding: the app isn't locked then, the onboarding screens stay up, and their
     *   navigation state lives in that store. A fresh session object is still only created by
     *   the unlock that passes the Lock screen ([openVault]).
     */
    fun lockVault() {
        vaultRepository.close()
        vaultKeyManager.wipeSession()
        pendingDraft = null
        lastImportOutcome = null
        if (isLocked) {
            uiSession.close()
        }
    }

    companion object {
        internal const val APP_PREFS_NAME = "ferrum_app_prefs"
        internal const val KEY_ONBOARDING_COMPLETE = "onboarding_complete"
    }
}
