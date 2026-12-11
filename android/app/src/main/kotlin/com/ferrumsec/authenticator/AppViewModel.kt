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
import uniffi.ferrum_ffi.FfiVaultException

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
 * vault file, scratch preferences files, scratch Keystore aliases and a fake clock; the app
 * itself only ever uses the `(Application)` one, which is also the one `by viewModels()` finds.
 */
class AppViewModel internal constructor(
    application: Application,
    val vaultRepository: VaultRepository,
    private val appPrefs: SharedPreferences,
    private val autoLockPolicy: AutoLockPolicy,
    val vaultKeyStore: VaultKeyStore,
    val vaultKeyManager: VaultKeyManager,
    val settingsRepository: SettingsRepository,
) : AndroidViewModel(application), DefaultLifecycleObserver {

    constructor(application: Application) : this(
        application,
        VaultKeyStore(application),
    )

    private constructor(application: Application, vaultKeyStore: VaultKeyStore) : this(
        application,
        VaultRepository(application),
        application.getSharedPreferences(APP_PREFS_NAME, Context.MODE_PRIVATE),
        AutoLockPolicy(),
        vaultKeyStore,
        VaultKeyManager(application, vaultKeyStore),
        SettingsRepository(application),
    )

    /**
     * The draft a Confirm-entry screen is showing. Holds `secretBase32`, so it is dropped on
     * every lock ([lockVault]), on save and cancel, and whenever Confirm entry stops being the
     * screen on top by any other route — the system's back, for one (`ui.ScreenScopedSecrets`).
     * A typed or scanned seed must not sit in memory behind the Lock screen, or behind any
     * other screen (I2). Dropped is all it can be: its secret is a `String`.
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

    /** The Import screens have been left (see `ui.ScreenScopedSecrets`): their result goes too. */
    fun clearImportOutcome() {
        lastImportOutcome = null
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
     * Whether there is a vault on this phone — [VaultKeyManager.hasVaultOnDevice], observed.
     * The files it is read from are not observable, so this is the reading as of the last
     * moment it could have changed: construction, every unlock attempt, every lock and the
     * erase, all of which go through this class. While the vault is open its value is moot.
     */
    private var vaultOnDevice by mutableStateOf(vaultKeyManager.hasVaultOnDevice())

    private fun refreshVaultOnDevice() {
        vaultOnDevice = vaultKeyManager.hasVaultOnDevice()
    }

    /**
     * I8/FR-LK-1/FR-LK-3: `true` whenever nothing unlocked may be visible. Derived, on every
     * read, from the two facts it depends on — see [LockState] — and both are Compose snapshot
     * state, so `FerrumApp` recomposes the moment either changes. There is deliberately no
     * setter and no stored flag: nothing can leave this `false` over a closed vault.
     */
    val isLocked: Boolean
        get() = LockState.isLocked(vaultOnDevice, vaultRepository.isOpen())

    /** Where a newly built unlocked UI starts — see [LockState.entryScreen]. */
    val entryScreen: LockState.EntryScreen
        get() = LockState.entryScreen(onboardingComplete, vaultRepository.isOpen())

    /**
     * Non-null when the vault on this phone can never be opened on it — see [VaultUnopenable].
     * The Lock screen then explains instead of prompting, and offers [eraseUnopenableVault].
     * Set only from a fact: what [diagnoseVault] can see without asking, or what an unlock
     * attempt proved after the user authenticated. A failed or cancelled authentication never
     * sets it.
     */
    var vaultUnopenable by mutableStateOf<VaultUnopenable?>(null)
        private set

    /**
     * Looks, without prompting, at whether the vault on this phone can still be opened, and
     * records the answer in [vaultUnopenable]. Called when the ViewModel is created and by the
     * Lock screen before every prompt — the answer can change while the app is in the
     * background (the screen lock was removed in Settings).
     *
     * A [VaultUnopenable.KEY_MISMATCH] already proved by an authenticated attempt is kept: it
     * cannot be seen from here, and forgetting it would only send the user through the same
     * prompt to the same result.
     */
    fun diagnoseVault(): VaultUnopenable? {
        refreshVaultOnDevice()
        val visible = if (isLocked) vaultKeyManager.diagnose() else null
        vaultUnopenable = visible ?: vaultUnopenable.takeIf { isLocked && it == VaultUnopenable.KEY_MISMATCH }
        return vaultUnopenable
    }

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
        // So that the very first frame of the Lock screen is the right one.
        diagnoseVault()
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
        try {
            val keyBytes = vaultKeyManager.getOrCreateVaultKey(activity, userRequestedPasscodeOnly)
            try {
                openAfterAuthentication(keyBytes)
            } finally {
                keyBytes.fill(0)
            }
        } catch (e: VaultUnopenableException) {
            vaultUnopenable = e.reason
            throw e
        } finally {
            // First-time setup has just put a wrapped key on the device, or not; either way
            // what is there now is what "locked" is derived from.
            refreshVaultOnDevice()
        }
    }

    /**
     * Opens the vault with a key the user has just authenticated to release. If the core says
     * that key will never open this file ([UnlockFailures.afterOpeningWith]) the failure is
     * rethrown as a [VaultUnopenableException] and recorded in [vaultUnopenable]; any other
     * failure is rethrown as it came and stays "try again".
     *
     * `internal` so the classification can be tested with real vault files and no prompt.
     */
    internal fun openAfterAuthentication(vaultKey: ByteArray) {
        try {
            openVault(vaultKey)
        } catch (e: FfiVaultException) {
            val permanent = UnlockFailures.afterOpeningWith(e) ?: throw e
            vaultUnopenable = permanent
            throw VaultUnopenableException(permanent)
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
        vaultUnopenable = null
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
     *   and the Lock screen is replacing the session's UI). Not when there is no vault on the
     *   phone at all — the first steps of onboarding: the app isn't locked then, those screens
     *   stay up, and their navigation state lives in that store. A fresh session object is
     *   still only created by the unlock that passes the Lock screen ([openVault]).
     *
     * **This is the one place the vault locks.** Auto-lock on background and on return
     * ([onStop], [onStart]), the Activity going away for good (`MainActivity.onDestroy`) and
     * erasing an unopenable vault all come through here, and nothing else closes the vault
     * handle. Anything that must happen at the moment of locking — a future "wipe now" call
     * into the core, for one — belongs here and nowhere else.
     *
     * What is *not* dropped here, on purpose: a link held from another app
     * ([pendingDeepLinkUri]) waits through a lock so it can be offered once the vault is open
     * (owner's decision). Seed-bearing state the screens hold themselves — a typed setup key, a
     * pasted list, a passphrase, the QR picture, export bytes — lives in their compositions,
     * which the session's end tears down; the QR picture and export bytes are overwritten as
     * that happens, the strings can only be dropped.
     */
    fun lockVault() {
        vaultRepository.close()
        vaultKeyManager.wipeSession()
        pendingDraft = null
        lastImportOutcome = null
        // The session that just ended may have written the vault file for the first time.
        refreshVaultOnDevice()
        if (isLocked) {
            uiSession.close()
        }
    }

    /**
     * The way out of a vault that can no longer be opened ([vaultUnopenable]): removes every
     * trace of it from this phone and returns the app to a first run, from where a backup can
     * be imported once the app is set up again.
     *
     * Removed: the vault file (and the core's temporary file beside it), the wrapped vault key,
     * both Keystore keys and the enrolment detector's state, the record of when that vault was
     * last backed up, and the "onboarding complete" flag. Kept: the user's settings (lock
     * timing, appearance, clipboard), and of course anything outside the app — an exported
     * backup file is not touched.
     *
     * Does nothing, and returns `false`, unless the vault has been found unopenable. That guard
     * is the whole safety property: no other path in the app deletes a vault, and this one
     * cannot be reached for a vault that an authentication could still open.
     */
    fun eraseUnopenableVault(): Boolean {
        if (vaultUnopenable == null) return false

        lockVault()
        vaultRepository.deleteVaultFile()
        vaultKeyManager.deleteWrappedKey()
        vaultKeyStore.deleteVaultKey()
        vaultKeyStore.deleteDetectionKey()
        settingsRepository.clearBackupHistory()
        onboardingComplete = false
        appPrefs.edit().remove(KEY_ONBOARDING_COMPLETE).commit()

        lastAddedEntryId = null
        vaultUnopenable = null
        uiSession.close()
        uiSession = UiSession()
        refreshVaultOnDevice()
        return true
    }

    companion object {
        internal const val APP_PREFS_NAME = "ferrum_app_prefs"
        internal const val KEY_ONBOARDING_COMPLETE = "onboarding_complete"
    }
}
