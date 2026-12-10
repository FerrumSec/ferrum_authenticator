package com.ferrumsec.authenticator

import android.app.Application
import android.content.Context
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
 */
class AppViewModel(application: Application) : AndroidViewModel(application), DefaultLifecycleObserver {

    val vaultKeyStore = VaultKeyStore(application)
    val vaultKeyManager = VaultKeyManager(application, vaultKeyStore)
    val vaultRepository = VaultRepository(application)
    val settingsRepository = SettingsRepository(application)

    private val appPrefs = application.getSharedPreferences("ferrum_app_prefs", Context.MODE_PRIVATE)
    private val autoLockPolicy = AutoLockPolicy()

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
     * [MainActivity] (`onCreate`/`onNewIntent`) and consumed by `FerrumApp`'s own effect, which
     * parses it through `core/ffi`'s `parseOtpauth` (the same call [ui.ScanQrScreen] uses) and
     * routes it into the same Confirm-entry screen a QR scan reaches — never a parallel flow.
     * `null` once handled (success or failure) so the same link isn't replayed on every
     * recomposition.
     */
    var pendingDeepLinkUri by mutableStateOf<String?>(null)
        private set

    /** A fixed, non-interpolated message for a deep link that didn't parse — never the raw link text (I2). */
    var deepLinkError by mutableStateOf<String?>(null)
        private set

    fun handleDeepLinkUri(uri: String) {
        pendingDeepLinkUri = uri
    }

    fun reportDeepLinkError(message: String) {
        deepLinkError = message
        pendingDeepLinkUri = null
    }

    fun clearPendingDeepLink() {
        pendingDeepLinkUri = null
    }

    fun dismissDeepLinkError() {
        deepLinkError = null
    }

    /**
     * I8/FR-LK-2/FR-LK-3: `true` whenever nothing unlocked should be visible — the vault is closed
     * and the session key is wiped. `FerrumApp` observes this and forces navigation back to the
     * Lock screen the moment it flips `true`, regardless of which screen was on top.
     */
    var isLocked by mutableStateOf(false)
        private set

    init {
        ProcessLifecycleOwner.get().lifecycle.addObserver(this)
    }

    override fun onStop(owner: LifecycleOwner) {
        if (!vaultRepository.isOpen()) return
        if (autoLockPolicy.onBackground(settingsRepository.autoLockTiming)) {
            lockVault()
        }
    }

    override fun onStart(owner: LifecycleOwner) {
        if (!vaultRepository.isOpen()) return
        if (autoLockPolicy.onForeground(settingsRepository.autoLockTiming)) {
            lockVault()
        }
    }

    override fun onCleared() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(this)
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

    fun isOnboardingComplete(): Boolean = appPrefs.getBoolean("onboarding_complete", false)

    fun setOnboardingComplete() {
        appPrefs.edit().putBoolean("onboarding_complete", true).apply()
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
            vaultRepository.open(keyBytes)
        } finally {
            keyBytes.fill(0)
        }
        isLocked = false
    }

    /** FR-LK-2/FR-LK-3/I8: close the vault and wipe the in-memory session key. */
    fun lockVault() {
        vaultRepository.close()
        vaultKeyManager.wipeSession()
        isLocked = true
    }
}
