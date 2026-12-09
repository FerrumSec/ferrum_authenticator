package com.ferrum.authenticator

import android.app.Application
import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import uniffi.ferrum_ffi.FfiEntryDraft

/**
 * Session-scoped state shared across S3's screens: the unlocked [VaultRepository] (or lack of
 * one), and the in-flight [FfiEntryDraft] a Confirm-entry screen needs after a scan or manual
 * entry but before [uniffi.ferrum_ffi.VaultHandle.addEntry] is actually called (FR-AC-5: nothing
 * is written until the user confirms).
 */
class AppViewModel(application: Application) : AndroidViewModel(application) {

    val vaultKeyStore = VaultKeyStore(application)
    val vaultKeyManager = VaultKeyManager(application, vaultKeyStore)
    val vaultRepository = VaultRepository(application)

    private val appPrefs = application.getSharedPreferences("ferrum_app_prefs", Context.MODE_PRIVATE)

    var pendingDraft by mutableStateOf<FfiEntryDraft?>(null)
        private set

    /** The id of the entry most recently added, so the Code list can highlight it (PRD's "Add by QR" flow). */
    var lastAddedEntryId by mutableStateOf<String?>(null)
        private set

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
     * Runs the wrap/unwrap key flow (one [androidx.biometric.BiometricPrompt] authentication),
     * opens the vault with the resulting 32 raw bytes, then immediately overwrites this process's
     * only copy of those bytes — nothing secret outlives this call (I2/I5).
     */
    suspend fun unlockVault(activity: FragmentActivity) {
        val keyBytes = vaultKeyManager.getOrCreateVaultKey(activity)
        try {
            vaultRepository.open(keyBytes)
        } finally {
            keyBytes.fill(0)
        }
    }

    fun lockVault() {
        vaultRepository.close()
        vaultKeyManager.wipeSession()
    }
}
