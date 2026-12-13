package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * FR-OR-3 through FR-OR-5: the real `VaultHandle` calls behind Entry detail's Edit/Favourite/
 * Delete/Show-QR actions, factored out of [ui.EntryDetailScreen] itself so the "re-auth happens
 * before the real call, and the real call only runs when re-auth actually succeeds" ordering
 * (I5/FR-LK-5, for Delete and Show QR) is directly unit-testable with an injected fake
 * authenticator — driving a live [androidx.biometric.BiometricPrompt] dialog from a test isn't
 * practical (same limitation [SensitiveActionAuthInstrumentedTest] works around for the gate
 * itself). All parsing/crypto still happens only in `core` (I3) — every function here does no more
 * than call straight through to [VaultHandle].
 */
object EntryDetailActions {

    /**
     * FR-OR-3: updates issuer/account/note only. Blank issuer/note are normalized to `null`
     * (matching [uniffi.ferrum_ffi.FfiEntryDraft]'s own optionality) rather than persisting an
     * empty string; `account` is required and passed through as-is.
     */
    fun updateEntry(handle: VaultHandleInterface, id: String, issuer: String?, account: String, note: String?): FfiEntry =
        handle.updateEntry(id, issuer?.takeIf { it.isNotBlank() }, account, note?.takeIf { it.isNotBlank() })

    /**
     * FR-OR-2: no re-authentication gate here — toggling favourite isn't one of FR-LK-5's listed
     * sensitive actions (export, show-QR, delete).
     */
    fun setFavorite(handle: VaultHandleInterface, id: String, favorite: Boolean): FfiEntry =
        handle.setFavorite(id, favorite)

    /**
     * FR-OR-4/FR-LK-5: calls [authenticate] first; [VaultHandle.deleteEntry] only runs if that
     * returns `true`. Returns `true` only when the entry was actually deleted — `false` means the
     * re-auth was cancelled/failed and nothing was touched (a thrown
     * [uniffi.ferrum_ffi.FfiVaultException] is a separate, genuine vault error, not folded into
     * this `false`).
     */
    suspend fun deleteEntry(handle: VaultHandleInterface, id: String, authenticate: suspend () -> Boolean): Boolean {
        if (!authenticate()) return false
        handle.deleteEntry(id)
        return true
    }

    /**
     * FR-OR-5/FR-LK-5/I2: calls [authenticate] first; [VaultHandle.entryOtpauthUri] — the fourth
     * sanctioned seed-exit path, alongside add/import/export — only runs if that returns `true`.
     * Returns `null` for a cancelled/failed re-auth so the caller can't mistake "the user said no"
     * for "there's nothing to show."
     */
    suspend fun showQr(handle: VaultHandleInterface, id: String, authenticate: suspend () -> Boolean): String? {
        if (!authenticate()) return null
        return handle.entryOtpauthUri(id)
    }
}
