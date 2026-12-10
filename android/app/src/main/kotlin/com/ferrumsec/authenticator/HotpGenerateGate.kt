package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiOtpType

/**
 * FR-AC-4: whether the Code list's/Entry detail's "generate new code" action for an HOTP entry
 * should be visible/usable right now. Pure, directly-testable gate -- same "plain function kept
 * out of the Compose tree" pattern as [EntryReorder]/[NextCodePreview]/[CodeListSearch].
 *
 * `core/ffi`'s `VaultHandle.generateHotpCode` (the counter-advance fix this gate exists for)
 * throws `FfiVaultException.NotApplicableForTotp` if ever called on a TOTP entry --
 * [isApplicable]'s otpType check means shell code should never actually trigger that for a saved
 * entry.
 */
object HotpGenerateGate {

    /** True only for an HOTP entry -- a TOTP code is purely time-derived and has no counter to advance. */
    fun isApplicable(otpType: FfiOtpType): Boolean = otpType == FfiOtpType.HOTP

    /**
     * [isApplicable], additionally gated by FR-CD-3's "hide until tapped" mask -- same discipline
     * as [NextCodePreview.shouldFetchNextCode]: a row whose current code is still masked must not
     * expose a way to obtain/peek a *new* code either, since that would be a way around the mask
     * without tapping the row to reveal it first. Entry detail has no such mask (unlike the Code
     * list's row) and should pass `hideUntilTapped = false`.
     */
    fun canGenerateFromRow(otpType: FfiOtpType, hideUntilTapped: Boolean, revealed: Boolean): Boolean {
        if (!isApplicable(otpType)) return false
        return !hideUntilTapped || revealed
    }
}
