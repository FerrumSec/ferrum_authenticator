package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiOtpType

/**
 * FR-CD-4's gate: "show the next code, labelled, during the last five seconds of a TOTP period."
 * Pure, directly-testable timing/eligibility logic, same pattern as [EntryReorder]/[CodeListSearch]
 * — kept separate from the Compose tree so the last-5-seconds threshold and the HOTP exclusion both
 * have a unit test that doesn't need a live ticker.
 *
 * `core/ffi` now exposes `VaultHandle.nextCode(entryId)` (throwing
 * `FfiVaultException.NotApplicableForHotp` if ever called on an HOTP entry, which
 * [shouldShowNextCode]'s own TOTP-only gate means callers here never hit) — the gap this header
 * used to describe is closed. [CodeListScreen]/[EntryDetailScreen] call [shouldShowNextCode] (and,
 * for a row that can be masked by "hide until tapped," [shouldFetchNextCode]) to decide *whether*
 * to call `nextCode` at all, then render its real digits the same way they already render
 * `currentCode`'s.
 */
object NextCodePreview {

    /** Last 5 seconds of a TOTP period only — HOTP has no period to count down (FR-CD-4 is TOTP-only). */
    const val THRESHOLD_SECONDS = 5L

    /**
     * `true` once [secondsLeft] (time remaining in the *current* code's period) has fallen to
     * [THRESHOLD_SECONDS] or below, but never for HOTP ([otpType] gate) and never once the period
     * has already rolled over ([secondsLeft] <= 0 means the "current" code is already stale, not
     * that the next one is imminent — that's [CodeListScreen]'s own once-a-second tick's job to
     * resolve on its next tick, not this function's).
     */
    fun shouldShowNextCode(secondsLeft: Long, otpType: FfiOtpType): Boolean {
        if (otpType != FfiOtpType.TOTP) return false
        return secondsLeft in 1..THRESHOLD_SECONDS
    }

    /**
     * [shouldShowNextCode], additionally gated by FR-CD-3's "hide until tapped": a row whose
     * *current* code is still masked ([hideUntilTapped] on and not yet [revealed]) must not fetch
     * or show the next code either — that would be a new way to see a code without tapping to
     * reveal it first, which FR-CD-3 doesn't allow. Callers that never mask (e.g. Entry detail,
     * which has no hide-until-tapped state at all) can pass `hideUntilTapped = false`.
     */
    fun shouldFetchNextCode(
        secondsLeft: Long,
        otpType: FfiOtpType,
        hideUntilTapped: Boolean,
        revealed: Boolean,
    ): Boolean {
        if (hideUntilTapped && !revealed) return false
        return shouldShowNextCode(secondsLeft, otpType)
    }
}
