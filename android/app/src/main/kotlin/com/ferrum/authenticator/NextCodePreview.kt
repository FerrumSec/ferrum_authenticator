package com.ferrum.authenticator

import uniffi.ferrum_ffi.FfiOtpType

/**
 * FR-CD-4's gate: "show the next code, labelled, during the last five seconds of a TOTP period."
 * Pure, directly-testable timing/eligibility logic, same pattern as [EntryReorder]/[CodeListSearch]
 * — kept separate from the Compose tree so the last-5-seconds threshold and the HOTP exclusion both
 * have a unit test that doesn't need a live ticker.
 *
 * **Known gap, reported rather than worked around**: this object only decides *whether* a next-code
 * slot should be shown, not *what code* goes in it. Producing that value for an already-saved entry
 * would need either (a) a new `core/ffi` call mirroring `VaultHandle.currentCode` but for the
 * *next* period (the `ffi`/`otp` crates are out of scope for this task — a parallel track owns
 * `core/` right now), or (b) pulling the entry's secret out of the vault into this shell to compute
 * it locally, which would violate I2 (a seed may only cross the shell/core boundary via add/
 * import/export/show-QR) and I3 (no cryptography in the shell) at once. Neither is acceptable from
 * here, so [CodeListScreen]/[EntryDetailScreen] call [shouldShowNextCode] to size the UI correctly
 * but do not render a next-code value yet — see this sprint's final report for the exact ask this
 * leaves for `rust-core-engineer`.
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
}
