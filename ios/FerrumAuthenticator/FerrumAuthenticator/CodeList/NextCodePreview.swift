//
//  NextCodePreview.swift
//  FerrumAuthenticator
//
//  Sprint S7, FR-CD-4: "show the next code in the last five seconds of a
//  period" — TOTP only, since HOTP has no period to count down. Pulled out
//  as a pure threshold function (same reasoning as `CodeVisibility`'s own
//  header note) so the "last five seconds" boundary is unit-tested
//  directly rather than only reachable by poking at `CodeRowView`'s state.
//
//  The core now exposes `VaultHandle.nextCode(entryId:)` (throws
//  `FfiVaultError.NotApplicableForHotp` for an HOTP entry), so this file's
//  `shouldShow` is purely the *timing* decision — `CodeListView` fetches the
//  real next-code value through `VaultSession.nextCode(entryId:)` only
//  while this returns `true`, and `CodeRowView` renders it. `shouldFetch`
//  below adds the privacy gate on top of that timing: a masked row
//  (FR-CD-3's "hide codes until tapped") must not be fetched for either,
//  the same posture as the current code's own display gate.
//

import Foundation

enum NextCodePreview {
    /// FR-CD-4's own wording: "the last five seconds."
    static let thresholdSeconds = 5

    /// Whether a "Next code" slot should be shown right now. `false` for
    /// HOTP (`otpType != .totp`) or when there's no period to measure
    /// against — matching `CodeRowView`'s existing `periodSecs > 0` guard
    /// for its countdown ring.
    static func shouldShow(secondsRemaining: Int?, periodSecs: UInt64?, otpType: FfiOtpType) -> Bool {
        guard otpType == .totp,
              let secondsRemaining,
              let periodSecs, periodSecs > 0
        else { return false }
        return secondsRemaining >= 0 && secondsRemaining <= thresholdSeconds
    }

    /// Whether `CodeListView` should actually call
    /// `VaultSession.nextCode(entryId:)` for this entry right now —
    /// `shouldShow` (the timing gate) plus the privacy gate: never fetch
    /// while `hideUntilTapped` (FR-CD-3's "hide codes until tapped"
    /// setting) is on, matching "do not fetch or show the next code's
    /// digits at all" while a row could be masked. `CodeListView` passes
    /// the global setting here, not any one row's own tap-to-reveal
    /// state — `VaultSession`/`CodeListView` have no per-row visibility
    /// into `CodeRowView`'s local `isRevealed`, so this stays on the safe
    /// side: no fetch at all while the setting is on, rather than fetching
    /// for a row that happens to have been tapped open. `CodeRowView`'s own
    /// `codeBlock`/`accessibilityText` only ever render a next-code value
    /// inside their own `!isMasked` branch regardless, so this is a belt-
    /// and-suspenders privacy gate, not the only one.
    static func shouldFetch(secondsRemaining: Int?, periodSecs: UInt64?, otpType: FfiOtpType, hideUntilTapped: Bool) -> Bool {
        guard !hideUntilTapped else { return false }
        return shouldShow(secondsRemaining: secondsRemaining, periodSecs: periodSecs, otpType: otpType)
    }
}
