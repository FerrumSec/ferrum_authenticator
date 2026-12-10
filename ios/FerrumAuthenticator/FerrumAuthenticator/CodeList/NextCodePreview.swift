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
//  THIS FILE DOES NOT PRODUCE A CODE VALUE. `ios-platform-security`/I3 is
//  explicit that a code shown anywhere must come from the core, never be
//  computed in Swift — and every existing `ffi` call that can produce one
//  for an already-saved entry (`VaultHandle.currentCode(entryId:)`) only
//  ever returns the *current* period's code; there is no
//  `nextCode`/`codeAt(entryId:, unixTime:)` equivalent yet, and `FfiEntry`
//  deliberately carries no secret for the shell to compute one itself
//  (I2 — see that type's own doc comment). Extending the `ffi` surface
//  with the missing call is `rust-core-engineer`'s job per CLAUDE.md's "if
//  the existing ffi surface doesn't cover what's needed, extend it rather
//  than working around it in shell code" rule — and this sprint's task is
//  explicitly scoped away from touching `core/` at all (a parallel 24-hour
//  fuzz job owns it right now). So this sprint ships the *timing* decision
//  only — `CodeListView`/`CodeRowView` use it to decide *when* a "Next
//  code" slot should appear and switch its label on — flagged plainly in
//  the hand-back rather than papering over the gap with a value computed
//  here or a stale repeat of the current code mislabeled as the next one.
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
}
