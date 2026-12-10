//
//  HotpGenerateControl.swift
//  FerrumAuthenticator
//
//  FR-AC-4: the "generate new code" action `CodeRowView` and
//  `EntryDetailView` both render for an HOTP entry, now that the core's
//  `VaultHandle.generateHotpCode(entryId:)` actually advances and
//  persists the counter (previously nothing ever did, so an HOTP entry's
//  code was frozen forever). Pulled out as a plain, unit-testable
//  function rather than logic only reachable by inspecting view state —
//  same reasoning as `CodeVisibility`/`NextCodePreview`'s own header
//  notes.
//

import Foundation

enum HotpGenerateControl {
    /// The action only exists for HOTP entries at all — a TOTP entry's
    /// code is purely time-derived and has no "generate and advance"
    /// concept (calling `generateHotpCode` on one throws
    /// `FfiVaultError.NotApplicableForTotp`), so neither `CodeRowView`
    /// nor `EntryDetailView` should ever show this control for one.
    static func isApplicable(otpType: FfiOtpType) -> Bool {
        otpType == .hotp
    }

    /// Whether the action should actually be shown/usable right now.
    /// `isMasked` is FR-CD-3's "hide codes until tapped" state — even on
    /// an HOTP row, generating (and thus revealing a real code's
    /// existence and digits) must never be reachable before the normal
    /// reveal step, so this returns `false` while masked exactly like
    /// every other code-revealing affordance on that row already does
    /// (see `CodeRowView.trailingControls`' own `CountdownRing` guard).
    /// `EntryDetailView`'s code card has no masking concept of its own
    /// (FR-CD-3 only applies to the Code list), so it always passes
    /// `isMasked: false`.
    static func isEnabled(otpType: FfiOtpType, isMasked: Bool) -> Bool {
        isApplicable(otpType: otpType) && !isMasked
    }
}
