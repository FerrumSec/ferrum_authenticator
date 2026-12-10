//
//  CodeFormatting.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-CD-1 / FR-AX-1: pure string formatting for a generated
//  code — no parsing of untrusted input, no crypto, just presentation of a
//  `String` `ffi` already produced. Kept dependency-free (no SwiftUI import)
//  so it's trivial to unit test.
//
//  Sprint S7 adds `spelledOutAttributed`: this sprint's VoiceOver pass had
//  no audio-capable simulator/device in its tool set to literally listen
//  to either form, so rather than *assume* inter-digit spacing alone is
//  read correctly in every VoiceOver configuration (the task's own
//  instruction is "verify, don't assume"), this stacks it with
//  `accessibilitySpeechSpellsOutCharacters` — the attribute Apple's own
//  documentation describes specifically as "speak this as a series of
//  characters, not words" — as the OS-enforced, documented guarantee.
//  Spacing (`spelledOutForAccessibility`) is kept underneath it as a
//  no-op-when-honored safety net, not replaced. The attribute's dynamic
//  member on `AttributedString` is declared in the `Accessibility`
//  framework (confirmed directly against the installed iOS SDK's
//  `.swiftinterface` — it is *not* exposed by plain `Foundation`, despite
//  the underlying attribute type living in `Foundation.AttributeScopes`),
//  so this file imports that one small, UI-framework-independent module
//  rather than SwiftUI/UIKit, keeping this file's "no view-layer import"
//  intent — `Text(_:)` at each call site is what turns the resulting
//  `AttributedString` into something VoiceOver actually reads.
//

import Accessibility
import Foundation

enum CodeFormatting {
    /// "123456" -> "123 456", "1234567" -> "1234 567", "12345678" -> "1234 5678".
    /// Splits as evenly as possible with any odd leftover digit in the
    /// first group, which is what every popular authenticator's 6/7/8-digit
    /// grouping looks like.
    static func grouped(_ code: String) -> String {
        guard code.count > 3 else { return code }
        let firstHalfCount = Int(ceil(Double(code.count) / 2))
        let firstHalf = code.prefix(firstHalfCount)
        let secondHalf = code.suffix(code.count - firstHalfCount)
        return "\(firstHalf) \(secondHalf)"
    }

    /// FR-AX-1: "codes read digit by digit" — VoiceOver must not read
    /// "123456" as the number one hundred twenty-three thousand four
    /// hundred fifty-six. Spacing every character makes VoiceOver announce
    /// each digit individually.
    static func spelledOutForAccessibility(_ code: String) -> String {
        code.map(String.init).joined(separator: " ")
    }

    /// FR-AX-1, Sprint S7: the same digits as `spelledOutForAccessibility`,
    /// with `accessibilitySpeechSpellsOutCharacters` set across the whole
    /// string — see this file's header for why both are stacked rather
    /// than relying on spacing alone. Returns an `AttributedString` (not a
    /// `Text`, to keep this file SwiftUI-free) — wrap it in `Text(_:)` at
    /// the call site to actually render/announce it.
    static func spelledOutAttributed(_ code: String) -> AttributedString {
        var attributed = AttributedString(spelledOutForAccessibility(code))
        attributed.accessibilitySpeechSpellsOutCharacters = true
        return attributed
    }

    /// FR-AX-1: "time-left as text" — a plain sentence, not reliant on a
    /// ring's color or motion.
    static func timeRemainingAccessibilityText(secondsRemaining: Int) -> String {
        if secondsRemaining == 1 {
            return "1 second remaining"
        }
        return "\(secondsRemaining) seconds remaining"
    }
}
