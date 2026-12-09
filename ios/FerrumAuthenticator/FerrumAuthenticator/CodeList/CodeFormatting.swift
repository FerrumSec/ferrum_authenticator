//
//  CodeFormatting.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-CD-1 / FR-AX-1: pure string formatting for a generated
//  code — no parsing of untrusted input, no crypto, just presentation of a
//  `String` `ffi` already produced. Kept dependency-free (no SwiftUI import)
//  so it's trivial to unit test.
//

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

    /// FR-AX-1: "time-left as text" — a plain sentence, not reliant on a
    /// ring's color or motion.
    static func timeRemainingAccessibilityText(secondsRemaining: Int) -> String {
        if secondsRemaining == 1 {
            return "1 second remaining"
        }
        return "\(secondsRemaining) seconds remaining"
    }
}
