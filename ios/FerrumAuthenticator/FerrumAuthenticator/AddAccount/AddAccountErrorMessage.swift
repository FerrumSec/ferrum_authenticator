//
//  AddAccountErrorMessage.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-AC-1 / FR-AC-2: maps every `FfiParseError` case (thrown by
//  `parseOtpauth` for the QR path, and `validateManualEntry` for the
//  hand-typed path — both funnel through `uri::parse_otpauth` in Rust, per
//  that function's own doc comment) to a distinct, specific, user-facing
//  message.
//
//  "An unreadable or foreign QR shows a specific error and saves nothing"
//  (FR-AC-1's acceptance test) is read literally here: every case below has
//  its own sentence, not a shared "couldn't read that code" fallback. This
//  file is pure string mapping — no parsing of the original URI happens
//  here or anywhere else in Swift (invariant I3); it only interprets the
//  structured error the core already produced.
//
//  Every case is a fixed string, deliberately never interpolating an
//  error's own associated text — matching Android's parallel
//  `FfiErrorMessages.forParseError`, whose doc comment states this
//  explicitly for the identical exception type: the scheme/type/algorithm/
//  secret-decode-detail values below are substrings taken directly from
//  the scanned QR code or hand-typed text (attacker/third-party-controlled
//  on the QR path), and echoing them into UI risks invariant I2 the same
//  way a scanned secret would.
//
//  2026-12-11 (core c4fd747): that now includes the two numbers this file
//  used to show. `DigitsOutOfRange`/`PeriodOutOfRange` carry what the link
//  asked for, and the core caps it at 100000 ("100000 or more" — a long
//  run of digits can be a secret), so "100000 digits isn't supported"
//  would be both odd and untrue. Each is now a fixed sentence that states
//  the range and no number from the input. The string payloads of
//  `WrongScheme`, `UnsupportedType`, `InvalidAlgorithm` and the three
//  `Invalid…Value` cases are always empty now; they were never shown.
//
//  2026-12-12: the core refuses an issuer or account name over 255
//  characters and a secret over 1,024 (`FORMAT.md` §3a), as `Malformed`
//  carrying one of its four fixed length texts. Each of those has its own
//  sentence here — "that doesn't look like a valid link" is not true of a
//  link that is perfectly valid and merely too long. Which field it was is
//  read from the text by whole-text comparison (`EntryFieldLimit
//  .named(inCoreRefusal:)`); the text itself is still never shown, and any
//  other `Malformed` keeps the sentence it had.
//

import Foundation

enum AddAccountErrorMessage {
    static func message(for error: FfiParseError) -> String {
        switch error {
        case .Malformed(let refusal):
            // Compared, never shown: see the note at the top.
            switch EntryFieldLimit.named(inCoreRefusal: refusal) {
            case .issuer?:
                return "This code's issuer name is too long for Ferrum (255 characters at most)."
            case .account?:
                return "This code's account name is too long for Ferrum (255 characters at most)."
            case .note?:
                return "This code's note is too long for Ferrum (4,096 characters at most)."
            case .secretKey?:
                return "This code's secret key is too long for Ferrum (1,024 characters at most)."
            case nil:
                return "That doesn't look like a valid link."
            }
        case .WrongScheme:
            return "This link isn't a code Ferrum can read — only otpauth:// links are supported."
        case .UnsupportedType:
            return "This account type isn't one Ferrum supports — only time-based (TOTP) and counter-based (HOTP) codes are."
        case .MissingLabel:
            return "This code is missing an account name."
        case .MissingSecret:
            return "This code is missing its secret key."
        case .InvalidSecret:
            return "That secret key isn't valid Base32 text."
        case .EmptySecret:
            return "The secret key can't be empty."
        case .InvalidAlgorithm:
            return "This code uses an algorithm Ferrum doesn't support — only SHA-1, SHA-256, and SHA-512 are."
        case .InvalidDigitsValue:
            return "The number of digits isn't valid."
        case .DigitsOutOfRange:
            return "This code asks for a number of digits Ferrum doesn't support — codes must be 6 to 8 digits long."
        case .InvalidPeriodValue:
            return "The time period isn't valid."
        case .PeriodOutOfRange:
            return "This code's time period isn't one Ferrum supports — periods must be 15 to 300 seconds."
        case .MissingCounter:
            return "This counter-based (HOTP) code is missing its starting counter value."
        case .InvalidCounterValue:
            return "The counter value isn't valid."
        }
    }
}
