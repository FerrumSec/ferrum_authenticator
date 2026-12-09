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

import Foundation

enum AddAccountErrorMessage {
    static func message(for error: FfiParseError) -> String {
        switch error {
        case .Malformed(let detail):
            return "That doesn't look like a valid link (\(detail))."
        case .WrongScheme(let scheme):
            return "A \"\(scheme)://\" link isn't a code Ferrum can read — only otpauth:// links are supported."
        case .UnsupportedType(let type):
            return "\"\(type)\" isn't an account type Ferrum supports — only time-based (TOTP) and counter-based (HOTP) codes are."
        case .MissingLabel:
            return "This code is missing an account name."
        case .MissingSecret:
            return "This code is missing its secret key."
        case .InvalidSecret(let detail):
            return "That secret key isn't valid Base32 (\(detail))."
        case .EmptySecret:
            return "The secret key can't be empty."
        case .InvalidAlgorithm(let value):
            return "\"\(value)\" isn't an algorithm Ferrum supports — only SHA-1, SHA-256, and SHA-512 are."
        case .InvalidDigitsValue(let value):
            return "\"\(value)\" isn't a valid number of digits."
        case .DigitsOutOfRange(let got):
            return "\(got) digits isn't supported — codes must be 6 to 8 digits long."
        case .InvalidPeriodValue(let value):
            return "\"\(value)\" isn't a valid time period."
        case .PeriodOutOfRange(let got):
            return "A \(got)-second period isn't supported — periods must be 15 to 300 seconds."
        case .MissingCounter:
            return "This counter-based (HOTP) code is missing its starting counter value."
        case .InvalidCounterValue(let value):
            return "\"\(value)\" isn't a valid counter value."
        }
    }
}
