//
//  ExportPassphraseValidation.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-EX-1: pure validation for the Export screen's two
//  passphrase fields, checked *before* `VaultHandle.exportToPassphrase` is
//  ever called — the task's own instruction is to surface the 12-character
//  minimum as "a specific inline error (not a generic one)," which this
//  mirrors as its own case rather than folding it into one generic
//  "invalid passphrase" result. `minimumLength` matches
//  `VaultHandle.exportToPassphrase`'s own enforced floor
//  (`MIN_EXPORT_PASSPHRASE_LEN` in the core, 12 per the PRD/`FfiVaultError
//  .PassphraseTooShort`'s doc comment) — this is a UX pre-check, not the
//  actual security boundary; the core still enforces its own floor
//  independently (and `VaultFileErrorMessage` still has a case for
//  `.PassphraseTooShort` as a defense-in-depth fallback, in case the two
//  ever drift).
//

import Foundation

enum ExportPassphraseValidation: Equatable {
    case ok
    case tooShort(min: Int, got: Int)
    case mismatch

    static let minimumLength = 12

    static func validate(passphrase: String, repeated: String) -> ExportPassphraseValidation {
        if passphrase.count < minimumLength {
            return .tooShort(min: minimumLength, got: passphrase.count)
        }
        if passphrase != repeated {
            return .mismatch
        }
        return .ok
    }

    /// `nil` only for `.ok` — every failure case has user-facing text.
    var message: String? {
        switch self {
        case .ok:
            return nil
        case .tooShort(let min, let got):
            return "Passphrase must be at least \(min) characters — this one has \(got)."
        case .mismatch:
            return "Passphrases don't match."
        }
    }
}
