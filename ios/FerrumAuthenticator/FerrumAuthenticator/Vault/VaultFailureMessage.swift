//
//  VaultFailureMessage.swift
//  FerrumAuthenticator
//
//  What a screen says when something it asked of the vault did not happen —
//  and the one place that decides when it says nothing at all.
//
//  Before 2026-12-11 this was `VaultSessionError.from(_:)`, which put an
//  error's own description on screen for anything it did not recognise
//  (`String(describing:)`, `localizedDescription`): cancelling Face ID on
//  "Show QR code" read "Ferrum couldn't open your vault (Authentication
//  canceled.)". Nothing here is built from an error object. Every sentence
//  is fixed text of the shell's own (I2); the only thing taken from the
//  error is which sentence.
//
//  The rules, in order:
//
//  1. **Locked is shown as nothing.** `VaultSessionError.notUnlocked` —
//     the vault locked before the call, under it, or locked and was opened
//     again before it came back (`VaultSession.requireStill`) — and the
//     core's own `FfiVaultError.Locked` both give `nil`. The lock has
//     already put the Lock screen in front of the user; a sentence about
//     the vault, or a generic failure, on the screen underneath would be
//     wrong twice. Callers assign the `nil` to their message state and
//     reset their spinner, and that is all.
//  2. A core error has its own fixed sentence (`VaultFileErrorMessage`,
//     `AddAccountErrorMessage`).
//  3. A file over the import limit has its own.
//  4. A failed re-authentication is said in the caller's words — what did
//     not happen because of it differs: nothing was exported, nothing was
//     deleted, no QR code was shown.
//  5. Anything else is the caller's one fixed sentence for "that did not
//     work".
//

import Foundation

enum VaultFailureMessage {
    /// Whether `error` says only that the vault is locked.
    static func isLocked(_ error: Error) -> Bool {
        if case .notUnlocked = error as? VaultSessionError { return true }
        if case .Locked = error as? FfiVaultError { return true }
        return false
    }

    /// The sentence to show for `error`, or `nil` to show nothing.
    static func message(
        for error: Error,
        notAuthenticated: String = VaultSessionError.authenticationFailed.message,
        otherwise unexpected: String
    ) -> String? {
        if isLocked(error) {
            return nil
        }
        if let vaultError = error as? FfiVaultError {
            return VaultFileErrorMessage.message(for: vaultError)
        }
        if let parseError = error as? FfiParseError {
            return AddAccountErrorMessage.message(for: parseError)
        }
        if error is ImportSizeLimit.TooLarge {
            return ImportSizeLimit.tooLargeMessage
        }
        if case .authenticationFailed = error as? VaultSessionError {
            return notAuthenticated
        }
        return unexpected
    }

    // MARK: Each screen's own words

    // Confirm entry
    static let couldNotSaveAccount = "Ferrum couldn't save this account. Try again."

    // Entry detail and the code list
    static let couldNotSaveChange = "Ferrum couldn't save that change. Try again."
    static let couldNotGenerateCode = "Ferrum couldn't generate a new code. Try again."
    static let couldNotShowQrCode = "Ferrum couldn't show the QR code. Try again."
    static let qrCodeNotAuthenticated = "Ferrum couldn't confirm it's you, so the QR code wasn't shown. Try again."
    static let couldNotDeleteAccount = "Ferrum couldn't delete this account. Try again."
    static let deleteNotAuthenticated = "Ferrum couldn't confirm it's you, so nothing was deleted. Try again."

    // Add account, by hand, by camera and by link
    static let couldNotCheckDetails = "Ferrum couldn't check those details. Try again."
    static let couldNotReadCode = "Ferrum couldn't read that code. Try again."
    static let couldNotReadLink = "Ferrum couldn't read that link."
}
