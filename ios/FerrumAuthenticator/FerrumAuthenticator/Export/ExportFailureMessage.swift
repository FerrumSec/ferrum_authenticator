//
//  ExportFailureMessage.swift
//  FerrumAuthenticator
//
//  What the two export screens say when an export does not happen. Since
//  2026-12-11 every export starts with a fresh authentication inside
//  `VaultSession` (FR-LK-5, owner's decision: ask on every export), so a
//  cancelled Face ID prompt is now an ordinary way for one to end — and it
//  has to say that nothing was exported, in words of its own.
//
//  Fixed strings only (I2): neither LocalAuthentication's nor the core's
//  error text is shown.
//

import Foundation

enum ExportFailureMessage {
    static let notAuthenticated = "Ferrum couldn't confirm it's you, so nothing was exported. Try again."
    static let unexpected = "Ferrum couldn't create the export. Try again."

    static func message(for error: Error) -> String {
        if let vaultError = error as? FfiVaultError {
            return VaultFileErrorMessage.message(for: vaultError)
        }
        switch error as? VaultSessionError {
        case .authenticationFailed:
            return notAuthenticated
        case .notUnlocked:
            return VaultSessionError.notUnlocked.message
        default:
            return unexpected
        }
    }
}
