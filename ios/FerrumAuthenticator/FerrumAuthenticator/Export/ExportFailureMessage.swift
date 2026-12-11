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
//  error text is shown, and neither is the system's for a save that
//  failed.
//
//  An export that ends because the vault locked — while the prompt was up,
//  or while the key was being derived — says nothing: `message(for:)` is
//  `nil` for it (`VaultFailureMessage`'s first rule). It used to read
//  "Unlock Ferrum before doing that." on a screen the Lock screen had
//  already replaced.
//

import Foundation

enum ExportFailureMessage {
    static let notAuthenticated = "Ferrum couldn't confirm it's you, so nothing was exported. Try again."
    static let unexpected = "Ferrum couldn't create the export. Try again."
    /// The system save sheet reported a failure (not a cancel).
    static let notSaved = "Couldn't save the file. Try again."

    /// The sentence to show, or `nil` to show nothing (the vault locked).
    static func message(for error: Error) -> String? {
        VaultFailureMessage.message(for: error, notAuthenticated: notAuthenticated, otherwise: unexpected)
    }
}
