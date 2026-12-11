//
//  UnopenableVaultCopy.swift
//  FerrumAuthenticator
//
//  Everything the Lock screen says when the vault can no longer be opened
//  on this device (`VaultSessionError.vaultUnopenable`). Plain strings,
//  kept apart from the view for two reasons: they are fixed — nothing here
//  is built from a Keychain status or the core's error text (I2) — and the
//  two things the confirmation has to name (what is lost, what is not) are
//  pinned by a test (`UnopenableVaultCopyTests`).
//
//  Not in the Quar file: the `s2` "Lock" artboard has no error or dead-end
//  state at all. The wording is this shell's own, written to the owner's
//  brief of 2026-12-11 — say plainly that the vault cannot be opened here
//  and why that can happen, and offer one destructive action behind a
//  confirmation that names every account as lost and an exported backup
//  file as untouched.
//

import Foundation

enum UnopenableVaultCopy {
    static let headline = "This vault can no longer be opened on this iPhone"

    static func explanation(for reason: VaultUnopenableReason) -> String {
        switch reason {
        case .keyMissing:
            return "The key that unlocks it is no longer on this iPhone. Ferrum keeps that key on this "
                + "iPhone only, protected by its secure hardware — it is never part of a backup and never "
                + "moves to another phone — so it can be lost when an iPhone is restored, replaced or reset."
        case .keyRejected:
            return "This iPhone confirmed it's you, but the key stored here does not open the vault. "
                + "That happens when the vault file or its key has been damaged or replaced, and "
                + "trying again will not change it."
        }
    }

    static let consequence =
        "The accounts in this vault cannot be recovered from this iPhone. If you exported a backup "
        + "file, you can erase the vault, set Ferrum up again and import that backup."

    static let eraseButton = "Erase vault and start over"

    static let confirmationTitle = "Erase this vault?"

    /// Names what is lost (every account in the vault) and what is not (a
    /// backup file the user exported).
    static let confirmationMessage =
        "Every account in it will be removed from this iPhone for good. This cannot be undone. "
        + "A backup file you exported is not affected — you can import it once Ferrum is set up again."

    static let confirmButton = "Erase every account"
    static let cancelButton = "Cancel"

    static let eraseFailed = "Ferrum couldn't erase the vault. Try again."
}

/// What the Lock screen (and onboarding's app-lock step) says when
/// unlocking has failed for a reason that is not the user's own doing and
/// there is no vault file on this iPhone (`VaultSession.startOverOffered`).
/// The point it has to make, and the one a test pins: no accounts are
/// stored here, so starting over loses nothing. Fixed strings, like the
/// rest of this file; not in the Quar file either.
enum StartOverCopy {
    static let offer =
        "No accounts are stored in Ferrum on this iPhone, so nothing would be lost by starting over. "
        + "If unlocking keeps failing, you can set Ferrum's lock up again."

    static let button = "Start over"

    static let confirmationTitle = "Start over?"

    static let confirmationMessage =
        "Ferrum's lock on this iPhone will be set up again from the beginning. No accounts are stored "
        + "here, so nothing is lost. A backup file you exported is not affected — you can import it "
        + "afterwards."

    static let confirmButton = "Start over"
    static let cancelButton = "Cancel"

    static let failed = "Ferrum couldn't start over. Try again."
}
