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
//  1a. **A call the core broke off has one sentence** (`brokeOff`,
//     2026-12-13): the vault stays unlocked and the screen stays where it
//     is. The error that says so carries nothing (`CoreBrokeOff`); the
//     panic's own text never leaves `CoreBoundary.swift`.
//  2. A core error has its own fixed sentence (`VaultFileErrorMessage`,
//     `AddAccountErrorMessage`) — except `Io`. That one's own sentence is
//     the unlock's ("Ferrum couldn't read that file."), and nothing that
//     comes through here reads a file. What it means depends on what was
//     being done, so each flow says its own: a change, that the vault
//     could not be saved (rule 2a); an import, the same with "nothing was
//     imported" (`ImportFailureMessage`); anything else — an export, Show
//     QR, a code or link being read, none of which saves the vault and
//     none of which the core answers with `Io` today — the caller's own
//     sentence for "that did not work" (rule 5), and never that the vault
//     could not be saved.
//  2a. **A change has a mapper of its own** (`message(forChange:…)`,
//     2026-12-13), for the two things that mean something else there. A
//     save that failed — `Io`, or the core's fixed text for a save that
//     did not read back (`FailedSave`) — says `couldNotSaveVault`. And the
//     core refusing the change with a `Malformed` this app has no
//     sentence for says `couldNotMakeChange`: rule 2 reads that as "This
//     file's contents don't look right.", and no file is involved in
//     adding an account or moving a star. Every other rule is the same.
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
        if error is CoreBrokeOff {
            // The core broke the call off (`CoreBoundary.swift`). One
            // fixed sentence, which promises nothing about what became of
            // the call — the core did not say.
            return brokeOff
        }
        if let vaultError = error as? FfiVaultError {
            if case .Io = vaultError {
                // Not "couldn't read that file" — nothing here reads one —
                // and not "couldn't save your vault": that is a change's
                // to say (`message(forChange:…)`) and an import's. What
                // comes through here otherwise saves nothing, so this is
                // the caller's own sentence for something that did not
                // work.
                return unexpected
            }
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

    /// The sentence to show when a *change* failed — adding an account,
    /// editing or deleting one, a star, a new order, the next
    /// counter-based code — or `nil` to show nothing.
    ///
    /// As `message(for:…)`, but for two cases. A save that failed
    /// (`FailedSave`) says `couldNotSaveVault` — here and in an import,
    /// and nowhere else. And the core refusing the change with a
    /// `Malformed` that is neither that nor a field over its length
    /// (`EntryFieldLimit`, which names the field) is a refusal this app
    /// has no sentence of its own for — a draft the core will not take,
    /// say: it is said as `couldNotMakeChange`, which does not say why
    /// (the shell does not know) and in particular does not say the vault
    /// could not be saved. The same as Android's `forChangeError`.
    static func message(
        forChange error: Error,
        notAuthenticated: String = VaultSessionError.authenticationFailed.message,
        otherwise unexpected: String
    ) -> String? {
        if let vaultError = error as? FfiVaultError {
            if FailedSave.isOne(vaultError) {
                // A write that failed, and a save whose sealed bytes did
                // not read back. The core writes nothing in either case
                // and leaves its memory as it was, so "nothing was
                // changed" is its guarantee, not a hope.
                return couldNotSaveVault
            }
            if case .Malformed(let refusal) = vaultError, EntryFieldLimit.named(inCoreRefusal: refusal) == nil {
                // The core refusing what it was given is not a failed
                // save. Compared, never shown: nothing of `refusal` is in
                // the sentence (I2).
                return couldNotMakeChange
            }
        }
        return message(for: error, notAuthenticated: notAuthenticated, otherwise: unexpected)
    }

    // MARK: The sentences that are the same on every screen

    /// A call the core broke off, wherever there is a place to say it
    /// (owner's decision, 2026-12-13). The whole of it: nothing is added,
    /// and nothing of what the core said is in it. The same words as
    /// Android.
    static let brokeOff = "Something went wrong. Try again."

    /// A save that failed, outside an import: adding an account, editing
    /// or deleting one, a star, a new order, the next counter-based code.
    /// The same words as Android. (An import says "…Nothing was imported."
    /// — `ImportChoicesText.couldNotSaveVault`.)
    static let couldNotSaveVault = "Ferrum couldn't save your vault. Nothing was changed."

    /// A change the core refused for a reason this app has no sentence of
    /// its own for (`message(forChange:…)`). True whatever the reason was:
    /// each of the six calls it is said for either refuses before it
    /// touches the vault or fails its save — and the core makes a change
    /// on a copy and puts it in place only once the save has gone through
    /// (core `3459713`), so a failed save has not touched the vault in
    /// memory either. One of the core's own errors from them always leaves
    /// the vault as it was. (A call the core broke off is not one of its
    /// errors, promises nothing, and is said as `brokeOff`.) The same words
    /// as Android.
    static let couldNotMakeChange = "Ferrum couldn't make that change. Nothing was changed."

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

/// Which of the core's errors mean "the vault could not be saved" — and
/// only those. Two things:
///
/// - `Io`: the write itself failed;
/// - `Malformed` carrying the core's one fixed text for a save whose
///   newly sealed bytes did not read back as the vault that was meant
///   (the core checks before it writes, and then writes nothing).
///
/// Every other `Malformed` is the core refusing what it was handed — a
/// file that is not one of its own, a draft it will not take, a field over
/// its length — and must not read "couldn't save". As for the other fixed
/// texts the shell knows (`EntryFieldLimit`, `ImportLimitRefusal`): the
/// text is compared, whole, and nothing else is done with it (I2, I3).
enum FailedSave {
    /// The core's text for a save that did not read back
    /// (`SEAL_VERIFICATION_FAILED` in `core/ffi`).
    static let readBackCoreText =
        "the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged"

    static func isOne(_ error: FfiVaultError) -> Bool {
        switch error {
        case .Io:
            return true
        case .Malformed(let text):
            return text == readBackCoreText
        default:
            return false
        }
    }
}
