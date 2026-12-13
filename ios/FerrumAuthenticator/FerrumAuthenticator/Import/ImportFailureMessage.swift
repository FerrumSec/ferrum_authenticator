//
//  ImportFailureMessage.swift
//  FerrumAuthenticator
//
//  What the import screens say when an import does not happen. One mapper
//  for all six of them (a Ferrum backup, a pasted list, a scanned Google
//  export, CXF, Aegis / 2FAS / Proton, Ente), which each used to carry the
//  same three-branch `catch` and each ended it by showing whatever the
//  error called itself.
//
//  Fixed strings only (I2). In particular:
//
//  - nothing from the system's description of a file it could not open or
//    read — that text names the file and its folder;
//  - a vault that could not be saved says so ("Ferrum couldn't save your
//    vault. Nothing was imported."), not that a file could not be read;
//  - nothing when the vault locked under the import
//    (`VaultFailureMessage`'s first rule): `message(for:otherwise:)` is
//    `nil`, and the screen shows no error. Before, a locked vault read
//    "Couldn't read that file".
//

import Foundation

enum ImportFailureMessage {
    /// The file picker reported a failure.
    static let couldNotOpenFile = "Couldn't open that file."
    /// The picked file could not be read, for any reason of the system's.
    static let couldNotReadFile = "Couldn't read that file."
    static let notReadableText = "That file isn't readable text."
    static let couldNotImportList = "Ferrum couldn't import that list. Try again."
    static let couldNotReadScannedCode = "Ferrum couldn't read that QR code. Try scanning it again."
    /// The core broke an import's first call off. The same words as
    /// Android. (An answer that is broken off says "interrupted" —
    /// `ImportChoicesText.failure`.)
    ///
    /// Its second half states an outcome the core did not report: it is
    /// true unless the call broke off after its save had gone through —
    /// then the import is in the vault and only its report was lost — and
    /// the shell cannot tell which. Whether the sentence stays is the
    /// owner's open decision (`docs/FIXPLAN.md`); the screens show the
    /// vault as it next reads it either way (`VaultSession`, which reads
    /// the list again at once after a change the core broke off).
    static let couldNotFinishImport = "Ferrum couldn't finish this import. Nothing was imported."

    /// The sentence to show, or `nil` to show nothing (the vault locked).
    ///
    /// One case is this mapper's own (2026-12-12): `Io` from the core. In
    /// an import that is never about the picked file — the shell reads the
    /// file itself and hands the core bytes or text, and its own read
    /// failures are other errors, said above — it is the *vault* that
    /// could not be saved. It used to read "Ferrum couldn't read that
    /// file.", the general sentence for `Io`.
    ///
    /// Two more are its own since 2026-12-13. A call the core broke off
    /// says the import's sentence for it (`couldNotFinishImport`), not the
    /// one every other screen says. And an import the core refuses for one
    /// of its three limits says which (`ImportLimitRefusal`) — it used to
    /// be told that the file "doesn't look like" an export of its app.
    static func message(for error: Error, otherwise unexpected: String = couldNotReadFile) -> String? {
        if error is CoreBrokeOff {
            return couldNotFinishImport
        }
        if let vaultError = error as? FfiVaultError {
            // A write that failed, or a save that did not read back —
            // which arrives as `Malformed`, and used to be answered with
            // "This file's contents don't look right." whatever was being
            // imported (`FailedSave`).
            if FailedSave.isOne(vaultError) {
                return ImportChoicesText.couldNotSaveVault
            }
            if let limit = ImportLimitRefusal(vaultError) {
                return limit.message
            }
        }
        return VaultFailureMessage.message(for: error, otherwise: unexpected)
    }
}

/// The three limits every import is held to, as the core reports them, and
/// what the user is told for each (the same words as Android).
///
/// The core refuses an import of more than 8 MiB, one holding more than
/// 5,000 accounts, and one holding more than 5,000 lines or records it
/// could not use. None has an error of its own: each arrives as the
/// importer's "this is not one of my files" error — `Malformed` for a
/// pasted list, Ente's export and a `.ferrumvault` file; `AegisMalformed`,
/// `TwoFasMalformed`, `ProtonMalformed`, `CxfMalformed`;
/// `MigrationMalformed` for a Google Authenticator code — carrying one of
/// three fixed texts. So a perfectly good Aegis export of 5,001 accounts
/// was answered with "This doesn't look like an Aegis export."
///
/// As for a field over its length (`EntryFieldLimit.named(inCoreRefusal:)`):
/// the error's text is **compared**, whole, with the three, and nothing
/// else is done with it (I2, I3). A text that is not one of them gets the
/// error's own sentence as before. `ImportLimitRefusalCoreTests` puts
/// imports over the limits through the real core, so that a core that
/// changes a text fails the suite instead of quietly bringing the old
/// sentence back.
enum ImportLimitRefusal: CaseIterable, Equatable {
    /// The shell stops these first (`ImportSizeLimit`); this is the same
    /// sentence if the core ever does.
    case tooLarge
    case tooManyAccounts
    case tooManyUnusable

    /// The core's text for it.
    var coreText: String {
        switch self {
        case .tooLarge:
            return "the import is larger than the 8 MiB limit"
        case .tooManyAccounts:
            return "the import holds more than the limit of 5,000 accounts"
        case .tooManyUnusable:
            return "the import holds more than 5,000 lines or records that could not be used"
        }
    }

    var message: String {
        switch self {
        case .tooLarge:
            return ImportSizeLimit.tooLargeMessage
        case .tooManyAccounts:
            return "That is more than Ferrum will import at once (the limit is 5,000 accounts), so nothing was imported."
        case .tooManyUnusable:
            return "That has more than 5,000 lines or records Ferrum can't use, so nothing was imported."
        }
    }

    /// The limit `error` reports, or `nil` if it is not one of the three.
    /// The error's text is compared where it is bound and used for nothing
    /// else — not even handed to another name (`CoreBoundaryTests` holds
    /// every declared error's text to that).
    init?(_ error: FfiVaultError) {
        switch error {
        case .Malformed(let detail), .AegisMalformed(let detail), .TwoFasMalformed(let detail),
             .ProtonMalformed(let detail), .CxfMalformed(let detail), .MigrationMalformed(let detail):
            guard let limit = Self.allCases.first(where: { $0.coreText == detail }) else { return nil }
            self = limit
        default:
            return nil
        }
    }
}
