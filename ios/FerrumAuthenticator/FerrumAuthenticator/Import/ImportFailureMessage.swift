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

    /// The sentence to show, or `nil` to show nothing (the vault locked).
    ///
    /// One case is this mapper's own (2026-12-12): `Io` from the core. In
    /// an import that is never about the picked file — the shell reads the
    /// file itself and hands the core bytes or text, and its own read
    /// failures are other errors, said above — it is the *vault* that
    /// could not be saved. It used to read "Ferrum couldn't read that
    /// file.", the general sentence for `Io`.
    static func message(for error: Error, otherwise unexpected: String = couldNotReadFile) -> String? {
        if case .Io? = error as? FfiVaultError {
            return ImportChoicesText.couldNotSaveVault
        }
        return VaultFailureMessage.message(for: error, otherwise: unexpected)
    }
}
