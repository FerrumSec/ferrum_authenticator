//
//  VaultFileErrorMessage.swift
//  FerrumAuthenticator
//
//  Sprint S5: every FFI call this sprint added (`exportToPassphrase`,
//  `importFerrumvault`, `importGoogleMigration`, `importPlainOtpauthList`)
//  throws the same `FfiVaultError` enum, so one mapper covers all of
//  Export and Import rather than each screen inventing its own partial
//  switch. Same spirit as `AddAccountErrorMessage`: pure string mapping
//  over an already-structured error the core produced — no parsing here
//  (invariant I3).
//
//  FR-IM-1's acceptance test is specifically that a wrong passphrase "fails
//  without the user thinking something got corrupted" — `.WrongPassphrase`
//  below is worded to make that distinction explicit (bad passphrase, not
//  a damaged file), separately from `.Tampered` (which *is* a corruption/
//  tamper signal).
//

import Foundation

enum VaultFileErrorMessage {
    static func message(for error: FfiVaultError) -> String {
        switch error {
        case .WrongPassphrase:
            return "That passphrase doesn't open this file. Nothing in your vault has changed — check the passphrase and try again."
        case .Tampered:
            return "This file looks like it was modified or damaged after it was exported. Ferrum won't import it."
        case .UnsupportedVersion(let version):
            return "This file (format version \(version)) was made by a version of Ferrum this app doesn't support yet."
        case .UnsupportedFormat(let detail):
            return "This doesn't look like a Ferrum vault file (\(detail))."
        case .UnsupportedCipher(let detail):
            return "This file uses an encryption method this version of Ferrum doesn't support (\(detail))."
        case .NoPassphraseSlot:
            return "This file wasn't protected with a passphrase, so Ferrum can't open it here."
        case .Malformed(let detail):
            return "This file's contents don't look right (\(detail))."
        case .Kdf(let detail):
            return "Ferrum couldn't derive a key from that passphrase (\(detail))."
        case .InvalidKeyLength:
            return "Ferrum couldn't open the vault — its key is the wrong length. Try unlocking the app again."
        case .Io(let detail):
            return "Ferrum couldn't read that file (\(detail))."
        case .EntryNotFound:
            return "That account couldn't be found."
        case .CodeGeneration(let detail):
            return "Ferrum couldn't generate a code (\(detail))."
        case .PassphraseTooShort(let min, let got):
            return "Passphrase must be at least \(min) characters — this one has \(got)."
        case .MigrationMalformed(let detail):
            return "That QR code's data doesn't look right (\(detail))."
        case .MigrationWrongScheme(let scheme):
            return "A \"\(scheme)://\" link isn't a Google Authenticator export code."
        case .MigrationMissingData:
            return "That QR code is missing its export data."
        case .MigrationInvalidBase64:
            return "That QR code's export data isn't valid — try scanning it again."
        case .MigrationInvalidProtobuf:
            return "That QR code's export data couldn't be read — try scanning it again."
        }
    }
}
