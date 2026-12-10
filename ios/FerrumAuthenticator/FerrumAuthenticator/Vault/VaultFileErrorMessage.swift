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
//  Every case below is a fixed string, deliberately never interpolating an
//  error's own associated `detail`/`version`/`scheme` text (even though
//  Swift's generated `FfiVaultError` carries one on several cases) — this
//  matches Android's `FfiErrorMessages.forVaultError` discipline exactly,
//  for the same reason: `detail` on `.UnsupportedFormat`/`.UnsupportedCipher`
//  echoes the imported file's own `format`/`cipher` field verbatim, and
//  `.Malformed`'s wraps a JSON/base64 parser's error text, which can itself
//  echo a raw scalar value out of the file's own JSON — foreign/attacker-
//  controlled text that invariant I2 says must never reach UI text or a
//  log, the same way a scanned secret must not. `.PassphraseTooShort`'s
//  `min`/`got` are plain counts the core itself computed, not echoed input,
//  so those two are kept.
//

import Foundation

enum VaultFileErrorMessage {
    static func message(for error: FfiVaultError) -> String {
        switch error {
        case .WrongPassphrase:
            return "That passphrase doesn't open this file. Nothing in your vault has changed — check the passphrase and try again."
        case .Tampered:
            return "This file looks like it was modified or damaged after it was exported. Ferrum won't import it."
        case .UnsupportedVersion:
            return "This file was made by a version of Ferrum this app doesn't support yet."
        case .UnsupportedFormat:
            return "This doesn't look like a Ferrum vault file."
        case .UnsupportedCipher:
            return "This file uses an encryption method this version of Ferrum doesn't support."
        case .NoPassphraseSlot:
            return "This file wasn't protected with a passphrase, so Ferrum can't open it here."
        case .Malformed:
            return "This file's contents don't look right."
        case .Kdf:
            return "Ferrum couldn't derive a key from that passphrase."
        case .InvalidKeyLength:
            return "Ferrum couldn't open the vault — its key is the wrong length. Try unlocking the app again."
        case .Io:
            return "Ferrum couldn't read that file."
        case .EntryNotFound:
            return "That account couldn't be found."
        case .CodeGeneration:
            return "Ferrum couldn't generate a code."
        case .PassphraseTooShort(let min, let got):
            return "Passphrase must be at least \(min) characters — this one has \(got)."
        case .MigrationMalformed:
            return "That QR code's data doesn't look right."
        case .MigrationWrongScheme:
            return "That link isn't a Google Authenticator export code."
        case .MigrationMissingData:
            return "That QR code is missing its export data."
        case .MigrationInvalidBase64:
            return "That QR code's export data isn't valid — try scanning it again."
        case .MigrationInvalidProtobuf:
            return "That QR code's export data couldn't be read — try scanning it again."
        }
    }
}
