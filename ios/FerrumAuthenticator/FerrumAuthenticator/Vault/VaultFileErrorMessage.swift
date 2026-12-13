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
//  Sprint S6: adds the third-party importers' own cases (FR-IM-4/FR-IM-5).
//  `.CxfMalformed`/`.AegisMalformed`/`.TwoFasMalformed`/`.ProtonMalformed`
//  each drop their `detail` string for the same reason `.Malformed` does —
//  it echoes the picked file's own JSON text, which is exactly the "wrong
//  file on the wrong row" case this sprint's task calls out (e.g. picking a
//  `.ferrumvault` file on the Aegis row): the message must still be
//  specific ("this doesn't look like an Aegis export"), just not built out
//  of the file's own content. `.AegisEncrypted`/`.TwoFasEncrypted`/
//  `.ProtonPasswordProtected` point the user at that app's own "export
//  without encryption"/password-removal step, matching those three
//  `VaultHandleProtocol` doc comments exactly (I4: no second KDF/cipher
//  scheme added here to read them directly).
//
//  2026-12-11 (core c4fd747): the core gained `FfiVaultError.Locked` — the
//  handle was locked before the call, or under it. That one case has no
//  sentence: `message(for:)` returns `nil` for it, and so returns an
//  optional. Whoever is told "locked" is already looking at the Lock
//  screen, which says all there is to say; nothing else may appear, least
//  of all "couldn't open your vault". Making it `nil` here, rather than a
//  check each caller has to remember, is what makes that true at every
//  catch site at once. (The core also stopped putting anything from the
//  input into an error's text, and several payloads are now always empty;
//  nothing here ever showed them, so nothing here changes for that.)
//
//  2026-12-12 (the import that asks): two new cases, `NoImportWaiting` and
//  `WrongNumberOfChoices`, from `resolveImport`. Both mean the same to the
//  person holding the phone and share one sentence.
//
//  2026-12-12: `addEntry` and `updateEntry` refuse a text field over its
//  length limit (`FORMAT.md` §3a) as `Malformed` carrying one of the
//  core's four fixed length texts. Those four have sentences of their own
//  here — nothing about a file is wrong when a name is too long. Which
//  field it was is read by whole-text comparison (`EntryFieldLimit
//  .named(inCoreRefusal:)`); the text is still never shown, and every
//  other `Malformed` keeps the sentence it had.
//

import Foundation

enum VaultFileErrorMessage {
    /// The fixed sentence for `error`, or `nil` for `Locked`: show nothing.
    static func message(for error: FfiVaultError) -> String? {
        switch error {
        case .Locked:
            return nil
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
        case .Malformed(let refusal):
            // Compared, never shown: see the note at the top.
            switch EntryFieldLimit.named(inCoreRefusal: refusal) {
            case .issuer?:
                return "The issuer is too long for Ferrum (255 characters at most)."
            case .account?:
                return "The account name is too long for Ferrum (255 characters at most)."
            case .note?:
                return "The note is too long for Ferrum (4,096 characters at most)."
            case .secretKey?:
                return "The secret key is too long for Ferrum (1,024 characters at most)."
            case nil:
                return "This file's contents don't look right."
            }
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
        case .NotApplicableForHotp:
            // `VaultHandle.nextCode(entryId:)` throws this for an HOTP
            // entry. The shell (iOS and Android) no longer calls
            // `nextCode` at all, since FR-CD-4's next-code preview was
            // removed per direct user request — handled here only to keep
            // this switch exhaustive over `FfiVaultError`.
            return "That account doesn't have a time-based next code to show."
        case .NotApplicableForTotp:
            // `VaultHandle.generateHotpCode(entryId:)` throws this for a
            // TOTP entry. Not expected to surface in the UI once the
            // shell only calls it from an HOTP-specific action, but every
            // `FfiVaultError` case gets a fixed, non-interpolated message
            // here regardless (I2).
            return "That account's code can't be regenerated this way."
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
        case .CxfMalformed:
            return "This doesn't look like a Credential Exchange (CXF) file."
        case .AegisMalformed:
            return "This doesn't look like an Aegis export file."
        case .AegisEncrypted:
            return "This Aegis export is encrypted. In Aegis, export again and choose the option without encryption, then import that file."
        case .TwoFasMalformed:
            return "This doesn't look like a 2FAS backup file."
        case .TwoFasEncrypted:
            return "This 2FAS backup is password-protected. In 2FAS, create a backup without a password, then import that file."
        case .ProtonMalformed:
            return "This doesn't look like a Proton Authenticator export file."
        case .ProtonUnsupportedVersion:
            return "This Proton Authenticator export was made by a version Ferrum doesn't support yet."
        case .ProtonPasswordProtected:
            return "This Proton Authenticator export is password-protected. In Proton Authenticator, export again without a password, then import that file."
        case .NoImportWaiting, .WrongNumberOfChoices:
            // An import that was waiting for the user's choices is no
            // longer there to be carried out — something else changed the
            // vault meanwhile — or was answered wrongly. Either way it has
            // to be started again from the file. (The two counts in
            // `WrongNumberOfChoices` are the core's own; they say nothing
            // a person can use, and are not shown.)
            return ImportChoicesText.interrupted
        }
    }
}
