//
//  CoreBoundary.swift
//  FerrumAuthenticator
//
//  The one rule for a call the core breaks off (owner's decision,
//  2026-12-13: "say so, and stay open").
//
//  A call into the core ends in one of three ways: its answer; one of the
//  core's own errors, which the call declares (`FfiVaultError`,
//  `FfiParseError`, `FfiOtpError`); or — if the core panicked under it —
//  the generated binding's own internal error. That third thing is not an
//  answer of the core's. It carries the panic's text, which can be
//  anything the core had in hand when it gave up, and its type is private
//  to the generated file: nothing in the shell can name it, and the only
//  way anything in the shell could get at its text is by asking the error
//  to describe itself.
//
//  The rule, `Core.answering`: a call the core breaks off ends as
//  `CoreBrokeOff`, which carries nothing. The error that arrived is
//  dropped where it is caught — not read, not described, not kept as a
//  cause, not logged. Everything downstream is then ordinary: the screen
//  where it happened says one fixed sentence (`VaultFailureMessage
//  .brokeOff`; an import says its own two), the vault stays unlocked, and
//  the next call is made as usual — the core recovers its own lock after a
//  panic.
//
//  **Every call goes through it, in three places and no others:**
//
//  - `VaultSession.onOpenVault` and `VaultSession.offMainActor`, the two
//    ways every method of the vault handle is called (the session is the
//    only thing that holds a handle);
//  - `VaultSession.unlock`, for the call that opens the vault — where a
//    broken-off open is, on purpose, *not* one of the core's errors: an
//    unlock reads those for evidence that a vault can never be opened,
//    and a call that was broken off is evidence of nothing;
//  - the functions below, for the core's free functions (a link, a typed
//    entry, a preview code, a passphrase's strength).
//
//  **What keeps that so, and what does not.** Nothing in the language:
//  the binding is compiled into the app's own module, so any file can call
//  it, and no access level stands in the way. What there is, is
//  `CoreBoundaryTests`, which reads the shell's own sources — no file but
//  this one names a free function of the binding (called, referred to, or
//  through the module's name), no file but `VaultSession.swift` makes,
//  names or opens a handle, the session calls a handle only inside its
//  two funnels, and no file asks an error to describe itself, puts one —
//  or the text one carries — into text, or writes to a log or to standard
//  error. That is a guard against a mistake made in passing, not a proof:
//  a test that reads text can be written around (its own header lists
//  how). There is no build step to hang such a
//  check on, and no pipeline; this is what the project has, and a review
//  of any change to how the core is called is still what decides.
//
//  **What cannot be caught, and is not worked around.** The binding
//  generates a call that declares no error with `try!`: a panic under it
//  ends the process, and nothing written in Swift can stand in between.
//  The rule above does not reach these, and none of them is "say so and
//  stay open":
//
//  - three of the core's own calls: `VaultHandle.lock()`,
//    `passphraseStrength(passphrase:)` and `ferrumVersion()` (which the
//    shell does not call);
//  - the handle's own clone — made by the binding for *every* method
//    call on a handle, before the call — and its release;
//  - the binding's buffers: one is allocated in the core for every string
//    and every run of bytes passed in (a draft's fields, a link, a
//    passphrase, an import's text, a key) and one is released for every
//    string or run of bytes that comes back. So even a call that is under
//    the rule has these two steps on either side of it that are not.
//
//  A trap there does one more thing a caught panic never does: Swift
//  reports the error that `try!` met, and with it the panic's own text,
//  to standard error and into the crash report the system keeps (and
//  hands on, if the owner of the phone has agreed to share diagnostics).
//  Nothing in the shell can prevent that either. The steps in the last
//  two items do no work on a secret — they copy and free — and a panic in
//  them would be the allocator's; the three calls in the first are the
//  ones that touch the vault or a passphrase.
//
//  All of them are called here as they are. Making the three calls
//  catchable is a change to the core's surface (a call that can fail is
//  generated as one that throws); keeping a panic's text out of a crash
//  report is the core's to do as well (what it panics with), not the
//  shell's.
//

import Foundation

/// A call the core broke off instead of answering. It carries nothing: not
/// the panic's text, not which call it was.
struct CoreBrokeOff: Error, Equatable, Sendable {}

enum Core {
    /// **The one rule for every call into the core.** Runs `call` — one
    /// call into the core, whose own errors are of type `declared`. An
    /// answer is returned, one of the core's errors is thrown on as it is,
    /// and anything else — which can only be the binding's internal error,
    /// that is, a panic — ends as `CoreBrokeOff`.
    ///
    /// The error caught in the last branch is dropped there, unnamed: it
    /// is never bound to a variable, so there is nothing for a later edit
    /// to describe, pass on or log by accident.
    static func answering<Answer, Declared: Error>(
        _ declared: Declared.Type, _ call: () throws -> Answer
    ) throws -> Answer {
        do {
            return try call()
        } catch let known as Declared {
            throw known
        } catch is CoreBrokeOff {
            // A funnel inside a funnel: already said.
            throw CoreBrokeOff()
        } catch {
            throw CoreBrokeOff()
        }
    }

    // MARK: The core's free functions

    /// Reads an `otpauth://` link — a scanned code, or a link another app
    /// sent. The same call for both.
    static func entryDraft(fromLink uri: String) throws -> FfiEntryDraft {
        try answering(FfiParseError.self) { try parseOtpauth(uri: uri) }
    }

    /// Checks an account typed by hand.
    static func entryDraft(
        otpType: FfiOtpType,
        issuer: String?,
        account: String,
        secretBase32: String,
        algorithm: FfiAlgorithm,
        digits: UInt32,
        periodSecs: UInt64?,
        counter: UInt64?
    ) throws -> FfiEntryDraft {
        try answering(FfiParseError.self) {
            try validateManualEntry(
                otpType: otpType, issuer: issuer, account: account, secretBase32: secretBase32,
                algorithm: algorithm, digits: digits, periodSecs: periodSecs, counter: counter
            )
        }
    }

    /// The code Confirm entry shows before the account is saved.
    static func previewCode(params: FfiCodeParams, unixTime: UInt64) throws -> FfiCode {
        try answering(FfiOtpError.self) { try generate(params: params, unixTime: unixTime) }
    }

    /// How strong an export passphrase is. **Cannot be caught**: the core
    /// declares no error for it, so the binding calls it with `try!` (see
    /// the note at the top). Here so that it, too, is called from this
    /// file only.
    static func strength(ofPassphrase passphrase: String) -> FfiPassphraseStrength {
        passphraseStrength(passphrase: passphrase)
    }
}
