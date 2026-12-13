//
//  ImportStartGate.swift
//  FerrumAuthenticator
//
//  Whether an import may be started from a screen right now — asked in the
//  button's own action, not left to how the button was last drawn.
//
//  Every import screen disables its button while an import is in flight.
//  But "disabled" is a property of the last frame that was drawn, and a
//  tap can arrive before the next one: the five importers that do not
//  derive a key call the core synchronously, on the main actor, so a tap
//  made while one of them runs waits in the queue and is delivered the
//  moment it returns — to a button that still looks enabled. On the
//  pasted-list screen that second tap used to import the field the first
//  had just emptied; and an import of nothing is still an import: it ended
//  the one that was waiting for the user's choices and left "0 added"
//  under a choices screen whose every answer was "interrupted" (found in
//  review, 2026-12-12).
//
//  So each screen keeps one of these and asks it first. An import is not
//  started while another is in flight, **nor while one is waiting for the
//  user's choices** — starting any import ends the one that waits
//  (`VaultSession`'s import methods).
//
//  The whole decision is here, not half of it: what the screen has to
//  import *from* is part of whether it may start (`Source` — a pasted list
//  with nothing in it, or an empty passphrase, is nothing to start on), so
//  a screen's action is one call, `begin(with:)`, and its button is
//  disabled by the same question asked without starting anything,
//  `canBegin(with:)`. There is no other way to start: a screen cannot ask
//  half the question.
//
//  No UI, no core call: tested without a device (`ImportStartGateTests`).
//

import Foundation

struct ImportStartGate: Equatable {
    /// An import call is in flight.
    private(set) var isImporting = false
    /// An import this screen started is waiting for the user's choices.
    private(set) var isAwaitingChoices = false
    /// What came of the last import this screen started is on it: its
    /// result, or the core's reason for there being none. Decides nothing
    /// about what may be started; it is what a link from another app
    /// waits for, with the two above (`ImportDesk`, `ImportActivity`).
    private(set) var showsOutcome = false

    /// Nothing can be started from this screen now.
    var isBusy: Bool { isImporting || isAwaitingChoices }

    /// What a screen has to import from, as its action finds it at that
    /// moment.
    enum Source: Equatable {
        /// The pasted-list field. Spaces and line breaks alone are nothing
        /// to import — which is what the field holds once an import has
        /// taken the list.
        case pastedList(String)
        /// A backup's passphrase field, with a file picked. Empty is
        /// nothing to try; anything else is the core's to judge.
        case passphrase(String)
        /// A file that has just come back from the picker.
        case pickedFile
        /// A code the camera has just reported.
        case scannedCode

        /// Whether there is anything there to start an import on.
        var isSomething: Bool {
            switch self {
            case .pastedList(let text):
                return !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            case .passphrase(let text):
                return !text.isEmpty
            case .pickedFile, .scannedCode:
                return true
            }
        }
    }

    /// Whether an import could be started on `source` now — what a button
    /// is disabled by. Changes nothing.
    func canBegin(with source: Source) -> Bool {
        !isBusy && source.isSomething
    }

    /// Starts an import on `source` if one may be started: `true`, and an
    /// import is then in flight until `imported()`, `failed(_:)`,
    /// `stopped()` or `asked()`. `false` — and nothing changed — while one
    /// is in flight or waiting, and when `source` holds nothing to import.
    /// **The one way in**: a screen's action calls this and nothing else
    /// before it calls the core.
    mutating func begin(with source: Source) -> Bool {
        guard canBegin(with: source) else { return false }
        isImporting = true
        // What an earlier import left on this screen is replaced by what
        // comes of this one.
        showsOutcome = false
        return true
    }

    /// The import call came back with a report, which the screen now
    /// shows: nothing is in flight and nothing waits.
    mutating func imported() {
        guard isImporting else { return }
        isImporting = false
        showsOutcome = true
    }

    /// The import did not happen, for `error`: nothing is in flight and
    /// nothing waits. What the screen then says came of the import only
    /// if `error` is the core's answer to its call
    /// (`isTheCoresAnswer`).
    mutating func failed(_ error: Error) {
        guard isImporting else { return }
        isImporting = false
        showsOutcome = Self.isTheCoresAnswer(error)
    }

    /// The attempt ended with nothing of the core's to show: what was
    /// picked could not be read as text, or the screen had been left
    /// when the call came back. Nothing is in flight and nothing waits.
    mutating func stopped() {
        isImporting = false
    }

    /// The import call came back with questions: nothing is in flight, and
    /// the import waits until `choicesEnded(_:)`.
    mutating func asked() {
        isImporting = false
        isAwaitingChoices = true
        showsOutcome = false
    }

    /// The choices screen has ended, in `end`. An import that was carried
    /// out, and one that failed, leave something on the screen that
    /// started it; one the user backed out of leaves nothing. (Each of
    /// these four does nothing unless there is something for it to end: a
    /// call in flight for the three above, a wait for this one.)
    mutating func choicesEnded(_ end: ImportChoicesEnd) {
        guard isAwaitingChoices else { return }
        isAwaitingChoices = false
        switch end {
        case .imported, .failed:
            showsOutcome = true
        case .cancelled:
            showsOutcome = false
        }
    }

    /// Whether `error` is what the core answered an import call with, and
    /// there is something to say about it: one of the core's own errors,
    /// or the call having been broken off. Not the shell's own steps
    /// before the core is called — a file it could not read, a text over
    /// the size limit — and not a vault that locked under the call, which
    /// is said as nothing at all.
    static func isTheCoresAnswer(_ error: Error) -> Bool {
        if VaultFailureMessage.isLocked(error) {
            return false
        }
        return error is FfiVaultError || error is CoreBrokeOff
    }
}

extension ImportStartGate: ImportScreenState {
    /// The screen has been left. What came of its last import is not on
    /// a screen any more.
    mutating func left() {
        showsOutcome = false
    }

    /// The vault has locked. An import that was waiting went with it —
    /// the holder is told nothing, so neither is this screen
    /// (`WaitingImports.wipe`) — and nothing of an import is on a screen.
    /// (A call that is still in the core stays "in flight" until it comes
    /// back, as before: its answer is dropped, and nothing else may be
    /// started meanwhile.)
    mutating func vaultLocked() {
        isAwaitingChoices = false
        showsOutcome = false
    }
}

// A source carries what was typed — a list of setup links, a passphrase —
// for the length of one call. It is never kept, and it does not describe
// itself by it: only by which kind it is, also to `dump` and the
// debugger's summary.
extension ImportStartGate.Source: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String {
        switch self {
        case .pastedList:
            return "pastedList"
        case .passphrase:
            return "passphrase"
        case .pickedFile:
            return "pickedFile"
        case .scannedCode:
            return "scannedCode"
        }
    }

    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }
}
