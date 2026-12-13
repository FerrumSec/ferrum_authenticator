//
//  MigrationScan.swift
//  FerrumAuthenticator
//
//  What the Google Authenticator import keeps count of while its camera is
//  open, apart from the camera: which codes it has already dealt with, and
//  what the codes imported so far add up to. No UI and no core call —
//  tested without a device (`MigrationScanTests`).
//
//  Both were plain `@State` on the screen until 2026-12-12. They are
//  values of their own now because a scanned code can end in three ways
//  instead of one — imported, imported after the user chose which accounts
//  to keep, or not imported at all (the user went back from the choices,
//  or the import failed) — and two of those arrive later, from another
//  screen (`ImportChoicesView`).
//
//  `MigrationScan`, at the end, is the two together with the one rule the
//  screen used to keep itself — no code is taken while another is being
//  imported or is waiting for the user's choices — so that everything the
//  scanner decides about a code is decided, and tested, here. It also
//  closes a gap (found in review, 2026-12-12): a code whose import failed
//  outright — "try scanning it again", or the vault could not be saved —
//  used to stay marked as dealt with, so scanning it again did nothing
//  for as long as the screen was up. It is put aside like a code whose
//  choices were backed out of, and can be scanned again by the same rule.
//

import Foundation

/// Which scanned codes have been dealt with.
///
/// The camera reports a code many times a second for as long as it is in
/// view, so a code is imported once and then ignored. What is kept is a
/// hash of each code — Swift's own, per-process and not reversible — never
/// the code, which is every account's secret.
///
/// A code whose import was **put aside** — the user backed out of the
/// choices, or the import failed — was not imported, and can be scanned
/// again. But not at once: it is very likely still in front of the camera
/// when the user comes back, and importing it again that instant would put
/// the same questions straight back up. It is taken again once it has been
/// out of view for `outOfViewInterval` — the user looked away from it and
/// came back to it, which is what "scan it again" means.
struct MigrationScanLedger: Equatable {
    /// How long a code that was put aside has to be out of the camera's
    /// view before it is imported again.
    static let outOfViewInterval: TimeInterval = 2

    private var handled: Set<Int> = []
    /// When each code that was put aside was last seen.
    private var putAside: [Int: Date] = [:]

    /// Whether the code seen at `now` should be imported — and if so,
    /// records that it has been.
    mutating func shouldImport(_ code: Int, at now: Date) -> Bool {
        if handled.contains(code) {
            return false
        }
        if let lastSeen = putAside[code] {
            // Seen again: still in view, or back in view.
            putAside[code] = now
            guard now.timeIntervalSince(lastSeen) >= Self.outOfViewInterval else {
                return false
            }
            putAside[code] = nil
        }
        handled.insert(code)
        return true
    }

    /// The import of `code` did not happen: it may be scanned again, once
    /// it has been out of view.
    mutating func putAside(_ code: Int, at now: Date) {
        handled.remove(code)
        putAside[code] = now
    }
}

/// What the codes imported so far add up to.
struct MigrationImportProgress: Equatable {
    private(set) var totals = FfiMergeReport(added: 0, updated: 0, skipped: 0)
    /// Accounts of the scanned codes that were left out, for any reason.
    private(set) var unsupportedTotal: UInt32 = 0
    private(set) var scannedBatchIndexes: Set<UInt32> = []
    private(set) var batchSize: UInt32?

    /// Whether any code has been imported yet.
    var scannedAnyCode: Bool { !scannedBatchIndexes.isEmpty }

    /// Counts one code that has been imported: its report — from the
    /// import itself, or from the resolve that followed the user's choices
    /// — and what the scan itself found (the accounts it left out, and the
    /// code's place in its batch). A code whose import was put aside is
    /// never counted.
    mutating func count(report: FfiMergeReport, unsupported: UInt32, batchIndex: UInt32?, batchSize: UInt32?) {
        // No batch info at all (a single-code export): count it as the
        // one-and-only "code" scanned so the summary still reads sensibly.
        scannedBatchIndexes.insert(batchIndex ?? 0)
        self.batchSize = batchSize
        totals = FfiMergeReport(
            added: totals.added + report.added,
            updated: totals.updated + report.updated,
            skipped: totals.skipped + report.skipped
        )
        unsupportedTotal += unsupported
    }
}

/// Everything the scanner decides about a code the camera reports: whether
/// to import it, and what becomes of it afterwards.
///
/// One code at a time, and none while one is waiting for the user's
/// choices — the next import would end the one that waits. A code is
/// counted only once it has been imported. A code that was not imported,
/// for whatever reason — the import failed outright, it failed after the
/// choices, or the user went back from them — is put aside, and may be
/// scanned again once it has been out of the camera's view
/// (`MigrationScanLedger`).
struct MigrationScan: Equatable {
    /// What the scan of one code found, apart from its accounts: how many
    /// it left out, and the code's place in its batch.
    struct Findings: Equatable {
        var unsupported: UInt32
        var batchIndex: UInt32?
        var batchSize: UInt32?
    }

    private struct Waiting: Equatable {
        var code: Int
        var found: Findings
    }

    private(set) var progress = MigrationImportProgress()
    private var ledger = MigrationScanLedger()
    private var gate = ImportStartGate()
    /// The code that is waiting for the user's choices.
    private var waiting: Waiting?

    var isAwaitingChoices: Bool { gate.isAwaitingChoices }

    /// Whether the screen may be left by its own "Done" now. Not while a
    /// code is being imported, and not while one waits for the user's
    /// choices: the choices screen has just been pushed, or is about to
    /// be, and a "Done" that was tapped a moment earlier must not pop it —
    /// nor report totals that do not have that code in them. (Back is the
    /// system's and is not held up by this; an import that is waiting is
    /// then dropped like any other that is backed out of.)
    var mayFinish: Bool { !gate.isBusy }

    /// Whether to import the code (its hash) the camera reports at `now`.
    /// If so, an import is in flight until one of `imported`, `asked` and
    /// `failed` says how the call came back.
    mutating func begin(_ code: Int, at now: Date) -> Bool {
        // The gate first: a code that is only refused because another is
        // in flight or waiting has not been dealt with, and is not marked
        // as if it had.
        guard gate.canBegin(with: .scannedCode), ledger.shouldImport(code, at: now) else { return false }
        return gate.begin(with: .scannedCode)
    }

    /// The code was imported, with this report.
    mutating func imported(_ found: Findings, report: FfiMergeReport) {
        gate.imported()
        count(report, found)
    }

    /// The code's import asks which accounts to keep. Nothing has been
    /// imported; it is counted only if the choices end in an import.
    mutating func asked(_ code: Int, _ found: Findings) {
        gate.asked()
        waiting = Waiting(code: code, found: found)
    }

    /// The code's import ended in `error`, with no report. It is not
    /// counted and not dealt with: it may be scanned again once it has
    /// been out of view. Not imported — unless the core broke the call off
    /// (`CoreBrokeOff`) after its save had gone through: then the code's
    /// accounts are in the vault and only the numbers were lost, and a
    /// second scan skips the accounts the vault already has.
    mutating func failed(_ code: Int, at now: Date, with error: Error) {
        gate.failed(error)
        ledger.putAside(code, at: now)
    }

    /// The choices for the code that was waiting have ended. Returns what
    /// there is to say about it, if anything.
    mutating func choicesEnded(_ end: ImportChoicesEnd, at now: Date) -> String? {
        gate.choicesEnded(end)
        guard let waiting else { return nil }
        self.waiting = nil
        switch end {
        case .imported(let report):
            count(report, waiting.found)
            return nil
        case .failed(let message):
            ledger.putAside(waiting.code, at: now)
            return message
        case .cancelled:
            ledger.putAside(waiting.code, at: now)
            return nil
        }
    }

    private mutating func count(_ report: FfiMergeReport, _ found: Findings) {
        progress.count(
            report: report, unsupported: found.unsupported, batchIndex: found.batchIndex, batchSize: found.batchSize
        )
    }
}

extension MigrationScan: ImportScreenState {
    /// A code is being imported.
    var isImporting: Bool { gate.isImporting }
    /// What came of the last code's import is on the screen: its totals,
    /// or the core's reason for there being none.
    var showsOutcome: Bool { gate.showsOutcome }

    mutating func left() {
        gate.left()
    }

    mutating func vaultLocked() {
        gate.vaultLocked()
        waiting = nil
    }

    /// The scanner screen draws the totals and its "Done" button — from
    /// `progress` and from whether a code is in flight or waiting — and
    /// nothing else of this. Not the ledger: a code that was put aside and
    /// is still in view has its last-seen time moved on by every camera
    /// frame, and a screen redrawn for that is redrawn thirty times a
    /// second for nothing.
    func isDrawnDifferently(from other: MigrationScan) -> Bool {
        progress != other.progress || gate != other.gate
    }
}
