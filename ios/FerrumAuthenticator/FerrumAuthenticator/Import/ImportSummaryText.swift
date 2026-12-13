//
//  ImportSummaryText.swift
//  FerrumAuthenticator
//
//  Sprint S5: pure string formatting for every import screen's result
//  display — merge counts, the Google migration "n of m" progress line,
//  the unsupported-algorithm callout (FR-IM-2), and the bad-line callout
//  (FR-IM-3) — pulled out of the views themselves so each is testable
//  without standing up a live SwiftUI view, same spirit as
//  `CodeFormatting`/`AddAccountErrorMessage`.
//
//  2026-12-12: an import's result no longer carries a report of its own —
//  it carries an outcome, which is a report only once the import has been
//  carried out (`ImportChoices.swift`). The two small records below are
//  what a result screen is built from in either case: the report, from
//  the import itself or from the resolve that followed the user's choices,
//  with what the first call found that could not be used at all.
//

import Foundation

/// A pasted list or an Ente export, once imported: the report and the
/// lines that could not be read.
struct FinishedListImport: Equatable {
    var report: FfiMergeReport
    var badLines: [FfiBadLine]
}

/// A Ferrum backup, a CXF file or another app's export, once imported: the
/// report, how many entries the file held, and the ones that were left out
/// — which took no part in the import and are in none of the report's
/// counts.
struct FinishedFileImport: Equatable {
    var report: FfiMergeReport
    var total: UInt32
    var skipped: [FfiImportWarning]
}

/// What the "Last import finished" card (`s7_result`) shows — the shared
/// `FfiMergeReport` counts every import source produces, plus the two
/// source-specific callouts (`s7` itself has no room for these, so they're
/// appended as extra lines, not squeezed into the three-column layout).
struct ImportOutcome: Equatable {
    var sourceTitle: String
    var report: FfiMergeReport
    /// Accounts of scanned Google Authenticator codes that were left out.
    var unsupportedCount: UInt32 = 0
    /// Lines of a pasted or Ente list that could not be read.
    var badLineCount: Int = 0
    /// Entries of a backup, a CXF file or another app's export that were
    /// left out, of `totalSeen` the file held. They took no part in the
    /// import and are not in `report`.
    var skippedCount: Int = 0
    var totalSeen: UInt32 = 0
    /// What that file's entries are called: accounts in a Ferrum backup,
    /// credentials in another app's export.
    var fileHolds: ImportSummaryText.FileEntries = .credentials

    /// The lines under the three numbers, in the order the card shows
    /// them.
    var callouts: [String] {
        var lines: [String] = []
        if let unsupported = ImportSummaryText.unsupportedCallout(count: unsupportedCount) {
            lines.append(unsupported)
        }
        if let badLines = ImportSummaryText.badLinesCallout(count: badLineCount) {
            lines.append("\(badLines) and \(badLineCount == 1 ? "was" : "were") skipped.")
        }
        if let skipped = ImportSummaryText.skippedCallout(count: skippedCount, totalSeen: totalSeen, of: fileHolds) {
            lines.append(skipped)
        }
        return lines
    }
}

// The rows of a file import name accounts — the user's own data, shown on
// the result screen and nowhere else. The record describes itself by its
// counts only, also to `dump` and the debugger's summary.
extension FinishedFileImport: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String { "FinishedFileImport(\(skipped.count) left out of \(total))" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }
}

enum ImportSummaryText {
    /// The three-number merge summary every import source shows
    /// ("3 added · 1 updated · 1 skipped").
    static func countsLine(_ report: FfiMergeReport) -> String {
        "\(report.added) added \u{b7} \(report.updated) updated \u{b7} \(report.skipped) skipped"
    }

    /// FR-IM-2's callout for the accounts of a scanned Google
    /// Authenticator code that were left out — `nil` when there's nothing
    /// to call out, so the view can decide whether to show a line at all
    /// rather than every caller re-checking `> 0`.
    ///
    /// It used to say they "use an unsupported algorithm". The core's
    /// count is of every record left out, for any reason — a type, an
    /// algorithm or a digit count this app does not support, no secret, a
    /// name or a secret over its length limit — and does not tell them
    /// apart, so neither does this.
    ///
    /// Nor does it say "in this code": the count it is given is also the
    /// running total over every code of a batch scanned so far.
    static func unsupportedCallout(count: UInt32) -> String? {
        guard count > 0 else { return nil }
        if count == 1 {
            return "1 account could not be imported."
        }
        return "\(count) accounts could not be imported."
    }

    /// FR-IM-3's bad-line count callout, shown alongside (not instead of)
    /// every individual `FfiBadLine`'s own line number and reason.
    static func badLinesCallout(count: Int) -> String? {
        guard count > 0 else { return nil }
        let noun = count == 1 ? "line" : "lines"
        return "\(count) \(noun) couldn't be read"
    }

    /// One bad line's own row text — "Line 4: reason".
    static func badLineDescription(_ badLine: FfiBadLine) -> String {
        "Line \(badLine.lineNumber): \(badLine.reason)"
    }

    /// FR-IM-2's "n of m" progress line — `nil` when the scanned code
    /// carried no batch info at all (a single-code export has neither
    /// `batchSize` nor a meaningful index), since "1 of nil" would be
    /// nonsensical rather than just omitted.
    static func scanProgress(scannedCount: Int, batchSize: UInt32?) -> String? {
        guard let batchSize, batchSize > 0 else { return nil }
        return "Scanned \(scannedCount) of \(batchSize) codes"
    }

    // MARK: Sprint S6 — third-party importers (FR-IM-4/FR-IM-5)

    /// What the entries of an imported file are called where they are
    /// counted: a Ferrum backup holds accounts; another app's export, or a
    /// CXF file, holds credentials.
    enum FileEntries: Equatable, Sendable {
        case accounts
        case credentials
    }

    /// The count of a file's entries that were left out, of all it held —
    /// "1 of 3 accounts was skipped." The per-item
    /// `skippedItemDescription` below names the reason for each one (HOTP
    /// in a CXF file, an unsupported algorithm, a Steam Guard entry, a
    /// digit count no code can come from, …); this is the "not buried"
    /// count alongside them.
    ///
    /// The noun is the plural in every case — it is "of {total}" of them —
    /// and the verb goes by how many were skipped. (Until 2026-12-12 one
    /// skipped read "1 of 2 credential was skipped.", for a Ferrum backup
    /// too.)
    static func skippedCallout(count: Int, totalSeen: UInt32, of entries: FileEntries) -> String? {
        guard count > 0 else { return nil }
        let noun: String
        switch entries {
        case .accounts:
            noun = "accounts"
        case .credentials:
            noun = "credentials"
        }
        return "\(count) of \(totalSeen) \(noun) \(count == 1 ? "was" : "were") skipped."
    }

    /// `skippedCallout` for another app's export or a CXF file.
    static func skippedCredentialsCallout(count: Int, totalSeen: UInt32) -> String? {
        skippedCallout(count: count, totalSeen: totalSeen, of: .credentials)
    }

    /// What a file's result screen says when nothing was left out.
    static func nothingSkipped(of entries: FileEntries) -> String {
        switch entries {
        case .accounts:
            return "Every account imported without a problem."
        case .credentials:
            return "Every credential imported without a problem."
        }
    }

    /// One skipped item's own row text — "<context>: <reason>". `context`
    /// is always a safe label the core already vetted (an index or display
    /// name, per `FfiImportWarning`'s own doc comment) — this never
    /// receives a raw record or secret (invariant I2).
    static func skippedItemDescription(_ warning: FfiImportWarning) -> String {
        "\(warning.context): \(warning.reason)"
    }
}
