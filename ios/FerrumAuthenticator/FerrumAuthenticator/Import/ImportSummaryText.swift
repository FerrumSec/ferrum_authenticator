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

import Foundation

enum ImportSummaryText {
    /// The three-number merge summary every import source shows
    /// ("3 added · 1 updated · 1 skipped").
    static func countsLine(_ report: FfiMergeReport) -> String {
        "\(report.added) added \u{b7} \(report.updated) updated \u{b7} \(report.skipped) skipped"
    }

    /// FR-IM-2's unsupported-algorithm callout — `nil` when there's
    /// nothing to call out, so the view can decide whether to show a line
    /// at all rather than every caller re-checking `> 0`.
    static func unsupportedCallout(count: UInt32) -> String? {
        guard count > 0 else { return nil }
        if count == 1 {
            return "1 account uses an unsupported algorithm and was skipped."
        }
        return "\(count) accounts use an unsupported algorithm and were skipped."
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

    /// The third-party importers' (`FfiThirdPartyImportResult`) own
    /// skipped-credential callout — distinct wording from
    /// `unsupportedCallout` above (that one is Google migration's
    /// unsupported-*algorithm* case specifically) since here "skipped"
    /// covers several reasons (HOTP in a CXF file, an unsupported algorithm,
    /// a Steam Guard entry, …) — the per-item `skippedItemDescription`
    /// below is what names the actual reason for each one; this is just the
    /// "not buried" count callout alongside it.
    static func skippedCredentialsCallout(count: Int, totalSeen: UInt32) -> String? {
        guard count > 0 else { return nil }
        let noun = count == 1 ? "credential" : "credentials"
        return "\(count) of \(totalSeen) \(noun) \(count == 1 ? "was" : "were") skipped."
    }

    /// One skipped item's own row text — "<context>: <reason>". `context`
    /// is always a safe label the core already vetted (an index or display
    /// name, per `FfiImportWarning`'s own doc comment) — this never
    /// receives a raw record or secret (invariant I2).
    static func skippedItemDescription(_ warning: FfiImportWarning) -> String {
        "\(warning.context): \(warning.reason)"
    }
}
