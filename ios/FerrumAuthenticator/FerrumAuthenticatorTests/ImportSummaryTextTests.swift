//
//  ImportSummaryTextTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S5, FR-IM-2/FR-IM-3: the pure display logic behind every import
//  screen's result — merge counts, the unsupported-algorithm callout, the
//  bad-line callout and per-line description, and the Google migration
//  "n of m" progress line. Covers the zero/one/many boundaries explicitly
//  since those are where a naive implementation reads oddly ("1 accounts",
//  "1 of nil").
//

import XCTest
@testable import FerrumAuthenticator

final class ImportSummaryTextTests: XCTestCase {

    func testCountsLineFormatsAllThreeNumbers() {
        let report = FfiMergeReport(added: 3, updated: 1, skipped: 1)
        XCTAssertEqual(ImportSummaryText.countsLine(report), "3 added \u{b7} 1 updated \u{b7} 1 skipped")
    }

    func testCountsLineHandlesAllZero() {
        let report = FfiMergeReport(added: 0, updated: 0, skipped: 0)
        XCTAssertEqual(ImportSummaryText.countsLine(report), "0 added \u{b7} 0 updated \u{b7} 0 skipped")
    }

    func testUnsupportedCalloutIsNilWhenZero() {
        XCTAssertNil(ImportSummaryText.unsupportedCallout(count: 0))
    }

    func testUnsupportedCalloutSingularWording() {
        XCTAssertEqual(
            ImportSummaryText.unsupportedCallout(count: 1),
            "1 account could not be imported."
        )
    }

    func testUnsupportedCalloutPluralWording() {
        XCTAssertEqual(
            ImportSummaryText.unsupportedCallout(count: 3),
            "3 accounts could not be imported."
        )
    }

    func testTheCalloutNoLongerNamesAReasonTheCountDoesNotTellApart() {
        // The core's count is of every account left out — an unsupported
        // type, algorithm or digit count, no secret, a name or a secret
        // over its limit. "Uses an unsupported algorithm" was true of some.
        for count in [UInt32(1), 2, 40] {
            let callout = ImportSummaryText.unsupportedCallout(count: count) ?? ""
            XCTAssertFalse(callout.localizedCaseInsensitiveContains("algorithm"), callout)
            XCTAssertFalse(callout.localizedCaseInsensitiveContains("unsupported"), callout)
            XCTAssertTrue(callout.hasSuffix("could not be imported."), callout)
        }
    }

    func testTheCalloutDoesNotSayInThisCodeBecauseItsCountCanBeARunningTotal() {
        // The scan screen shows it for the total over every code of a
        // batch scanned so far: two codes with one left out each are "2
        // accounts", and not "in this code".
        var progress = MigrationImportProgress()
        let nothingNew = FfiMergeReport(added: 1, updated: 0, skipped: 0)
        progress.count(report: nothingNew, unsupported: 1, batchIndex: 0, batchSize: 2)
        XCTAssertEqual(
            ImportSummaryText.unsupportedCallout(count: progress.unsupportedTotal), "1 account could not be imported."
        )
        progress.count(report: nothingNew, unsupported: 1, batchIndex: 1, batchSize: 2)
        XCTAssertEqual(progress.unsupportedTotal, 2)
        XCTAssertEqual(
            ImportSummaryText.unsupportedCallout(count: progress.unsupportedTotal), "2 accounts could not be imported."
        )
        for count in [UInt32(1), 2, 40] {
            let callout = ImportSummaryText.unsupportedCallout(count: count) ?? ""
            XCTAssertFalse(callout.contains("this code"), callout)
        }
    }

    // MARK: The lines under the "Last import finished" card's numbers

    func testTheCardSaysEachKindOfLeftOutThingInItsOwnWords() {
        let report = FfiMergeReport(added: 3, updated: 0, skipped: 1)
        XCTAssertEqual(ImportOutcome(sourceTitle: "Any", report: report).callouts, [])

        // A scanned Google code's accounts that could not be imported.
        XCTAssertEqual(
            ImportOutcome(sourceTitle: "Google Authenticator", report: report, unsupportedCount: 2).callouts,
            ["2 accounts could not be imported."]
        )
        // A list's lines.
        XCTAssertEqual(
            ImportOutcome(sourceTitle: "Plain otpauth:// list", report: report, badLineCount: 1).callouts,
            ["1 line couldn't be read and was skipped."]
        )
        XCTAssertEqual(
            ImportOutcome(sourceTitle: "Ente Auth", report: report, badLineCount: 4).callouts,
            ["4 lines couldn't be read and were skipped."]
        )
        // A file's entries that were left out — which used to be said as
        // "use an unsupported algorithm", whatever the reason was.
        let file = ImportOutcome(sourceTitle: "Aegis", report: report, skippedCount: 2, totalSeen: 6)
        XCTAssertEqual(file.callouts, ["2 of 6 credentials were skipped."])
        XCTAssertFalse(file.callouts.contains { $0.localizedCaseInsensitiveContains("algorithm") })
        XCTAssertFalse(file.callouts.contains { $0.contains("this code") })
        // A Ferrum backup's are accounts.
        let backup = ImportOutcome(
            sourceTitle: "Ferrum vault file", report: report, skippedCount: 2, totalSeen: 6, fileHolds: .accounts
        )
        XCTAssertEqual(backup.callouts, ["2 of 6 accounts were skipped."])
        XCTAssertEqual(
            ImportOutcome(
                sourceTitle: "Ferrum vault file", report: report, skippedCount: 1, totalSeen: 6, fileHolds: .accounts
            ).callouts,
            ["1 of 6 accounts was skipped."]
        )
    }

    func testAFilesLeftOutEntriesAreNotInTheReportAndAreCountedOnce() {
        // The backup held 6 entries: 3 added, 1 the vault already had, 2
        // left out. The two are in the callout and not in the "skipped"
        // number; nothing is counted twice and nothing is lost.
        let finished = FinishedFileImport(
            report: FfiMergeReport(added: 3, updated: 0, skipped: 1),
            total: 6,
            skipped: [
                FfiImportWarning(context: "entry 2 (\"Example: a\")", reason: "digits must be between 6 and 8, got 9"),
                FfiImportWarning(context: "entry 5 (\"Example: b\")", reason: "the note is longer than 4,096 characters"),
            ]
        )
        let outcome = ImportOutcome(
            sourceTitle: "Ferrum vault file", report: finished.report,
            skippedCount: finished.skipped.count, totalSeen: finished.total, fileHolds: .accounts
        )
        XCTAssertEqual(ImportSummaryText.countsLine(outcome.report), "3 added \u{b7} 0 updated \u{b7} 1 skipped")
        XCTAssertEqual(outcome.callouts, ["2 of 6 accounts were skipped."])
        XCTAssertEqual(
            Int(outcome.report.added + outcome.report.updated + outcome.report.skipped) + outcome.skippedCount,
            Int(finished.total)
        )
        XCTAssertEqual(
            finished.skipped.map(ImportSummaryText.skippedItemDescription),
            [
                "entry 2 (\"Example: a\"): digits must be between 6 and 8, got 9",
                "entry 5 (\"Example: b\"): the note is longer than 4,096 characters",
            ]
        )
    }

    func testAFinishedFileImportDescribesItselfWithoutTheNamesInItsRows() {
        // The rows name accounts: shown on the result screen, and not
        // carried out in a description of the value.
        let finished = FinishedFileImport(
            report: FfiMergeReport(added: 1, updated: 0, skipped: 0),
            total: 2,
            skipped: [FfiImportWarning(context: "entry 2 (\"Example: PRIVATE-NAME-1234\")", reason: "why")]
        )
        XCTAssertTrue(ImportSummaryText.skippedItemDescription(finished.skipped[0]).contains("PRIVATE-NAME-1234"), "shown")
        var dumped = ""
        dump(finished, to: &dumped)
        for text in [String(describing: finished), String(reflecting: finished), "\(finished)", dumped] {
            XCTAssertFalse(text.contains("PRIVATE-NAME-1234"), text)
        }
        XCTAssertEqual(String(describing: finished), "FinishedFileImport(1 left out of 2)")
    }

    func testBadLinesCalloutIsNilWhenZero() {
        XCTAssertNil(ImportSummaryText.badLinesCallout(count: 0))
    }

    func testBadLinesCalloutSingular() {
        XCTAssertEqual(ImportSummaryText.badLinesCallout(count: 1), "1 line couldn't be read")
    }

    func testBadLinesCalloutPlural() {
        XCTAssertEqual(ImportSummaryText.badLinesCallout(count: 4), "4 lines couldn't be read")
    }

    func testBadLineDescriptionIncludesLineNumberAndReason() {
        let badLine = FfiBadLine(lineNumber: 7, reason: "missing otpauth:// scheme")
        XCTAssertEqual(ImportSummaryText.badLineDescription(badLine), "Line 7: missing otpauth:// scheme")
    }

    func testScanProgressIsNilWithNoBatchSize() {
        XCTAssertNil(ImportSummaryText.scanProgress(scannedCount: 1, batchSize: nil))
    }

    func testScanProgressIsNilWithZeroBatchSize() {
        XCTAssertNil(ImportSummaryText.scanProgress(scannedCount: 0, batchSize: 0))
    }

    func testScanProgressFormatsNOfM() {
        XCTAssertEqual(ImportSummaryText.scanProgress(scannedCount: 2, batchSize: 5), "Scanned 2 of 5 codes")
    }

    // MARK: Sprint S6 — third-party importers (FR-IM-4/FR-IM-5)

    func testSkippedCredentialsCalloutIsNilWhenZero() {
        XCTAssertNil(ImportSummaryText.skippedCredentialsCallout(count: 0, totalSeen: 5))
    }

    func testSkippedCredentialsCalloutSingularWording() {
        // It read "1 of 3 credential was skipped." until 2026-12-12.
        XCTAssertEqual(
            ImportSummaryText.skippedCredentialsCallout(count: 1, totalSeen: 3),
            "1 of 3 credentials was skipped."
        )
    }

    func testSkippedCredentialsCalloutPluralWording() {
        XCTAssertEqual(
            ImportSummaryText.skippedCredentialsCallout(count: 2, totalSeen: 3),
            "2 of 3 credentials were skipped."
        )
    }

    func testAFerrumBackupsSkippedEntriesAreAccountsAndOtherAppsAreCredentials() {
        let expected: [(Int, UInt32, ImportSummaryText.FileEntries, String?)] = [
            (0, 5, .accounts, nil),
            (1, 2, .accounts, "1 of 2 accounts was skipped."),
            (2, 2, .accounts, "2 of 2 accounts were skipped."),
            (40, 300, .accounts, "40 of 300 accounts were skipped."),
            (0, 5, .credentials, nil),
            (1, 2, .credentials, "1 of 2 credentials was skipped."),
            (3, 7, .credentials, "3 of 7 credentials were skipped."),
        ]
        for (count, total, entries, sentence) in expected {
            XCTAssertEqual(
                ImportSummaryText.skippedCallout(count: count, totalSeen: total, of: entries), sentence,
                "\(count) of \(total)"
            )
        }
        // Where nothing was left out.
        XCTAssertEqual(ImportSummaryText.nothingSkipped(of: .accounts), "Every account imported without a problem.")
        XCTAssertEqual(
            ImportSummaryText.nothingSkipped(of: .credentials), "Every credential imported without a problem."
        )
        // An outcome is another app's file unless it says otherwise.
        XCTAssertEqual(
            ImportOutcome(sourceTitle: "CXF", report: FfiMergeReport(added: 0, updated: 0, skipped: 0)).fileHolds,
            .credentials
        )
    }

    func testSkippedItemDescriptionIncludesContextAndReason() {
        let warning = FfiImportWarning(context: "Carol's HOTP", reason: "HOTP isn't supported by CXF")
        XCTAssertEqual(
            ImportSummaryText.skippedItemDescription(warning),
            "Carol's HOTP: HOTP isn't supported by CXF"
        )
    }

    func testASkippedRecordsPositionAndNameReadAsOneRow() {
        // Since core c4fd747 a skipped record's context is its position —
        // counted from 1 — and its name, made safe for one line by the
        // core; the reason beside it is a fixed text of the core's. The
        // row is the two as they come, and reads as a sentence fragment
        // either way round.
        let simple = FfiImportWarning(context: "entry 3 (\"Valve: gaben\")", reason: "Steam Guard codes aren't supported")
        let nested = FfiImportWarning(
            context: "account 1, item 2 (\"Work email\"), credential 1", reason: "counter-based codes aren't supported"
        )

        XCTAssertEqual(
            ImportSummaryText.skippedItemDescription(simple),
            "entry 3 (\"Valve: gaben\"): Steam Guard codes aren't supported"
        )
        XCTAssertEqual(
            ImportSummaryText.skippedItemDescription(nested),
            "account 1, item 2 (\"Work email\"), credential 1: counter-based codes aren't supported"
        )
    }
}
