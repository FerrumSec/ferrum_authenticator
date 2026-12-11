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
            "1 account uses an unsupported algorithm and was skipped."
        )
    }

    func testUnsupportedCalloutPluralWording() {
        XCTAssertEqual(
            ImportSummaryText.unsupportedCallout(count: 3),
            "3 accounts use an unsupported algorithm and were skipped."
        )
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
        XCTAssertEqual(
            ImportSummaryText.skippedCredentialsCallout(count: 1, totalSeen: 3),
            "1 of 3 credential was skipped."
        )
    }

    func testSkippedCredentialsCalloutPluralWording() {
        XCTAssertEqual(
            ImportSummaryText.skippedCredentialsCallout(count: 2, totalSeen: 3),
            "2 of 3 credentials were skipped."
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
