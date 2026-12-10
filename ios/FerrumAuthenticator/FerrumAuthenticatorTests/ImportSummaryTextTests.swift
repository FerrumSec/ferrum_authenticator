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
        let badLine = FfiBadLine(lineNumber: 7, text: "not-a-uri", reason: "missing otpauth:// scheme")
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
}
