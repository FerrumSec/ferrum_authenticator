//
//  ThirdPartyImportRoundTripTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6, FR-IM-4: a round trip against the real `ffi` crate for the
//  CXF 1.0 importer — proves `VaultSession.importCxf` (and therefore
//  `CxfImportView`'s own call site) uses the right argument shape against
//  the real core, that TOTP credentials land with their fields intact,
//  and that the HOTP credential CXF has no type for comes back in
//  `skipped` rather than silently vanishing. The JSON below is a trimmed
//  copy of `core/import/tests/fixtures/cxf_sample.json` (same shape
//  `rust-core-engineer`'s own fixture uses), kept inline here so this test
//  doesn't depend on a file path into the Rust workspace from the Swift
//  test bundle.
//

import XCTest
@testable import FerrumAuthenticator

final class ThirdPartyImportRoundTripTests: XCTestCase {

    private var tempDirectory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ThirdPartyImportRoundTripTests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws {
        if let tempDirectory, FileManager.default.fileExists(atPath: tempDirectory.path) {
            try? FileManager.default.removeItem(at: tempDirectory)
        }
        try super.tearDownWithError()
    }

    private func vaultPath(_ name: String) throws -> String {
        try VaultPaths.vaultFileURL(
            applicationSupportDirectory: tempDirectory.appendingPathComponent(name, isDirectory: true)
        ).path
    }

    private let cxfJSON = """
    {
      "version": { "major": 1, "minor": 0 },
      "exporterRpId": "example-exporter.test",
      "exporterDisplayName": "Example Password Manager",
      "timestamp": 1700000000,
      "accounts": [
        {
          "id": "YWNjb3VudC0x",
          "username": "demo",
          "collections": [],
          "items": [
            {
              "id": "aXRlbS1hbGljZQ",
              "title": "Alice's TOTP",
              "credentials": [
                {
                  "type": "totp",
                  "secret": "JBSWY3DPEHPK3PXP",
                  "period": 30,
                  "digits": 6,
                  "username": "alice@example.com",
                  "algorithm": "sha1",
                  "issuer": "Example"
                }
              ]
            },
            {
              "id": "aXRlbS1jYXJvbA",
              "title": "Carol's HOTP",
              "credentials": [
                {
                  "type": "hotp",
                  "secret": "ONSWG4TFOQYTEMY2MI",
                  "digits": 6,
                  "username": "carol@example.com",
                  "counter": 5
                }
              ]
            }
          ]
        }
      ]
    }
    """

    func testImportCxfAddsTheTotpCredentialAndSkipsTheHotpOne() throws {
        let handle = try VaultHandle(path: try vaultPath("cxf-import"), vaultKey: Data(repeating: 7, count: 32))

        let result = try handle.importCxf(text: cxfJSON)

        XCTAssertEqual(try result.outcome.report().added, 1, "the TOTP credential must be imported")
        XCTAssertEqual(result.skipped.count, 1, "the HOTP credential must be reported, not silently dropped")

        let entries = try handle.listEntries()
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries.first?.issuer, "Example")
        XCTAssertEqual(entries.first?.account, "alice@example.com")
        XCTAssertEqual(entries.first?.otpType, .totp)
        XCTAssertEqual(entries.first?.digits, 6)
        XCTAssertEqual(entries.first?.periodSecs, 30)

        // I2: whatever safe context the core attaches to the skipped HOTP
        // credential, it must never be empty, and this shell's own display
        // logic (`ImportSummaryText.skippedItemDescription`) must be able
        // to render it without touching the credential's own secret.
        let warning = try XCTUnwrap(result.skipped.first)
        XCTAssertFalse(warning.context.isEmpty)
        XCTAssertFalse(warning.reason.isEmpty)
        XCTAssertFalse(ImportSummaryText.skippedItemDescription(warning).isEmpty)
    }

    func testASkippedRecordIsShownByItsPositionAndNameAndNothingElseOfIt() throws {
        // Core c4fd747: the row names the record that did not come over —
        // where it was in the file and what it was called — and repeats
        // nothing else from the file, its secret least of all.
        let handle = try VaultHandle(path: try vaultPath("cxf-row"), vaultKey: Data(repeating: 5, count: 32))

        let result = try handle.importCxf(text: cxfJSON)

        let warning = try XCTUnwrap(result.skipped.first)
        let row = ImportSummaryText.skippedItemDescription(warning)
        XCTAssertEqual(row, "\(warning.context): \(warning.reason)")
        XCTAssertTrue(row.contains("\"Carol's HOTP\""), row)
        XCTAssertTrue(row.contains("item 2"), "its position, counted from 1: \(row)")
        for notToBeShown in ["ONSWG4TFOQYTEMY2MI", "carol@example.com", "JBSWY3DPEHPK3PXP", "aXRlbS1jYXJvbA"] {
            XCTAssertFalse(row.contains(notToBeShown), row)
        }
        XCTAssertFalse(row.contains("\n"), "one line")
    }

    func testABadLineIsShownByItsNumberAndAFixedReasonAndNothingOfTheLine() throws {
        // A line that fails to parse may be a pasted secret. The row says
        // which line and what was wrong with it, in the core's own words.
        let handle = try VaultHandle(path: try vaultPath("list-rows"), vaultKey: Data(repeating: 6, count: 32))
        let list = [
            "otpauth://totp/Good:alice?secret=JBSWY3DPEHPK3PXP&issuer=Good",
            "https://example.com/SECRETLOOKINGTOKEN12345",
            "otpauth://totp/Bad:bob?secret=NOTBASE32SECRET!!!&issuer=Bad",
            "otpauth://totp/Bad:carol?secret=JBSWY3DPEHPK3PXP&digits=31415926",
        ].joined(separator: "\n")

        let result = try handle.importPlainOtpauthList(text: list)

        XCTAssertEqual(try result.outcome.report().added, 1)
        XCTAssertEqual(result.badLines.map(\.lineNumber), [2, 3, 4])
        for badLine in result.badLines {
            let row = ImportSummaryText.badLineDescription(badLine)
            XCTAssertTrue(row.hasPrefix("Line \(badLine.lineNumber): "), row)
            XCTAssertFalse(badLine.reason.isEmpty)
            for notToBeShown in ["SECRETLOOKINGTOKEN12345", "NOTBASE32SECRET", "31415926", "example.com", "bob", "carol"] {
                XCTAssertFalse(row.contains(notToBeShown), row)
            }
            for oddity in ["''", "\"\"", "``", "  "] {
                XCTAssertFalse(row.contains(oddity), "nothing reads as if a value were missing: \(row)")
            }
        }
    }

    func testImportingTheSameFileTwiceReportsTheSecondBatchAsSkippedDuplicates() throws {
        let handle = try VaultHandle(path: try vaultPath("cxf-import-twice"), vaultKey: Data(repeating: 9, count: 32))

        _ = try handle.importCxf(text: cxfJSON)
        let secondResult = try handle.importCxf(text: cxfJSON)

        // FORMAT.md's merge rule: same secret+issuer+account with no id
        // match keeps the existing entry and counts the incoming one as a
        // duplicate - it must not double the vault's entries.
        // An account the vault has, with nothing the vault's entry has
        // not got, is skipped without a question.
        XCTAssertEqual(try secondResult.outcome.report(), FfiMergeReport(added: 0, updated: 0, skipped: 1))
        XCTAssertEqual(try handle.listEntries().count, 1)
    }
}
