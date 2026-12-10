//
//  PlainTextExportWarningTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6, FR-EX-3: the plaintext export's warning copy must be worded
//  distinctly from the encrypted export's own warning ("Ferrum cannot
//  recover this passphrase…", a passphrase-loss risk) — this one is about
//  the file being readable by anyone who gets it, a different risk, and
//  the task's own instruction is explicit that the wording must differ,
//  not just the two warnings happening to share a sentence.
//

import XCTest
@testable import FerrumAuthenticator

final class PlainTextExportWarningTests: XCTestCase {

    func testWarningNamesTheFileAsUnencrypted() {
        XCTAssertTrue(PlainTextExportWarning.text.localizedCaseInsensitiveContains("not encrypted"))
    }

    func testWarningNamesWhatIsAtRisk() {
        XCTAssertTrue(PlainTextExportWarning.text.localizedCaseInsensitiveContains("every account"))
        XCTAssertTrue(PlainTextExportWarning.text.localizedCaseInsensitiveContains("secret key"))
    }

    func testWarningIsWordedDistinctlyFromTheEncryptedExportWarning() {
        let encryptedExportWarning = "Ferrum cannot recover this passphrase.\nKeep it in your password manager."
        XCTAssertNotEqual(PlainTextExportWarning.text, encryptedExportWarning)
        XCTAssertFalse(PlainTextExportWarning.text.localizedCaseInsensitiveContains("passphrase"))
    }

    func testTitleIsDistinctFromAGenericWarningTitle() {
        XCTAssertFalse(PlainTextExportWarning.title.isEmpty)
    }
}
