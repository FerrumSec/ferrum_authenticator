//
//  ExportPassphraseValidationTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S5, FR-EX-1: the Export screen's pre-flight passphrase gate —
//  the 12-character minimum must surface as its own specific error, not a
//  generic "invalid passphrase," and a mismatch must be reported
//  separately from a too-short passphrase (a passphrase that's both too
//  short and mismatched should report the length problem first, since
//  that's the one closer to the actual enforced floor).
//

import XCTest
@testable import FerrumAuthenticator

final class ExportPassphraseValidationTests: XCTestCase {

    func testExactlyTwelveCharactersAndMatchingIsOK() {
        let result = ExportPassphraseValidation.validate(passphrase: "123456789012", repeated: "123456789012")
        XCTAssertEqual(result, .ok)
        XCTAssertNil(result.message)
    }

    func testElevenCharactersIsTooShortEvenWhenBothFieldsMatch() {
        let result = ExportPassphraseValidation.validate(passphrase: "12345678901", repeated: "12345678901")
        XCTAssertEqual(result, .tooShort(min: 12, got: 11))
        XCTAssertEqual(result.message, "Passphrase must be at least 12 characters — this one has 11.")
    }

    func testEmptyPassphraseIsTooShortNotSomeGenericError() {
        let result = ExportPassphraseValidation.validate(passphrase: "", repeated: "")
        XCTAssertEqual(result, .tooShort(min: 12, got: 0))
    }

    func testLongEnoughButMismatchedReportsMismatchSpecifically() {
        let result = ExportPassphraseValidation.validate(passphrase: "correct-horse-battery", repeated: "correct-horse-batteryy")
        XCTAssertEqual(result, .mismatch)
        XCTAssertEqual(result.message, "Passphrases don't match.")
    }

    func testTooShortTakesPriorityOverMismatch() {
        // Both problems are present (5 chars, and the two fields differ) —
        // the length violation is reported, since it's checked first and
        // is the one closer to the core's own enforced floor.
        let result = ExportPassphraseValidation.validate(passphrase: "short", repeated: "other")
        XCTAssertEqual(result, .tooShort(min: 12, got: 5))
    }

    func testMinimumLengthConstantMatchesThePRDsStatedFloor() {
        XCTAssertEqual(ExportPassphraseValidation.minimumLength, 12)
    }
}
