//
//  CodeFormattingTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S3, FR-CD-1/FR-AX-1: pure formatting logic, independent of any
//  UI — grouping digits for display and spelling them out for VoiceOver.
//

import XCTest
@testable import FerrumAuthenticator

final class CodeFormattingTests: XCTestCase {

    func testSixDigitCodeGroupsEvenlyInHalf() {
        XCTAssertEqual(CodeFormatting.grouped("123456"), "123 456")
    }

    func testSevenDigitCodeGroupsWithTheOddDigitFirst() {
        XCTAssertEqual(CodeFormatting.grouped("1234567"), "1234 567")
    }

    func testEightDigitCodeGroupsEvenlyInHalf() {
        XCTAssertEqual(CodeFormatting.grouped("12345678"), "1234 5678")
    }

    func testShortStringsAreReturnedUnchanged() {
        XCTAssertEqual(CodeFormatting.grouped("12"), "12")
        XCTAssertEqual(CodeFormatting.grouped(""), "")
    }

    func testSpelledOutForAccessibilityInsertsASpaceBetweenEveryDigit() {
        XCTAssertEqual(CodeFormatting.spelledOutForAccessibility("123456"), "1 2 3 4 5 6")
    }

    func testTimeRemainingAccessibilityTextUsesSingularForOneSecond() {
        XCTAssertEqual(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: 1), "1 second remaining")
    }

    func testTimeRemainingAccessibilityTextUsesPluralOtherwise() {
        XCTAssertEqual(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: 18), "18 seconds remaining")
        XCTAssertEqual(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: 0), "0 seconds remaining")
    }
}
