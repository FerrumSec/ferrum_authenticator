//
//  CodeFormattingTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S3, FR-CD-1/FR-AX-1: pure formatting logic, independent of any
//  UI — grouping digits for display and spelling them out for VoiceOver.
//

import Accessibility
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

    /// Sprint S7, FR-AX-1: `spelledOutAttributed` must carry both the exact
    /// same spaced text `spelledOutForAccessibility` produces *and* the
    /// `accessibilitySpeechSpellsOutCharacters` attribute set across every
    /// character — the documented, OS-enforced guarantee this sprint
    /// stacks on top of spacing (see that function's own doc comment for
    /// why: no audio-capable VoiceOver simulator was available to this
    /// sprint's agent to literally listen to either form).
    func testSpelledOutAttributedCarriesTheSpeechSpellsOutAttributeAcrossEveryCharacter() {
        let attributed = CodeFormatting.spelledOutAttributed("123456")
        XCTAssertEqual(String(attributed.characters), "1 2 3 4 5 6")
        for run in attributed.runs {
            XCTAssertEqual(run.accessibilitySpeechSpellsOutCharacters, true)
        }
    }

    func testSpelledOutAttributedOnAnEmptyCodeIsStillAttributedButEmpty() {
        let attributed = CodeFormatting.spelledOutAttributed("")
        XCTAssertEqual(String(attributed.characters), "")
    }

    func testTimeRemainingAccessibilityTextUsesSingularForOneSecond() {
        XCTAssertEqual(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: 1), "1 second remaining")
    }

    func testTimeRemainingAccessibilityTextUsesPluralOtherwise() {
        XCTAssertEqual(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: 18), "18 seconds remaining")
        XCTAssertEqual(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: 0), "0 seconds remaining")
    }
}
