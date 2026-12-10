//
//  PassphraseStrengthDisplayTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S5, FR-EX-1's "strength shown" requirement: every
//  `FfiPassphraseStrength` case maps to the right number of filled
//  segments (out of the `s8` meter's four) and a caption that includes
//  the actual character count, singular/plural handled correctly.
//

import XCTest
@testable import FerrumAuthenticator

final class PassphraseStrengthDisplayTests: XCTestCase {

    func testTooShortFillsNoSegments() {
        let display = PassphraseStrengthDisplay.display(for: .tooShort, passphraseLength: 5)
        XCTAssertEqual(display.filledSegments, 0)
        XCTAssertEqual(display.totalSegments, 4)
        XCTAssertEqual(display.caption, "Too short, 5 characters")
    }

    func testWeakFillsOneSegment() {
        let display = PassphraseStrengthDisplay.display(for: .weak, passphraseLength: 12)
        XCTAssertEqual(display.filledSegments, 1)
        XCTAssertEqual(display.caption, "Weak, 12 characters")
    }

    func testFairFillsTwoSegments() {
        let display = PassphraseStrengthDisplay.display(for: .fair, passphraseLength: 14)
        XCTAssertEqual(display.filledSegments, 2)
    }

    func testGoodFillsThreeSegments() {
        let display = PassphraseStrengthDisplay.display(for: .good, passphraseLength: 18)
        XCTAssertEqual(display.filledSegments, 3)
    }

    func testStrongFillsAllFourSegments() {
        let display = PassphraseStrengthDisplay.display(for: .strong, passphraseLength: 24)
        XCTAssertEqual(display.filledSegments, 4)
        XCTAssertEqual(display.caption, "Strong, 24 characters")
    }

    func testSingularCharacterWordingForLengthOne() {
        let display = PassphraseStrengthDisplay.display(for: .tooShort, passphraseLength: 1)
        XCTAssertEqual(display.caption, "Too short, 1 character")
    }

    func testStrengthLevelsAreMonotonicallyMoreFilled() {
        let levels: [FfiPassphraseStrength] = [.tooShort, .weak, .fair, .good, .strong]
        let filled = levels.map { PassphraseStrengthDisplay.display(for: $0, passphraseLength: 16).filledSegments }
        XCTAssertEqual(filled, filled.sorted(), "each stronger level must fill at least as many segments as the one before it")
    }
}
