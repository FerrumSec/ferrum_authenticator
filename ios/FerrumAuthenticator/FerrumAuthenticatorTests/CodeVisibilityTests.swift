//
//  CodeVisibilityTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S4, FR-CD-3: the hide-codes-until-tapped decision `CodeRowView`
//  renders around, tested as the plain function it is rather than by
//  inspecting SwiftUI view state.
//

import XCTest
@testable import FerrumAuthenticator

final class CodeVisibilityTests: XCTestCase {
    func testMaskedOnlyWhenSettingIsOnAndRowNotYetRevealed() {
        XCTAssertTrue(CodeVisibility.isMasked(hideUntilTapped: true, isRevealed: false))
        XCTAssertFalse(CodeVisibility.isMasked(hideUntilTapped: true, isRevealed: true))
        XCTAssertFalse(CodeVisibility.isMasked(hideUntilTapped: false, isRevealed: false))
        XCTAssertFalse(CodeVisibility.isMasked(hideUntilTapped: false, isRevealed: true))
    }

    func testMaskedDisplayTextNeverContainsADigit() {
        let masked = CodeVisibility.maskedDisplayText()
        XCTAssertTrue(masked.allSatisfy { !$0.isNumber }, "a masked row must never leak any digit of the real code")
    }
}
