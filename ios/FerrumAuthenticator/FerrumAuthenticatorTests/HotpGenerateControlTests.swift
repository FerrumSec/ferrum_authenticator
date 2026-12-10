//
//  HotpGenerateControlTests.swift
//  FerrumAuthenticatorTests
//
//  FR-AC-4: the "generate new code" visibility/enablement decision
//  `CodeRowView`/`EntryDetailView` render around, tested as the plain
//  function it is rather than by inspecting SwiftUI view state — same
//  pattern as `CodeVisibilityTests`/`NextCodePreviewTests`.
//

import XCTest
@testable import FerrumAuthenticator

final class HotpGenerateControlTests: XCTestCase {
    func testApplicableOnlyForHotpNeverForTotp() {
        XCTAssertTrue(HotpGenerateControl.isApplicable(otpType: .hotp))
        XCTAssertFalse(HotpGenerateControl.isApplicable(otpType: .totp))
    }

    func testEnabledForAnUnmaskedHotpEntry() {
        XCTAssertTrue(HotpGenerateControl.isEnabled(otpType: .hotp, isMasked: false))
    }

    func testDisabledForAMaskedHotpEntry() {
        // FR-CD-3: a masked row must never let the user generate (and so
        // reveal) a new code without the normal reveal step first.
        XCTAssertFalse(HotpGenerateControl.isEnabled(otpType: .hotp, isMasked: true))
    }

    func testDisabledForATotpEntryRegardlessOfMasking() {
        XCTAssertFalse(HotpGenerateControl.isEnabled(otpType: .totp, isMasked: false))
        XCTAssertFalse(HotpGenerateControl.isEnabled(otpType: .totp, isMasked: true))
    }
}
