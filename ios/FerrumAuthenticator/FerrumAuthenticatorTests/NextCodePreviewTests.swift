//
//  NextCodePreviewTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S7, FR-CD-4: the "last five seconds of a period" threshold and
//  the TOTP-only gate (HOTP has no period to count down) — see
//  `NextCodePreview.swift`'s own header for why this file stops at the
//  timing decision and doesn't produce an actual next-code value.
//

import XCTest
@testable import FerrumAuthenticator

final class NextCodePreviewTests: XCTestCase {

    func testShowsAtExactlyFiveSecondsRemaining() {
        XCTAssertTrue(NextCodePreview.shouldShow(secondsRemaining: 5, periodSecs: 30, otpType: .totp))
    }

    func testShowsAtZeroSecondsRemaining() {
        XCTAssertTrue(NextCodePreview.shouldShow(secondsRemaining: 0, periodSecs: 30, otpType: .totp))
    }

    func testDoesNotShowAtSixSecondsRemaining() {
        XCTAssertFalse(NextCodePreview.shouldShow(secondsRemaining: 6, periodSecs: 30, otpType: .totp))
    }

    func testDoesNotShowWellBeforeThePeriodEnds() {
        XCTAssertFalse(NextCodePreview.shouldShow(secondsRemaining: 18, periodSecs: 30, otpType: .totp))
    }

    func testNeverShowsForHotpRegardlessOfSecondsRemaining() {
        XCTAssertFalse(NextCodePreview.shouldShow(secondsRemaining: 2, periodSecs: 30, otpType: .hotp))
        XCTAssertFalse(NextCodePreview.shouldShow(secondsRemaining: nil, periodSecs: nil, otpType: .hotp))
    }

    func testDoesNotShowWhenSecondsRemainingIsUnavailable() {
        XCTAssertFalse(NextCodePreview.shouldShow(secondsRemaining: nil, periodSecs: 30, otpType: .totp))
    }

    func testDoesNotShowWhenPeriodIsUnavailableOrZero() {
        XCTAssertFalse(NextCodePreview.shouldShow(secondsRemaining: 2, periodSecs: nil, otpType: .totp))
        XCTAssertFalse(NextCodePreview.shouldShow(secondsRemaining: 2, periodSecs: 0, otpType: .totp))
    }
}
