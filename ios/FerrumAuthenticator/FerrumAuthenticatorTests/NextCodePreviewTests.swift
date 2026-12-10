//
//  NextCodePreviewTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S7, FR-CD-4: the "last five seconds of a period" threshold and
//  the TOTP-only gate (HOTP has no period to count down).
//
//  Every `testShould...`/`testDoesNotShow...`/`testNeverShows...` test
//  below is unchanged from before `shouldFetch` existed — a deliberate
//  regression check that adding the real next-code fetch/display didn't
//  touch `shouldShow`'s own logic, only this file's header comment (which
//  used to describe the now-closed "no `ffi` call exists yet" gap).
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

    // MARK: shouldFetch (FR-CD-4's privacy gate on top of the timing gate)

    /// The exact case the task calls out: inside the window, but
    /// `hideUntilTapped` is on — `CodeListView` must not fetch (or
    /// `CodeRowView` show) the next code's digits at all.
    func testDoesNotFetchWhenHideUntilTappedIsOnEvenInsideTheWindow() {
        XCTAssertFalse(
            NextCodePreview.shouldFetch(secondsRemaining: 3, periodSecs: 30, otpType: .totp, hideUntilTapped: true)
        )
        XCTAssertFalse(
            NextCodePreview.shouldFetch(secondsRemaining: 0, periodSecs: 30, otpType: .totp, hideUntilTapped: true)
        )
    }

    func testFetchesInsideTheWindowWhenNotMasked() {
        XCTAssertTrue(
            NextCodePreview.shouldFetch(secondsRemaining: 5, periodSecs: 30, otpType: .totp, hideUntilTapped: false)
        )
    }

    func testDoesNotFetchOutsideTheWindowRegardlessOfHideUntilTapped() {
        XCTAssertFalse(
            NextCodePreview.shouldFetch(secondsRemaining: 18, periodSecs: 30, otpType: .totp, hideUntilTapped: false)
        )
        XCTAssertFalse(
            NextCodePreview.shouldFetch(secondsRemaining: 18, periodSecs: 30, otpType: .totp, hideUntilTapped: true)
        )
    }

    func testNeverFetchesForHotpRegardlessOfHideUntilTapped() {
        XCTAssertFalse(
            NextCodePreview.shouldFetch(secondsRemaining: 2, periodSecs: 30, otpType: .hotp, hideUntilTapped: false)
        )
        XCTAssertFalse(
            NextCodePreview.shouldFetch(secondsRemaining: 2, periodSecs: 30, otpType: .hotp, hideUntilTapped: true)
        )
    }

    /// `shouldFetch` with `hideUntilTapped: false` must agree with
    /// `shouldShow` exactly — the privacy gate only ever narrows the
    /// timing gate, never widens it.
    func testShouldFetchMatchesShouldShowExactlyWhenNotMasked() {
        for secondsRemaining in [Int?.none, 0, 5, 6, 18, 29] {
            for periodSecs in [UInt64?.none, 0, 30] {
                for otpType: FfiOtpType in [.totp, .hotp] {
                    XCTAssertEqual(
                        NextCodePreview.shouldFetch(secondsRemaining: secondsRemaining, periodSecs: periodSecs, otpType: otpType, hideUntilTapped: false),
                        NextCodePreview.shouldShow(secondsRemaining: secondsRemaining, periodSecs: periodSecs, otpType: otpType)
                    )
                }
            }
        }
    }
}
