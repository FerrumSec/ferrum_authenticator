//
//  BackupReminderTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S5, FR-EX-2: the backup-reminder banner's show/dismiss/30-day-
//  reappear logic, exercised entirely through injected `Date` values —
//  no real 30-day wait, per `BackupReminder`'s own reason for existing as
//  a pure function.
//

import XCTest
@testable import FerrumAuthenticator

final class BackupReminderTests: XCTestCase {

    private let reference = Date(timeIntervalSince1970: 1_700_000_000)

    func testNeverShowsWhenNothingHasChangedSinceTheLastExport() {
        XCTAssertFalse(
            BackupReminder.shouldShowBanner(hasChangedSinceLastExport: false, dismissedAt: nil, now: reference)
        )
    }

    func testShowsWhenChangedAndNeverDismissed() {
        XCTAssertTrue(
            BackupReminder.shouldShowBanner(hasChangedSinceLastExport: true, dismissedAt: nil, now: reference)
        )
    }

    func testStaysHiddenRightAfterBeingDismissed() {
        let dismissedAt = reference
        let oneHourLater = reference.addingTimeInterval(3600)
        XCTAssertFalse(
            BackupReminder.shouldShowBanner(hasChangedSinceLastExport: true, dismissedAt: dismissedAt, now: oneHourLater)
        )
    }

    func testStaysHiddenJustBeforeThirtyDaysHavePassed() {
        let dismissedAt = reference
        let justUnder30Days = reference.addingTimeInterval(BackupReminder.reappearInterval - 1)
        XCTAssertFalse(
            BackupReminder.shouldShowBanner(hasChangedSinceLastExport: true, dismissedAt: dismissedAt, now: justUnder30Days)
        )
    }

    func testReappearsExactlyAtThirtyDays() {
        let dismissedAt = reference
        let exactly30Days = reference.addingTimeInterval(BackupReminder.reappearInterval)
        XCTAssertTrue(
            BackupReminder.shouldShowBanner(hasChangedSinceLastExport: true, dismissedAt: dismissedAt, now: exactly30Days)
        )
    }

    func testReappearsWellAfterThirtyDays() {
        let dismissedAt = reference
        let sixtyDaysLater = reference.addingTimeInterval(60 * 24 * 60 * 60)
        XCTAssertTrue(
            BackupReminder.shouldShowBanner(hasChangedSinceLastExport: true, dismissedAt: dismissedAt, now: sixtyDaysLater)
        )
    }

    func testDismissingAgainAfterItReappearsResetsTheThirtyDayClock() {
        let firstDismiss = reference
        let sixtyDaysLater = reference.addingTimeInterval(60 * 24 * 60 * 60)
        // Banner reappeared and was dismissed a second time.
        let secondDismiss = sixtyDaysLater
        let oneDayAfterSecondDismiss = secondDismiss.addingTimeInterval(24 * 60 * 60)

        XCTAssertFalse(
            BackupReminder.shouldShowBanner(hasChangedSinceLastExport: true, dismissedAt: secondDismiss, now: oneDayAfterSecondDismiss),
            "a fresh dismissal must restart the 30-day clock, independent of the first dismissal"
        )
        _ = firstDismiss // documents what "fresh" is relative to
    }
}
