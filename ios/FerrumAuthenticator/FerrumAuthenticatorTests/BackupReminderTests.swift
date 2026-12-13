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

    // MARK: An import that changed the vault (owner's decision, 2026-12-13)

    func testTheCoresAnswerIsEnoughByItself() {
        for (lastImport, lastExport) in [(nil, nil), (nil, 100), (50, 100), (100, 100)] as [(Int64?, Int64?)] {
            XCTAssertTrue(
                BackupReminder.changedSinceLastExport(
                    coreSaysChanged: true, lastImportChangeAt: lastImport, lastExportAt: lastExport
                )
            )
        }
    }

    func testAnImportLaterThanTheLastExportSpeaksWhenTheCoreDoesNot() {
        // An account added from a Ferrum backup keeps the file's dates:
        // the core sees nothing newer than the last export.
        func speaks(_ lastImport: Int64?, _ lastExport: Int64?) -> Bool {
            BackupReminder.changedSinceLastExport(
                coreSaysChanged: false, lastImportChangeAt: lastImport, lastExportAt: lastExport
            )
        }
        XCTAssertTrue(speaks(101, 100), "later, by one second")
        XCTAssertTrue(speaks(1_800_000_000, 1_700_000_000))
        // Strictly later, in whole seconds — the core's own comparison.
        XCTAssertFalse(speaks(100, 100), "the same second is not later")
        XCTAssertFalse(speaks(99, 100), "an export after the import quiets it by being later")
        // No export yet: any import that changed the vault is news.
        XCTAssertTrue(speaks(1, nil))
        XCTAssertTrue(speaks(1_800_000_000, nil))
        XCTAssertFalse(speaks(0, nil), "nothing is later than nothing")
        // No import: only the core can say.
        XCTAssertFalse(speaks(nil, nil))
        XCTAssertFalse(speaks(nil, 100))
    }

    func testOnlyAnImportThatAddedOrUpdatedSomethingChangedTheVault() {
        XCTAssertTrue(BackupReminder.changedTheVault(FfiMergeReport(added: 1, updated: 0, skipped: 0)))
        XCTAssertTrue(BackupReminder.changedTheVault(FfiMergeReport(added: 0, updated: 1, skipped: 9)))
        XCTAssertTrue(BackupReminder.changedTheVault(FfiMergeReport(added: 3, updated: 2, skipped: 0)))
        XCTAssertFalse(BackupReminder.changedTheVault(FfiMergeReport(added: 0, updated: 0, skipped: 0)))
        XCTAssertFalse(BackupReminder.changedTheVault(FfiMergeReport(added: 0, updated: 0, skipped: 300)))
    }

    @MainActor
    func testTheRecordIsOneNumberOfWholeSecondsAndCanBeForgotten() throws {
        let suite = "BackupReminderTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { UserDefaults.standard.removePersistentDomain(forName: suite) }

        XCTAssertNil(BackupReminder.lastImportChange(in: defaults))
        BackupReminder.recordImportChange(at: Date(timeIntervalSince1970: 1_800_000_000.9), in: defaults)
        XCTAssertEqual(BackupReminder.lastImportChange(in: defaults), 1_800_000_000, "whole seconds, not rounded up")
        // The latest one stands.
        BackupReminder.recordImportChange(at: Date(timeIntervalSince1970: 1_800_000_500), in: defaults)
        XCTAssertEqual(BackupReminder.lastImportChange(in: defaults), 1_800_000_500)
        // One key, holding a number and nothing else.
        XCTAssertEqual(
            defaults.dictionaryRepresentation().keys.filter { $0.contains("lastImportChange") },
            [BackupReminder.lastImportChangeDefaultsKey]
        )
        XCTAssertTrue(defaults.object(forKey: BackupReminder.lastImportChangeDefaultsKey) is NSNumber)

        BackupReminder.forgetImportChange(in: defaults)
        XCTAssertNil(BackupReminder.lastImportChange(in: defaults))
        // What the session's storage is made of, end to end.
        let storage = VaultStorage.system(defaults: defaults, applicationSupportDirectory: FileManager.default.temporaryDirectory)
        XCTAssertNil(storage.lastImportChange())
        storage.recordImportChange()
        let recorded = try XCTUnwrap(storage.lastImportChange())
        XCTAssertLessThan(abs(recorded - Int64(Date().timeIntervalSince1970)), 5, "now")
        storage.forgetBackupHistory()
        XCTAssertNil(storage.lastImportChange())
    }

    func testADismissedBannerStaysAwayForItsThirtyDaysAfterAnImportToo() {
        // Unchanged by the decision, as on Android: an import is one more
        // change, and a banner dismissed last week stays hidden.
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let changed = BackupReminder.changedSinceLastExport(
            coreSaysChanged: false, lastImportChangeAt: 1_799_999_000, lastExportAt: 1_700_000_000
        )
        XCTAssertTrue(changed)
        XCTAssertFalse(
            BackupReminder.shouldShowBanner(
                hasChangedSinceLastExport: changed, dismissedAt: now.addingTimeInterval(-7 * 24 * 60 * 60), now: now
            )
        )
        XCTAssertTrue(BackupReminder.shouldShowBanner(hasChangedSinceLastExport: changed, dismissedAt: nil, now: now))
    }
}
