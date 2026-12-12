//
//  ScreenLockNoticeTests.swift
//  FerrumAuthenticatorTests
//
//  The two sentences that say what removing the iPhone's passcode does
//  (owner's wording, approved 2026-12-12): one on the Export screen
//  (`ExportCopy.backupNote`, `s8_backup_note` in the design), one on the
//  onboarding step that sets the lock up (`OnboardingCopy.passcodeNote`).
//  The wording is the owner's, so it is pinned word for word — and in its
//  iOS form: the design file carries the Android one ("this phone … screen
//  lock").
//

import XCTest
@testable import FerrumAuthenticator

final class ScreenLockNoticeTests: XCTestCase {

    func testTheExportScreenSaysWhatABackupIsForInTheApprovedWords() {
        XCTAssertEqual(
            ExportCopy.backupNote,
            "A backup is the only way to get your accounts back if this iPhone is lost, reset, or its passcode is removed."
        )
    }

    func testTheAppLockStepSaysWhatRemovingThePasscodeDoesInTheApprovedWords() {
        XCTAssertEqual(
            OnboardingCopy.passcodeNote,
            "If you remove this iPhone's passcode, Ferrum can no longer open your vault. Keep a backup."
        )
    }

    func testBothAreInTheIPhoneFormNotTheAndroidOne() {
        for notice in [ExportCopy.backupNote, OnboardingCopy.passcodeNote] {
            XCTAssertTrue(notice.contains("iPhone"), notice)
            XCTAssertTrue(notice.contains("passcode"), notice)
            XCTAssertFalse(notice.contains("this phone"), notice)
            XCTAssertFalse(notice.localizedCaseInsensitiveContains("screen lock"), notice)
            XCTAssertTrue(notice.hasSuffix("."), notice)
        }
    }

    func testTheOnboardingNoteIsNotTheRestoreNote() {
        // Two different sentences on two different steps; one must not
        // have replaced the other.
        XCTAssertNotEqual(OnboardingCopy.passcodeNote, OnboardingCopy.restoreNote)
        XCTAssertTrue(OnboardingCopy.restoreNote.contains("import a backup file you exported"))
    }
}
