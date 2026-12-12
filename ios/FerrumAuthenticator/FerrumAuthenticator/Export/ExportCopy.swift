//
//  ExportCopy.swift
//  FerrumAuthenticator
//
//  The sentence on the Export screen that says what a backup is for
//  (owner's wording, approved 2026-12-12; `s8_backup_note` on the `s8`
//  "Export" artboard). The vault key lives in this iPhone's secure
//  hardware and exists only while the iPhone has a passcode: taking the
//  passcode off destroys it, and the vault with it, exactly as losing or
//  resetting the iPhone does. Nothing brings the accounts back then except
//  a backup file — and this is the screen that makes one.
//
//  The design file carries the Android form of the sentence ("this phone …
//  screen lock"); "iPhone" and "passcode" are the iOS form the owner
//  approved. Kept apart from the view so the wording is pinned by a test
//  (`ScreenLockNoticeTests`); the onboarding half is
//  `OnboardingCopy.passcodeNote`.
//

import Foundation

enum ExportCopy {
    static let backupNote =
        "A backup is the only way to get your accounts back if this iPhone is lost, reset, "
        + "or its passcode is removed."
}
