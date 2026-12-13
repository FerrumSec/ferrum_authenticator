//
//  ExportCopy.swift
//  FerrumAuthenticator
//
//  Two things the Export screens say, kept apart from the views so that
//  they are pinned by tests.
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
//  approved. Pinned by `ScreenLockNoticeTests`; the onboarding half is
//  `OnboardingCopy.passcodeNote`.
//
//  And the line under the title that counts the accounts, with whether the
//  export buttons are on (`ExportAccounts`, pinned by `CoreBoundaryTests`).
//

import Foundation

enum ExportCopy {
    static let backupNote =
        "A backup is the only way to get your accounts back if this iPhone is lost, reset, "
        + "or its passcode is removed."
}

/// What the two Export screens make of the list of accounts the session
/// holds: the count in `s8`'s first line, and whether the export buttons
/// are on.
///
/// **They go by what became of the latest read of the list, not by the
/// list alone** (review of `dd948fb`, 2026-12-13). Both screens used to
/// read `session.entries`: while the core was breaking the read off, the
/// list held was empty (or from before a change), both buttons were off
/// and the line said "all 0 accounts" — closing the one way to get the
/// accounts out of the app just when the app could not show them.
///
/// - The latest read in this opening answered: its count, as before; and
///   for a vault the core has said is empty, the buttons are off, as
///   before.
/// - Otherwise: a line that names no number — the list held may be from
///   before a change, or empty because nothing has answered — and the
///   buttons are on. The export does not depend on the list held: it asks
///   the core itself, which answers or says its own sentence.
///
/// The fallback is word for word Android's (`ExportValidation.summary`),
/// with the line break `s8` and this screen's other line have.
enum ExportAccounts {
    static let summaryWithoutACount = "One encrypted file with all your accounts.\nOnly your passphrase can open it."

    /// `s8`'s first line: "One encrypted file with all 5 accounts.\nOnly
    /// your passphrase can open it."
    ///
    /// The number is written for `locale` — the screen passes its own
    /// (`\.locale`) — as this line always wrote it: it used to be a
    /// `LocalizedStringKey` literal, whose `Int` SwiftUI formats with the
    /// locale's grouping ("all 1,234 accounts" in en_US, "1.234" in
    /// de_DE). A plain `String` would show "1234" (review, 2026-12-13).
    static func summary(accountCount: Int, reading: EntriesReading, locale: Locale) -> String {
        guard reading == .answered else { return summaryWithoutACount }
        let number = accountCount.formatted(.number.locale(locale))
        let accounts = "\(number) account\(accountCount == 1 ? "" : "s")"
        return "One encrypted file with all \(accounts).\nOnly your passphrase can open it."
    }

    /// Whether "Export encrypted file" and the plain-text export are on:
    /// off only when the latest read said there are no accounts.
    static func isOffered(accountCount: Int, reading: EntriesReading) -> Bool {
        !(reading == .answered && accountCount == 0)
    }
}
