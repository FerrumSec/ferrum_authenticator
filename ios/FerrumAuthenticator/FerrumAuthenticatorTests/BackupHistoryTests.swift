//
//  BackupHistoryTests.swift
//  FerrumAuthenticatorTests
//
//  An erase forgets the whole backup history (parity with Android's
//  `clearBackupHistory`, 2026-12-13): when a backup was last exported,
//  that an import changed the vault, and when the reminder to back up was
//  last dismissed. All three are facts about one particular vault. An
//  export of the erased vault is no backup of the one that replaces it,
//  and a reminder dismissed for the old vault must not stay hidden for
//  the new one. Until now only the import record went.
//
//  Held here: the three go together and the user's preferences stay
//  (`AppSettings.forgetBackupHistory`); a settings object that is alive
//  at the time shows it at once, not after a restart; the session forgets
//  them in its two places — an erase, and finding nothing of a vault on
//  the phone, which is also what puts right an erase that was cut short —
//  and in no other: not on a lock, not on an unlock that failed.
//

import Security
import XCTest
@testable import FerrumAuthenticator

final class BackupHistoryTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!
    private static let lastExportKey = "com.ferrumsec.authenticator.settings.lastExportTimestamp"
    private static let dismissedKey = "com.ferrumsec.authenticator.settings.lastBackupBannerDismissedAt"

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("BackupHistoryTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    /// A phone whose vault was exported last week, had an import since,
    /// and whose reminder was dismissed yesterday — and whose owner has
    /// changed every preference from its default.
    @MainActor
    private func settingsWithAHistory() -> AppSettings {
        let settings = AppSettings(defaults: sandbox.defaults)
        settings.lastExportTimestamp = Date(timeIntervalSinceNow: -7 * 24 * 60 * 60)
        settings.lastBackupBannerDismissedAt = Date(timeIntervalSinceNow: -24 * 60 * 60)
        BackupReminder.recordImportChange(at: Date(timeIntervalSinceNow: -60 * 60), in: sandbox.defaults)
        settings.autoLockTiming = AutoLockTiming.allCases.last!
        settings.hideCodesUntilTapped = true
        settings.clipboardExpiry = ClipboardExpiry.allCases.last!
        settings.appearance = .dark
        return settings
    }

    private func assertHistoryIsStored(_ stored: Bool, _ what: String, file: StaticString = #filePath, line: UInt = #line) {
        let defaults: UserDefaults = sandbox.defaults
        XCTAssertEqual(defaults.object(forKey: Self.lastExportKey) != nil, stored, "\(what): last export", file: file, line: line)
        XCTAssertEqual(defaults.object(forKey: Self.dismissedKey) != nil, stored, "\(what): dismissal", file: file, line: line)
        XCTAssertEqual(
            BackupReminder.lastImportChange(in: defaults) != nil, stored, "\(what): import record", file: file, line: line
        )
    }

    @MainActor
    private func assertPreferencesAreKept(_ settings: AppSettings, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(settings.autoLockTiming, AutoLockTiming.allCases.last!, file: file, line: line)
        XCTAssertTrue(settings.hideCodesUntilTapped, file: file, line: line)
        XCTAssertEqual(settings.clipboardExpiry, ClipboardExpiry.allCases.last!, file: file, line: line)
        XCTAssertEqual(settings.appearance, .dark, file: file, line: line)
        // And as stored: a settings object made afterwards reads the same.
        let reread = AppSettings(defaults: sandbox.defaults)
        XCTAssertEqual(reread.autoLockTiming, AutoLockTiming.allCases.last!, file: file, line: line)
        XCTAssertTrue(reread.hideCodesUntilTapped, file: file, line: line)
        XCTAssertEqual(reread.clipboardExpiry, ClipboardExpiry.allCases.last!, file: file, line: line)
        XCTAssertEqual(reread.appearance, .dark, file: file, line: line)
    }

    // MARK: The three together

    @MainActor
    func testForgettingTakesAllThreeTogetherAndLeavesThePreferences() {
        let settings = settingsWithAHistory()
        assertHistoryIsStored(true, "before")
        // Another phone's worth of settings, kept elsewhere: untouched.
        let elsewhere = VaultSessionSandbox("BackupHistoryTests.elsewhere")
        let other = AppSettings(defaults: elsewhere.defaults)
        other.lastExportTimestamp = Date()

        AppSettings.forgetBackupHistory(in: sandbox.defaults)

        assertHistoryIsStored(false, "forgotten")
        // The object that was alive shows it at once.
        XCTAssertNil(settings.lastExportTimestamp)
        XCTAssertNil(settings.lastBackupBannerDismissedAt)
        assertPreferencesAreKept(settings)
        XCTAssertNotNil(other.lastExportTimestamp, "only the defaults that were named")
        XCTAssertNotNil(elsewhere.defaults.object(forKey: Self.lastExportKey))

        // What follows for the new vault: nothing was ever exported, and
        // the reminder is not hidden.
        let lastExportAt = settings.lastExportTimestamp.map { Int64($0.timeIntervalSince1970) }
        XCTAssertNil(lastExportAt)
        XCTAssertTrue(
            BackupReminder.shouldShowBanner(
                hasChangedSinceLastExport: BackupReminder.changedSinceLastExport(
                    coreSaysChanged: true, lastImportChangeAt: BackupReminder.lastImportChange(in: sandbox.defaults),
                    lastExportAt: lastExportAt
                ),
                dismissedAt: settings.lastBackupBannerDismissedAt, now: Date()
            ),
            "the new vault's first account brings the reminder up"
        )

        // The history that is made afterwards is kept as before.
        settings.lastExportTimestamp = Date()
        settings.lastBackupBannerDismissedAt = Date()
        XCTAssertNotNil(sandbox.defaults.object(forKey: Self.lastExportKey))
        XCTAssertNotNil(sandbox.defaults.object(forKey: Self.dismissedKey))
        // Forgetting twice, and with nothing to forget, is nothing new.
        AppSettings.forgetBackupHistory(in: sandbox.defaults)
        AppSettings.forgetBackupHistory(in: sandbox.defaults)
        XCTAssertNil(settings.lastExportTimestamp)
        assertPreferencesAreKept(settings)
    }

    // MARK: Where the session forgets it

    @MainActor
    func testStartingOverForgetsTheWholeBackupHistory() async {
        // No vault file, and a key the Keychain will not release: the
        // user is offered to start over.
        sandbox.onboardingFlag = true
        let settings = settingsWithAHistory()
        let keys = FakeVaultKeyProvider(
            presence: .complete, unlockResult: .failure(VaultKeyStoreError.unwrapRefused(errSecAuthFailed))
        )
        let session = VaultSession(
            keyStore: keys, reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage, secrets: SecretHolderRegistry()
        )

        // Not by an unlock that failed, and not by a lock.
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)
        session.lock()
        assertHistoryIsStored(true, "a failed unlock and a lock forget nothing")
        XCTAssertNotNil(settings.lastExportTimestamp)
        XCTAssertNotNil(settings.lastBackupBannerDismissedAt)

        XCTAssertTrue(session.startOverWithNothingStored())

        assertHistoryIsStored(false, "started over")
        XCTAssertFalse(sandbox.onboardingFlag)
        XCTAssertNil(session.lastImportChangeAt)
        XCTAssertNil(settings.lastExportTimestamp, "and the settings the screens read from show it at once")
        XCTAssertNil(settings.lastBackupBannerDismissedAt)
        assertPreferencesAreKept(settings)
    }

    @MainActor
    func testFindingNothingOfAVaultOnThePhoneForgetsItToo() {
        // A restore to a new iPhone — the preferences came along, the
        // vault file and the Keychain items did not — or an erase that
        // was cut short after its last removal.
        sandbox.onboardingFlag = true
        let settings = settingsWithAHistory()
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(presence: .none),
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage, secrets: SecretHolderRegistry()
        )

        XCTAssertEqual(session.assessDevice(), .firstRun)

        assertHistoryIsStored(false, "nothing of a vault here")
        XCTAssertFalse(sandbox.onboardingFlag)
        XCTAssertNil(settings.lastExportTimestamp)
        XCTAssertNil(settings.lastBackupBannerDismissedAt)
        assertPreferencesAreKept(settings)
    }

    @MainActor
    func testAVaultThatIsThereKeepsItsHistoryThroughAnUnlockAndALock() async throws {
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: 1)
        sandbox.onboardingFlag = true
        let settings = settingsWithAHistory()
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(
                presence: .complete, unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
            ),
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage, secrets: SecretHolderRegistry()
        )

        XCTAssertEqual(session.assessDevice(), .openable)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        session.lock()
        _ = session.assessDevice()

        assertHistoryIsStored(true, "a vault that is there")
        XCTAssertNotNil(settings.lastExportTimestamp)
        XCTAssertNotNil(settings.lastBackupBannerDismissedAt)
        XCTAssertTrue(sandbox.onboardingFlag)
    }
}
