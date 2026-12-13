//
//  AppSettings.swift
//  FerrumAuthenticator
//
//  Sprint S4 ("Lock and hardening"), FR-ST-1: the one place every setting
//  the Settings screen (`s9` artboard) exposes lives — auto-lock timing
//  (FR-LK-2), hidden codes (FR-CD-3), clipboard expiry (FR-CD-2's timeout,
//  now configurable instead of S3's hardcoded 60s), and appearance. Plain
//  preferences, not secrets (`ios-platform-security`'s "SwiftUI state
//  hygiene" note is about the vault key and seeds, not these), so
//  `UserDefaults` is the right store — no Keychain, no Secure Enclave.
//
//  FR-ST-1's acceptance test is "each setting takes effect without a
//  restart": every value here is `@Published` on an `ObservableObject`
//  every consumer (auto-lock controller, Code list rows, clipboard copier,
//  the root view's `preferredColorScheme`) reads live from, not a cached
//  snapshot taken once at launch.
//

import Combine
import Foundation
import SwiftUI

/// FR-LK-2: auto-lock choices are immediately, 1 minute, or 5 minutes;
/// immediately is the default.
enum AutoLockTiming: String, CaseIterable, Identifiable, Codable {
    case immediately
    case oneMinute
    case fiveMinutes

    var id: String { rawValue }

    /// `nil` means "lock as soon as the app resigns active, no timer" —
    /// FR-LK-2's "immediately" wording, literally: resigning active locks
    /// right away, not just backgrounding.
    var lockDelay: TimeInterval? {
        switch self {
        case .immediately: return nil
        case .oneMinute: return 60
        case .fiveMinutes: return 300
        }
    }

    var displayName: String {
        switch self {
        case .immediately: return "Immediately"
        case .oneMinute: return "After 1 minute"
        case .fiveMinutes: return "After 5 minutes"
        }
    }
}

/// FR-CD-2/FR-ST-1: how long a copied code survives on the pasteboard
/// before iOS clears it. S3 hardcoded 60s in `ClipboardCopier`; this sprint
/// makes it one of these three choices, 60s staying the default so existing
/// behavior doesn't silently change for anyone who never opens Settings.
enum ClipboardExpiry: String, CaseIterable, Identifiable, Codable {
    case seconds30
    case seconds60
    case seconds120

    var id: String { rawValue }

    var seconds: TimeInterval {
        switch self {
        case .seconds30: return 30
        case .seconds60: return 60
        case .seconds120: return 120
        }
    }

    var displayName: String {
        switch self {
        case .seconds30: return "After 30 s"
        case .seconds60: return "After 60 s"
        case .seconds120: return "After 120 s"
        }
    }
}

/// FR-ST-1's "appearance" row: the PRD's interaction rules already say the
/// app follows the system light/dark appearance by default — this setting
/// is the explicit override the `s9` artboard's "Appearance: System" row
/// promises, not a departure from that rule.
enum AppearanceMode: String, CaseIterable, Identifiable, Codable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    var displayName: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }
}

@MainActor
final class AppSettings: ObservableObject {
    private enum Keys {
        static let autoLockTiming = "com.ferrumsec.authenticator.settings.autoLockTiming"
        static let hideCodesUntilTapped = "com.ferrumsec.authenticator.settings.hideCodesUntilTapped"
        static let clipboardExpiry = "com.ferrumsec.authenticator.settings.clipboardExpiry"
        static let appearance = "com.ferrumsec.authenticator.settings.appearance"
        static let lastExportTimestamp = "com.ferrumsec.authenticator.settings.lastExportTimestamp"
        static let lastBackupBannerDismissedAt = "com.ferrumsec.authenticator.settings.lastBackupBannerDismissedAt"
    }

    private let defaults: UserDefaults
    private var backupHistoryForgetting: AnyCancellable?

    @Published var autoLockTiming: AutoLockTiming {
        didSet { defaults.set(autoLockTiming.rawValue, forKey: Keys.autoLockTiming) }
    }

    /// FR-CD-3: default for newly-revealed rows when a row hasn't been
    /// tapped yet this session. Off by default (matches the `s9` artboard's
    /// toggle, drawn in its off position).
    @Published var hideCodesUntilTapped: Bool {
        didSet { defaults.set(hideCodesUntilTapped, forKey: Keys.hideCodesUntilTapped) }
    }

    @Published var clipboardExpiry: ClipboardExpiry {
        didSet { defaults.set(clipboardExpiry.rawValue, forKey: Keys.clipboardExpiry) }
    }

    @Published var appearance: AppearanceMode {
        didSet { defaults.set(appearance.rawValue, forKey: Keys.appearance) }
    }

    /// Sprint S5, FR-EX-2: when the vault was last exported, so
    /// `VaultHandle.hasChangedSince` has something to compare entries'
    /// `updated_at` against. `nil` means "never exported on this device" —
    /// callers pass `0` as the Unix time in that case, which is older than
    /// every real entry, so the backup banner shows for anyone with at
    /// least one account who has never exported.
    @Published var lastExportTimestamp: Date? {
        didSet {
            if let lastExportTimestamp {
                defaults.set(lastExportTimestamp.timeIntervalSince1970, forKey: Keys.lastExportTimestamp)
            } else {
                defaults.removeObject(forKey: Keys.lastExportTimestamp)
            }
        }
    }

    /// Sprint S5, FR-EX-2: when the user last dismissed the backup-reminder
    /// banner — `BackupReminder.shouldShowBanner` re-shows it 30 days after
    /// this, even if nothing else changed. `nil` means "never dismissed."
    @Published var lastBackupBannerDismissedAt: Date? {
        didSet {
            if let lastBackupBannerDismissedAt {
                defaults.set(lastBackupBannerDismissedAt.timeIntervalSince1970, forKey: Keys.lastBackupBannerDismissedAt)
            } else {
                defaults.removeObject(forKey: Keys.lastBackupBannerDismissedAt)
            }
        }
    }

    /// `defaults` is injectable so tests can point this at an isolated
    /// `UserDefaults(suiteName:)` instead of the app's real one, matching
    /// the pattern `VaultPaths`/`VaultKeyStore` already use for the same
    /// reason.
    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults

        self.autoLockTiming = (defaults.string(forKey: Keys.autoLockTiming))
            .flatMap(AutoLockTiming.init(rawValue:)) ?? .immediately

        self.hideCodesUntilTapped = defaults.object(forKey: Keys.hideCodesUntilTapped) as? Bool ?? false

        self.clipboardExpiry = (defaults.string(forKey: Keys.clipboardExpiry))
            .flatMap(ClipboardExpiry.init(rawValue:)) ?? .seconds60

        self.appearance = (defaults.string(forKey: Keys.appearance))
            .flatMap(AppearanceMode.init(rawValue:)) ?? .system

        if defaults.object(forKey: Keys.lastExportTimestamp) != nil {
            self.lastExportTimestamp = Date(timeIntervalSince1970: defaults.double(forKey: Keys.lastExportTimestamp))
        } else {
            self.lastExportTimestamp = nil
        }

        if defaults.object(forKey: Keys.lastBackupBannerDismissedAt) != nil {
            self.lastBackupBannerDismissedAt = Date(timeIntervalSince1970: defaults.double(forKey: Keys.lastBackupBannerDismissedAt))
        } else {
            self.lastBackupBannerDismissedAt = nil
        }

        // An erase forgets the backup history in the defaults themselves
        // (`forgetBackupHistory(in:)`); this object, which read them when
        // it was made, takes that up at once.
        backupHistoryForgetting = NotificationCenter.default
            .publisher(for: Self.backupHistoryForgotten, object: defaults)
            .sink { [weak self] _ in
                self?.takeUpForgottenBackupHistory()
            }
    }

    // MARK: What is recorded about one particular vault

    /// Posted on the main actor, with the defaults as its object, when the
    /// backup history kept in them has been forgotten.
    static let backupHistoryForgotten = Notification.Name("com.ferrumsec.authenticator.backupHistoryForgotten")

    /// Forgets when a backup was last exported, when an import last
    /// changed the vault (`BackupReminder`) and when the reminder was last
    /// dismissed — all three together, the same as Android's
    /// `clearBackupHistory`.
    ///
    /// They are facts about one particular vault. When that vault is
    /// erased, "Backed up …" would be a false statement about whatever
    /// replaces it: an export of the erased vault is no backup of the new
    /// one, and a reminder dismissed for the old vault must not stay
    /// hidden for the new one (FR-EX-2). Until 2026-12-13 only the import
    /// record went. Preferences proper — lock timing, appearance,
    /// clipboard, hidden codes — are the user's, not the vault's, and
    /// stay.
    ///
    /// Works on the defaults, not on a settings object: the session
    /// forgets these with the onboarding flag — at an erase, and when it
    /// finds nothing of a vault on the phone — whether or not a settings
    /// object exists yet. One that does is told
    /// (`backupHistoryForgotten`).
    static func forgetBackupHistory(in defaults: UserDefaults) {
        defaults.removeObject(forKey: Keys.lastExportTimestamp)
        defaults.removeObject(forKey: Keys.lastBackupBannerDismissedAt)
        BackupReminder.forgetImportChange(in: defaults)
        NotificationCenter.default.post(name: backupHistoryForgotten, object: defaults)
    }

    /// What this object holds of the backup history, brought in line with
    /// the defaults after they were told to forget it.
    private func takeUpForgottenBackupHistory() {
        if lastExportTimestamp != nil, defaults.object(forKey: Keys.lastExportTimestamp) == nil {
            lastExportTimestamp = nil
        }
        if lastBackupBannerDismissedAt != nil, defaults.object(forKey: Keys.lastBackupBannerDismissedAt) == nil {
            lastBackupBannerDismissedAt = nil
        }
    }
}
