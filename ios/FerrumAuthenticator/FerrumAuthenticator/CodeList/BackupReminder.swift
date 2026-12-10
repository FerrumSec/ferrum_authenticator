//
//  BackupReminder.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-EX-2: pure decision logic for the Code list's dismissible
//  backup-reminder banner, kept free of `Date()`/`UserDefaults` so a test
//  can drive it with injected clock values instead of waiting out a real
//  30-day interval. `CodeListView` is the only caller — it supplies
//  `hasChangedSinceLastExport` from `VaultSession.hasChangedSince` and
//  `dismissedAt`/`now` from `AppSettings`/`Date()`.
//

import Foundation

enum BackupReminder {
    /// FR-EX-2: "returns after 30 days" — literally 30 days, not a
    /// calendar-month.
    static let reappearInterval: TimeInterval = 30 * 24 * 60 * 60

    /// `hasChangedSinceLastExport` is `VaultHandle.hasChangedSince`'s
    /// result (entries changed, including tombstones, since the last
    /// export — or since forever, if there has never been one). The
    /// banner never shows when that's `false`, regardless of dismissal
    /// state — there is nothing to remind about. When it's `true`, the
    /// banner shows unless it was dismissed within the last 30 days.
    static func shouldShowBanner(
        hasChangedSinceLastExport: Bool,
        dismissedAt: Date?,
        now: Date
    ) -> Bool {
        guard hasChangedSinceLastExport else { return false }
        guard let dismissedAt else { return true }
        return now.timeIntervalSince(dismissedAt) >= reappearInterval
    }
}
