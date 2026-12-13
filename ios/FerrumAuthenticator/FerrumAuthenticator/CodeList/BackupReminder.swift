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
    // MARK: Whether anything changed since the last export

    /// Whether the vault holds something the last export does not — what
    /// the banner is about (owner's decision, 2026-12-13: "the apps
    /// remember the import").
    ///
    /// Two things say so, and either is enough:
    ///
    /// - `coreSaysChanged`: the core's `hasChangedSince(lastExportAt ?? 0)`
    ///   — an account added, edited or deleted since then, by its own
    ///   dates (I3: compared in the core);
    /// - an import changed the vault after the last export:
    ///   `lastImportChangeAt` is later than `lastExportAt`, or there has
    ///   been no export at all. This is what the core cannot see: an
    ///   account an import adds from a Ferrum backup keeps the file's
    ///   dates.
    ///
    /// "Later" is the core's own comparison, `>`, in the same whole
    /// seconds: the import's time is treated as one more date the core
    /// would have compared. An export after the import quiets the banner
    /// by being later; nothing is cleared. Both times are the shell's own
    /// records of when it did something — comparing them reads nothing
    /// from a file and decides nothing about an account (I3).
    ///
    /// The 30 days for which a dismissed banner stays away are untouched
    /// by this (`shouldShowBanner`): a banner dismissed last week stays
    /// hidden after an import, as it does after an account is added.
    static func changedSinceLastExport(
        coreSaysChanged: Bool, lastImportChangeAt: Int64?, lastExportAt: Int64?
    ) -> Bool {
        if coreSaysChanged {
            return true
        }
        guard let lastImportChangeAt else { return false }
        return lastImportChangeAt > (lastExportAt ?? 0)
    }

    /// Whether an import that ended with `report` changed the vault: it
    /// added an account, or an answer of "The file" updated one. An import
    /// that only skipped changed nothing, and is not remembered.
    static func changedTheVault(_ report: FfiMergeReport) -> Bool {
        report.added > 0 || report.updated > 0
    }

    // MARK: The record of the last import that changed the vault

    /// Where the record is kept: one number, the time in whole seconds.
    /// Nothing of what was imported.
    ///
    /// Written by `VaultSession` for an import, or an answer to its
    /// questions, that changed the vault (`changedTheVault`) — and for one
    /// the core broke off, whose numbers never arrive: that one *may* have
    /// changed the vault, and a reminder that was not needed is the safe
    /// mistake. Not written for an import the core refused, one that only
    /// skipped, or a cancel.
    static let lastImportChangeDefaultsKey = "com.ferrumsec.authenticator.settings.lastImportChangeTimestamp"

    /// Records that an import changed the vault at `moment`.
    ///
    /// What `UserDefaults` gives, and no more: the value is set in this
    /// process before this returns — a lock, or anything else that reads
    /// it here, finds it — and is handed to storage by the system
    /// afterwards, asynchronously. So a process that ends in the instant
    /// after this call may lose the record. (A probe on **macOS** — a
    /// value set and the process ended at once, by `abort()` and by
    /// `_exit`, twenty times each — kept it every time. That is what one
    /// Mac did, not a promise, and iOS was not probed.) A record lost that
    /// way is a reminder that does not speak for an import whose accounts
    /// are in the vault; `hasChangedSince` still speaks for everything
    /// that carries a newer date.
    static func recordImportChange(at moment: Date, in defaults: UserDefaults) {
        defaults.set(Int64(moment.timeIntervalSince1970), forKey: lastImportChangeDefaultsKey)
    }

    /// When an import last changed the vault; `nil` if none has.
    static func lastImportChange(in defaults: UserDefaults) -> Int64? {
        guard defaults.object(forKey: lastImportChangeDefaultsKey) != nil else { return nil }
        return Int64(defaults.integer(forKey: lastImportChangeDefaultsKey))
    }

    /// Forgets the record: the vault it was about has been erased.
    static func forgetImportChange(in defaults: UserDefaults) {
        defaults.removeObject(forKey: lastImportChangeDefaultsKey)
    }

    // MARK: Whether the banner is shown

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

/// Writes the record of an import that changed the vault — from whichever
/// thread the core answered on, which for a backup is not the main one.
///
/// `UserDefaults` may be used from any thread (its own documentation says
/// so); the compiler has not been told. This type says it, for this one
/// write.
struct ImportChangeRecorder: @unchecked Sendable {
    let defaults: UserDefaults

    func recordNow() {
        BackupReminder.recordImportChange(at: Date(), in: defaults)
    }

    /// The whole backup history kept in these defaults is forgotten: the
    /// vault it was about is gone (`AppSettings.forgetBackupHistory`).
    @MainActor
    func forgetBackupHistory() {
        AppSettings.forgetBackupHistory(in: defaults)
    }
}
