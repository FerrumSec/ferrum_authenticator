//
//  ExportFailureMessage.swift
//  FerrumAuthenticator
//
//  What the two export screens say when an export does not happen. Since
//  2026-12-11 every export starts with a fresh authentication inside
//  `VaultSession` (FR-LK-5, owner's decision: ask on every export), so a
//  cancelled Face ID prompt is now an ordinary way for one to end — and it
//  has to say that nothing was exported, in words of its own.
//
//  Fixed strings only (I2): neither LocalAuthentication's nor the core's
//  error text is shown, and neither is the system's for a save that
//  failed.
//
//  An export that ends because the vault locked — while the prompt was up,
//  or while the key was being derived — says nothing: `message(for:)` is
//  `nil` for it (`VaultFailureMessage`'s first rule). It used to read
//  "Unlock Ferrum before doing that." on a screen the Lock screen had
//  already replaced.
//

//  2026-12-12: an encrypted export the core refuses to write. The core
//  writes no backup its own import would bring back short, and says so
//  with `Malformed` — which this screen used to show as "This file's
//  contents don't look right.", the sentence for a file that was *read*.
//  Nothing was read. Two things are said instead (`failure(for:…)`):
//
//  - if accounts in the vault are the reason — a name or a note over its
//    length limit, a setup key that is too long, too much data from a
//    later version; only a vault from before those limits, or one last
//    saved by a later version, holds any — they are named, with why, and
//    what to do about it (`ExportBlockersNotice`). The core is asked which
//    they are (`entriesBlockingExport`); nothing is read out of its
//    refusal's text;
//  - otherwise, that the backup could not be written.
//
//  2026-12-13: and if the core does not answer that question — it broke
//  the lookup off — the one sentence for a call the core broke off is
//  said ("Something went wrong. Try again."), the same as Android. It
//  used to be taken for "no account is the reason", and the screen then
//  said that the backup could not be written, which nobody had found out.
//  A lookup that found the vault locked says nothing, like every other
//  call that did.
//
//  The plain-text exports are not refused for such an account — they write
//  it as it is — so none of this applies to them.
//

import Foundation

enum ExportFailureMessage {
    static let notAuthenticated = "Ferrum couldn't confirm it's you, so nothing was exported. Try again."
    static let unexpected = "Ferrum couldn't create the export. Try again."
    /// The system save sheet reported a failure (not a cancel).
    static let notSaved = "Couldn't save the file. Try again."
    /// The core refused to write the backup, and no account is the reason
    /// (more accounts or more bytes than a backup may hold, or a backup
    /// that did not read back).
    static let couldNotWriteBackup = "Ferrum couldn't write this backup."

    /// The sentence to show, or `nil` to show nothing (the vault locked).
    static func message(for error: Error) -> String? {
        VaultFailureMessage.message(for: error, notAuthenticated: notAuthenticated, otherwise: unexpected)
    }

    /// What the Export screen shows for an encrypted export that failed.
    enum Failure: Equatable {
        /// The vault locked: nothing.
        case nothing
        case message(String)
        /// Accounts in the vault keep it from being exported.
        case blockedByAccounts(ExportBlockersNotice)
    }

    /// What to show for an encrypted export that failed with `error`.
    /// `blockers` asks the core which accounts keep the vault from being
    /// exported — it is called only when the core refused to write the
    /// backup — and `entries` is the list the screen already holds, to
    /// name them by.
    ///
    /// `blockers` throws when the core did not answer
    /// (`VaultSession.entriesBlockingExport`). Then nothing is known
    /// about why the export was refused, and nothing is made up: a lookup
    /// the core broke off says the one sentence for that; one that found
    /// the vault locked says nothing.
    static func failure(
        for error: Error,
        blockers: () throws -> [FfiExportBlocker],
        entries: [FfiEntry]
    ) -> Failure {
        if case .Malformed? = error as? FfiVaultError {
            let found: [FfiExportBlocker]
            do {
                found = try blockers()
            } catch is CoreBrokeOff {
                return .message(VaultFailureMessage.brokeOff)
            } catch {
                // Locked: the Lock screen is in front. Anything else the
                // core answers the lookup with leaves what was known
                // before it was asked — the backup was not written.
                return VaultFailureMessage.isLocked(error) ? .nothing : .message(couldNotWriteBackup)
            }
            if let notice = ExportBlockersNotice(blockers: found, entries: entries) {
                return .blockedByAccounts(notice)
            }
            return .message(couldNotWriteBackup)
        }
        guard let message = message(for: error) else { return .nothing }
        return .message(message)
    }
}

/// What the Export screen says when accounts in the vault keep it from
/// being exported: how many, up to five of them by name with why, and what
/// to do.
struct ExportBlockersNotice: Equatable {
    struct Account: Equatable, Identifiable {
        let id: Int
        /// The account as the code list names it. Can itself be far longer
        /// than a line: the screen shows one line of it.
        let name: String
        let reasons: String
    }

    /// The most accounts named; the rest are counted.
    static let mostAccountsListed = 5
    static let unknownAccount = "An account"
    static let adviceToShorten = "Shorten it in Edit account, then export again."

    let headline: String
    let accounts: [Account]
    /// "and 3 more", when there are more than are listed.
    let more: String?
    /// Present when something listed can be put right by an edit.
    let advice: String?

    /// `nil` when there is nothing to name.
    init?(blockers: [FfiExportBlocker], entries: [FfiEntry]) {
        guard !blockers.isEmpty else { return nil }
        headline = blockers.count == 1
            ? "Ferrum can't export yet. 1 account holds something too long to export:"
            : "Ferrum can't export yet. \(blockers.count) accounts hold something too long to export:"

        let listed = Array(blockers.prefix(Self.mostAccountsListed))
        accounts = listed.enumerated().map { index, blocker in
            // The blockers are in the vault's stored order, not the
            // list's: matched by id.
            let entry = entries.first { $0.id == blocker.entryId }
            return Account(
                id: index,
                name: entry.map { ImportChoicesText.accountTitle(issuer: $0.issuer, account: $0.account) }
                    ?? Self.unknownAccount,
                reasons: blocker.reasons.map(Self.text(for:)).joined(separator: ", ")
            )
        }
        let unlisted = blockers.count - listed.count
        more = unlisted > 0 ? "and \(unlisted) more" : nil
        let canBeShortened = listed.contains { blocker in
            blocker.reasons.contains { [.issuerTooLong, .accountTooLong, .noteTooLong].contains($0) }
        }
        advice = canBeShortened ? Self.adviceToShorten : nil
    }

    static func text(for reason: FfiExportBlockReason) -> String {
        switch reason {
        case .issuerTooLong:
            return "issuer over 255 characters"
        case .accountTooLong:
            return "account name over 255 characters"
        case .noteTooLong:
            return "note over 4,096 characters"
        case .secretTooLong:
            return "setup key too long"
        case .tooMuchUnknownData:
            return "too much data from a newer version of Ferrum"
        }
    }
}

// The notice holds account names — the user's own data, shown and nothing
// else. It describes itself by its size only, also to `dump` and the
// debugger's summary, so that a name cannot ride out in a description.
extension ExportBlockersNotice: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String { "ExportBlockersNotice(\(accounts.count) named)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }
}

extension ExportBlockersNotice.Account: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String { "Account(\(id))" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }
}
