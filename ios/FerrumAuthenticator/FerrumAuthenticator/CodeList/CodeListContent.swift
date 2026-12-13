//
//  CodeListContent.swift
//  FerrumAuthenticator
//
//  What the code list draws where its accounts go — decided here, apart
//  from the view, so that it can be held to by a test.
//
//  The one thing that must not happen: "No accounts yet" over a vault that
//  has accounts. There are no backups of a vault by design, so a user who
//  is shown the empty state may take the only copy for gone. The list in
//  hand is empty in three cases, and only one of them is the vault's own
//  account of itself (`EntriesReading`):
//
//  - the latest read of the list in this opening answered, with no
//    accounts: the empty state;
//  - the latest read was broken off by the core — whether or not an
//    earlier one answered: the one sentence for a call the core broke off,
//    where the empty state would be. The read is made again at the next
//    tick;
//  - no read has been made yet: nothing, for the moment before the first
//    one.
//
//  A list that holds accounts is drawn as it is, whatever became of the
//  latest read: it is what the core last said, and the next tick reads it
//  again.
//
//  (Review, 2026-12-13: the second used to be drawn as the first, for the
//  first read after an unlock. A second review of `dd948fb` found it still
//  reachable once an answer had come in: the core answers "none", the
//  first accounts are added or imported, the save goes through, and the
//  read after it is broken off — "No accounts yet" under "N added". It is
//  the *latest* read that has to have answered.)
//

import Foundation

enum CodeListContent: Equatable {
    /// The accounts.
    case accounts
    /// "No accounts yet", and the way to add the first.
    case noAccountsYet
    /// The list could not be read: the one sentence, and nothing else.
    case notRead
    /// Nothing yet.
    case nothing

    static func decide(entries: [FfiEntry], reading: EntriesReading) -> CodeListContent {
        guard entries.isEmpty else { return .accounts }
        switch reading {
        case .answered:
            return .noAccountsYet
        case .unanswered(brokeOff: true):
            return .notRead
        case .unanswered(brokeOff: false):
            return .nothing
        }
    }
}
