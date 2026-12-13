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
//  - the core has answered, in this opening, with no accounts: the empty
//    state;
//  - a read was made and the core broke it off, and none has answered
//    yet: the one sentence for a call the core broke off, where the empty
//    state would be. The read is made again at the next tick;
//  - no read has been made yet: nothing, for the moment before the first
//    one.
//
//  (Review, 2026-12-13: the second used to be drawn as the first, for the
//  first read after an unlock.)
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
