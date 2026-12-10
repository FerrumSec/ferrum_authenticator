//
//  EntrySearch.swift
//  FerrumAuthenticator
//
//  Sprint S6, FR-OR-1: "results filter as the user types, across issuer and
//  account name" — a pure, in-memory filter over the entries the Code list
//  already has (`VaultSession.entries`). No core call: `FfiEntry` already
//  carries `issuer`/`account` as plain strings, and matching substrings in
//  already-decrypted, already-on-screen display text isn't parsing
//  untrusted input or cryptography (invariant I3) — it's string search over
//  data the core already handed back for display.
//
//  Case-insensitive, diacritic-insensitive (`.localizedStandardContains`,
//  the same comparison `NSPredicate`'s search templates and Spotlight use)
//  so "github" matches "GitHub" and "cafe" matches "Café" without this
//  shell hand-rolling Unicode folding.
//

import Foundation

enum EntrySearch {
    /// `query` is matched against both `issuer` and `account` — a hit on
    /// either is enough. An empty (or whitespace-only) query matches
    /// everything, so the Code list shows its full, unfiltered list until
    /// the user actually types something.
    static func filter(_ entries: [FfiEntry], query: String) -> [FfiEntry] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return entries }

        return entries.filter { entry in
            let issuerMatches = entry.issuer.map { $0.localizedStandardContains(trimmed) } ?? false
            let accountMatches = entry.account.localizedStandardContains(trimmed)
            return issuerMatches || accountMatches
        }
    }
}
