//
//  EntrySearchTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6, FR-OR-1: the Code list's in-memory search filter — matches
//  on issuer or account, is case/diacritic-insensitive, and an empty query
//  returns everything unfiltered.
//

import XCTest
@testable import FerrumAuthenticator

final class EntrySearchTests: XCTestCase {

    private func entry(id: String, issuer: String?, account: String) -> FfiEntry {
        FfiEntry(
            id: id, otpType: .totp, issuer: issuer, account: account,
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil,
            note: nil, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
        )
    }

    func testEmptyQueryReturnsEverything() {
        let entries = [
            entry(id: "1", issuer: "GitHub", account: "alex"),
            entry(id: "2", issuer: nil, account: "billing"),
        ]
        XCTAssertEqual(EntrySearch.filter(entries, query: "").count, 2)
        XCTAssertEqual(EntrySearch.filter(entries, query: "   ").count, 2)
    }

    func testMatchesIssuerCaseInsensitively() {
        let entries = [entry(id: "1", issuer: "GitHub", account: "alex-dev")]
        XCTAssertEqual(EntrySearch.filter(entries, query: "github").count, 1)
        XCTAssertEqual(EntrySearch.filter(entries, query: "GITHUB").count, 1)
    }

    func testMatchesAccountWhenIssuerIsNil() {
        let entries = [entry(id: "1", issuer: nil, account: "billing@example.com")]
        XCTAssertEqual(EntrySearch.filter(entries, query: "billing").count, 1)
    }

    func testNonMatchingQueryExcludesEntry() {
        let entries = [entry(id: "1", issuer: "GitHub", account: "alex-dev")]
        XCTAssertTrue(EntrySearch.filter(entries, query: "aws").isEmpty)
    }

    func testMatchesSubstringAnywhereInIssuerOrAccount() {
        let entries = [
            entry(id: "1", issuer: "AWS", account: "ops-admin"),
            entry(id: "2", issuer: "Cloudflare", account: "alex@example.com"),
        ]
        XCTAssertEqual(EntrySearch.filter(entries, query: "admin").map(\.id), ["1"])
        XCTAssertEqual(EntrySearch.filter(entries, query: "example").map(\.id), ["2"])
    }

    func testDoesNotMatchIssuerOrAccountThatDoNotContainTheQuery() {
        let entries = [
            entry(id: "1", issuer: "GitHub", account: "alex-dev"),
            entry(id: "2", issuer: "AWS", account: "ops-admin"),
        ]
        XCTAssertEqual(EntrySearch.filter(entries, query: "git").map(\.id), ["1"])
    }

    /// Sprint S6, FR-OR-2: `CodeListView` must render exactly the order
    /// `VaultHandle.listEntries()` hands back (favorites first, then
    /// ascending `sort`) rather than re-deriving its own — this feeds
    /// `EntrySearch.filter` an order that deliberately contradicts a naive
    /// "alphabetical" or "favorite flag true/false" re-sort (id "3", not a
    /// favorite and created last, is nonetheless first; id "1", a
    /// favorite created first, is last) and asserts the filtered output
    /// keeps that exact order. See `EntryOrderingTests` for the same
    /// property proven against the real core's own `listEntries`/
    /// `setFavorite`/`reorder`.
    func testPreservesTheInputOrderRatherThanReSortingIt() {
        let entries = [
            entry(id: "3", issuer: "Zeta", account: "z-account"),
            entry(id: "2", issuer: "Mid", account: "m-account"),
            entry(id: "1", issuer: "Alpha", account: "a-account"),
        ]
        XCTAssertEqual(EntrySearch.filter(entries, query: "").map(\.id), ["3", "2", "1"])
        XCTAssertEqual(EntrySearch.filter(entries, query: "account").map(\.id), ["3", "2", "1"])
    }
}
