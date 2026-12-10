//
//  EntryOrderingTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6, FR-OR-2: proves the exact property `CodeListView.swift`'s own
//  header now relies on — "`VaultHandle.listEntries()` already returns
//  entries favorites-first, sorted ascending by `sort`... this view renders
//  that order as-is and never re-sorts it itself" — end to end against the
//  real core: add entries out of the order we want, favorite one and
//  reorder the rest with the real `VaultHandle` calls, then confirm
//  `listEntries()`'s own order survives a pass through `EntrySearch.filter`
//  unchanged (the exact call `CodeListView.syncDisplayOrder()` makes).
//  There is no client-side sort left anywhere in this chain to fight it.
//

import XCTest
@testable import FerrumAuthenticator

final class EntryOrderingTests: XCTestCase {

    private var tempDirectory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("EntryOrderingTests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws {
        if let tempDirectory, FileManager.default.fileExists(atPath: tempDirectory.path) {
            try? FileManager.default.removeItem(at: tempDirectory)
        }
        try super.tearDownWithError()
    }

    private func sampleVaultKey() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for index in bytes.indices { bytes[index] = UInt8(index) }
        return Data(bytes)
    }

    private func addEntry(to handle: VaultHandle, issuer: String, account: String) throws -> FfiEntry {
        let draft = try validateManualEntry(
            otpType: .totp, issuer: issuer, account: account, secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        return try handle.addEntry(draft: draft)
    }

    func testListEntriesFavoritesFirstOrderSurvivesEntrySearchFilterUnchanged() throws {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let handle = try VaultHandle(path: path, vaultKey: sampleVaultKey())

        // Created in alphabetical order (Alpha, Bravo, Charlie) — a naive
        // client-side "sort alphabetically" or "sort by creation order"
        // re-derivation would keep this exact order by accident, so this
        // alone wouldn't prove anything. Favoriting Charlie (created
        // last, alphabetically last) is what makes the two diverge.
        let alpha = try addEntry(to: handle, issuer: "Alpha", account: "a")
        let bravo = try addEntry(to: handle, issuer: "Bravo", account: "b")
        let charlie = try addEntry(to: handle, issuer: "Charlie", account: "c")

        _ = try handle.setFavorite(id: charlie.id, favorite: true)

        let listed = handle.listEntries()
        XCTAssertEqual(listed.map(\.id), [charlie.id, alpha.id, bravo.id], "listEntries must put the favorite first")

        // The exact call `CodeListView.syncDisplayOrder()` makes with an
        // empty search query — must change nothing about the order.
        let displayOrder = EntrySearch.filter(listed, query: "")
        XCTAssertEqual(displayOrder.map(\.id), listed.map(\.id), "CodeListView's display order must match listEntries' order exactly")
    }

    func testReorderThenListEntriesOrderSurvivesEntrySearchFilterUnchanged() throws {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let handle = try VaultHandle(path: path, vaultKey: sampleVaultKey())

        let a = try addEntry(to: handle, issuer: "A", account: "match-a")
        let b = try addEntry(to: handle, issuer: "B", account: "skip-b")
        let c = try addEntry(to: handle, issuer: "C", account: "match-c")

        // The exact kind of call `CodeListView.commitReorder()` makes: the
        // full list of currently-visible ids, in the user's chosen order.
        try handle.reorder(orderedIds: [c.id, a.id, b.id])

        let listed = handle.listEntries()
        XCTAssertEqual(listed.map(\.id), [c.id, a.id, b.id])

        // "match" matches a and c but not b — search narrows the set but
        // must not reorder what's left: c must still come before a, the
        // same relative order `reorder` just established.
        let filtered = EntrySearch.filter(listed, query: "match")
        XCTAssertEqual(filtered.map(\.id), [c.id, a.id], "filtering must drop non-matching rows without reordering the rest")
    }
}
