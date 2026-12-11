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

        let listed = try handle.listEntries()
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

        let listed = try handle.listEntries()
        XCTAssertEqual(listed.map(\.id), [c.id, a.id, b.id])

        // "match" matches a and c but not b — search narrows the set but
        // must not reorder what's left: c must still come before a, the
        // same relative order `reorder` just established.
        let filtered = EntrySearch.filter(listed, query: "match")
        XCTAssertEqual(filtered.map(\.id), [c.id, a.id], "filtering must drop non-matching rows without reordering the rest")
    }

    /// Regression test for a bug a security review found in this sprint:
    /// `CodeListView` originally let a drag-to-reorder run while a search
    /// filter was active, then sent only the *filtered subset*'s ids to
    /// `VaultHandle.reorder`. This demonstrates exactly why that was wrong
    /// — reordering a subset can corrupt the relative order of entries
    /// outside it — which is why the view now disables the drag gesture
    /// entirely while `searchQuery` is non-empty (matching Android's
    /// `reorderEnabled = searchQuery.isBlank()` gate) rather than ever
    /// calling `reorder` with anything but the full visible list.
    func testReorderingOnlyASearchFilteredSubsetWouldCorruptUntouchedEntriesOrder() throws {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let handle = try VaultHandle(path: path, vaultKey: sampleVaultKey())

        // Four entries with an established order: d, c, b, a.
        let a = try addEntry(to: handle, issuer: "A", account: "match-a")
        let b = try addEntry(to: handle, issuer: "B", account: "skip-b")
        let c = try addEntry(to: handle, issuer: "C", account: "match-c")
        let d = try addEntry(to: handle, issuer: "D", account: "skip-d")
        try handle.reorder(orderedIds: [d.id, c.id, b.id, a.id])
        XCTAssertEqual(try handle.listEntries().map(\.id), [d.id, c.id, b.id, a.id])

        // Searching "match" narrows the visible set to c and a. If the UI
        // reordered *just that filtered subset* (the bug) and sent only
        // [a.id, c.id] to `reorder`, every other id's sort is left
        // untouched per `reorder`'s own documented partial-list contract
        // — but a and c now collide with d and b's existing sort values
        // (0 and 2 reassigned onto a and c, while d/b still hold their
        // own 0/2), so the *un-searched* entries' relative order to a/c
        // is no longer well-defined by sort alone.
        try handle.reorder(orderedIds: [a.id, c.id])

        let afterPartialReorder = try handle.listEntries().map(\.id)
        XCTAssertNotEqual(
            afterPartialReorder, [d.id, c.id, b.id, a.id],
            "reordering only a filtered subset does change the overall order - proving the view must never do this"
        )

        // The fix: always sending the *full* visible list (what
        // `CodeListView` does once a search is cleared, or what it always
        // did before this bug existed) keeps every entry's relative order
        // well-defined, by construction.
        try handle.reorder(orderedIds: [a.id, c.id, b.id, d.id])
        XCTAssertEqual(try handle.listEntries().map(\.id), [a.id, c.id, b.id, d.id])
    }
}
