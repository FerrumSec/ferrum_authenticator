//
//  EntryReorderTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S7, FR-OR-2/FR-AX-1: the pure move logic behind the VoiceOver
//  "Move up"/"Move down" accessibility actions `CodeRowView` adds this
//  sprint — see `EntryReorder.swift`'s own header for why this closes a
//  prior sprint's closing-review gap (drag-to-reorder had no accessible
//  alternative).
//

import XCTest
@testable import FerrumAuthenticator

final class EntryReorderTests: XCTestCase {

    private func entry(id: String) -> FfiEntry {
        FfiEntry(
            id: id, otpType: .totp, issuer: id, account: id, algorithm: .sha1,
            digits: 6, periodSecs: 30, counter: nil, note: nil, favorite: false,
            sort: 0, createdAt: 0, updatedAt: 0
        )
    }

    func testMoveUpSwapsWithThePreviousEntry() {
        let entries = [entry(id: "a"), entry(id: "b"), entry(id: "c")]
        let moved = EntryReorder.moveUp(id: "b", in: entries)
        XCTAssertEqual(moved.map(\.id), ["b", "a", "c"])
    }

    func testMoveDownSwapsWithTheNextEntry() {
        let entries = [entry(id: "a"), entry(id: "b"), entry(id: "c")]
        let moved = EntryReorder.moveDown(id: "b", in: entries)
        XCTAssertEqual(moved.map(\.id), ["a", "c", "b"])
    }

    func testMoveUpOnTheFirstEntryIsANoOp() {
        let entries = [entry(id: "a"), entry(id: "b")]
        XCTAssertEqual(EntryReorder.moveUp(id: "a", in: entries).map(\.id), ["a", "b"])
    }

    func testMoveDownOnTheLastEntryIsANoOp() {
        let entries = [entry(id: "a"), entry(id: "b")]
        XCTAssertEqual(EntryReorder.moveDown(id: "b", in: entries).map(\.id), ["a", "b"])
    }

    func testMovingAnUnknownIdIsANoOp() {
        let entries = [entry(id: "a"), entry(id: "b")]
        XCTAssertEqual(EntryReorder.moveUp(id: "missing", in: entries).map(\.id), ["a", "b"])
        XCTAssertEqual(EntryReorder.moveDown(id: "missing", in: entries).map(\.id), ["a", "b"])
    }

    func testMoveUpOnASingleEntryListIsANoOp() {
        let entries = [entry(id: "a")]
        XCTAssertEqual(EntryReorder.moveUp(id: "a", in: entries).map(\.id), ["a"])
    }

    func testRepeatedMoveUpWalksAnEntryToTheFront() {
        var entries = [entry(id: "a"), entry(id: "b"), entry(id: "c"), entry(id: "d")]
        entries = EntryReorder.moveUp(id: "d", in: entries)
        entries = EntryReorder.moveUp(id: "d", in: entries)
        entries = EntryReorder.moveUp(id: "d", in: entries)
        XCTAssertEqual(entries.map(\.id), ["d", "a", "b", "c"])
    }
}
