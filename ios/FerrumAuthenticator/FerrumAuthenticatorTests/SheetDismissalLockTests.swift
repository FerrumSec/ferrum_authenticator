//
//  SheetDismissalLockTests.swift
//  FerrumAuthenticatorTests
//
//  Whether the Settings sheet may be swiped away (`SheetDismissalLock`):
//  not while an import started inside it is out. `SettingsView` applies
//  the modifier to the sheet's own content from this object's one
//  published flag; the screens pushed below hold and release it.
//
//  Held here: the lock itself. That a resolve holds it for exactly as long
//  as its call is out is in `ImportChoicesCoreTests`
//  (`testTheSheetIsKeptFromBeingSwipedAwayForAsLongAsAResolveIsOut`).
//  What stays a check on a device: that a sheet whose root has the
//  modifier does refuse the swipe, and that a lock still takes it away.
//

import Combine
import XCTest
@testable import FerrumAuthenticator

final class SheetDismissalLockTests: XCTestCase {

    @MainActor
    func testTheSheetIsFreeUntilSomethingHoldsItAndFreeAgainWhenThatLetsGo() {
        let lock = SheetDismissalLock()
        XCTAssertFalse(lock.isLocked)

        let hold = lock.hold()
        XCTAssertTrue(lock.isLocked)

        lock.release(hold)
        XCTAssertFalse(lock.isLocked)
        // Letting go twice is letting go once.
        lock.release(hold)
        XCTAssertFalse(lock.isLocked)
    }

    @MainActor
    func testItStaysLockedUntilEveryHoldHasBeenGivenBack() {
        // A backup's import and — were it possible — a resolve at once.
        let lock = SheetDismissalLock()
        let first = lock.hold()
        let second = lock.hold()
        XCTAssertNotEqual(first, second)
        XCTAssertTrue(lock.isLocked)

        lock.release(first)
        XCTAssertTrue(lock.isLocked, "the other is still out")
        lock.release(first)
        XCTAssertTrue(lock.isLocked, "giving the same one back again does not give back the other")
        lock.release(second)
        XCTAssertFalse(lock.isLocked)
    }

    @MainActor
    func testAHoldFromAnotherLockReleasesNothing() {
        let lock = SheetDismissalLock()
        let other = SheetDismissalLock()
        _ = lock.hold()
        lock.release(other.hold())
        XCTAssertTrue(lock.isLocked)
        XCTAssertTrue(other.isLocked)
    }

    @MainActor
    func testTheViewThatWatchesItIsToldOnlyWhenTheAnswerChanges() {
        // `SettingsView` redraws on each publish; a second hold while one
        // is out changes nothing it shows.
        let lock = SheetDismissalLock()
        var published: [Bool] = []
        let watching = lock.$isLocked.dropFirst().sink { published.append($0) }
        defer { watching.cancel() }

        let first = lock.hold()
        let second = lock.hold()
        lock.release(first)
        lock.release(second)
        lock.release(second)

        XCTAssertEqual(published, [true, false])
    }
}
