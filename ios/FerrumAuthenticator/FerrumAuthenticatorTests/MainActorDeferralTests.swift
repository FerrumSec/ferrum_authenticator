//
//  MainActorDeferralTests.swift
//  FerrumAuthenticatorTests
//
//  Regression test for the Favourite-toggle hang: proves
//  `MainActorDeferral.run` actually defers — the action must not run
//  within the same synchronous call that scheduled it, only afterward —
//  which is the mechanism `EntryDetailView`'s Favourite `Toggle` now
//  relies on to keep `session.setFavorite`'s `@Published entries` mutation
//  out of the Toggle's own gesture-driven update pass. See
//  `MainActorDeferral.swift`'s own header for the full root-cause story
//  this change fixes.
//

import XCTest
@testable import FerrumAuthenticator

final class MainActorDeferralTests: XCTestCase {

    /// The core regression: calling `run` must return before `action` has
    /// run — if this ever regresses back to running `action` inline, the
    /// Favourite toggle (and anything else that adopts this helper) is
    /// exposed to the same "publishing changes from within view updates"
    /// hang this change fixes, even though nothing here depends on a live
    /// `Toggle` or `VaultSession` to prove it.
    @MainActor
    func testRunDoesNotExecuteActionSynchronously() async {
        var didRun = false

        MainActorDeferral.run { didRun = true }

        XCTAssertFalse(
            didRun,
            "MainActorDeferral.run must not execute its action within the caller's own synchronous call stack"
        )

        // Give the scheduled `Task` a turn to actually run.
        await Task.yield()

        XCTAssertTrue(didRun, "the deferred action must still run, just not synchronously")
    }

    /// Several deferred actions scheduled back-to-back (mirroring a user
    /// tapping the toggle, it failing, and the view resetting — or just a
    /// fast double-tap) must all eventually run, in the order they were
    /// scheduled, rather than only the first or last one winning.
    @MainActor
    func testMultipleDeferredActionsAllRunInSchedulingOrder() async {
        var order: [Int] = []

        MainActorDeferral.run { order.append(1) }
        MainActorDeferral.run { order.append(2) }
        MainActorDeferral.run { order.append(3) }

        XCTAssertTrue(order.isEmpty, "none of the three actions must have run yet")

        await Task.yield()
        await Task.yield()
        await Task.yield()

        XCTAssertEqual(order, [1, 2, 3])
    }
}
