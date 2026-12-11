//
//  CameraPermissionPromptTests.swift
//  FerrumAuthenticatorTests
//
//  The camera-permission alert is drawn by iOS outside the app, so the app
//  resigns active while it is up. With the default "Immediately" auto-lock
//  that used to lock the vault and throw the user out of Add account before
//  they had answered. `CameraAuthorizationState.requestAccess` — the one
//  place both scanner screens ask for the camera — now counts the alert as
//  a self-initiated prompt; these tests stand in for the alert itself and
//  check that it is counted for exactly as long as it is up, whatever the
//  answer.
//

import XCTest
@testable import FerrumAuthenticator

@MainActor
final class CameraPermissionPromptTests: XCTestCase {

    /// What the stand-in alert saw while it was "on screen".
    @MainActor
    private final class Alert {
        private(set) var sawPromptInFlight: [Bool] = []
        func note(_ inFlight: Bool) { sawPromptInFlight.append(inFlight) }
    }

    @MainActor
    private final class LockCounter {
        private(set) var count = 0
        func lock() { count += 1 }
    }

    func testTheAlertIsCountedAsASelfInitiatedPromptWhileItIsUp() async {
        let prompts = SelfInitiatedPromptTracker()
        let alert = Alert()

        let state = await CameraAuthorizationState.requestAccess(tracking: prompts) {
            alert.note(prompts.isPromptInFlight)
            return true
        }

        XCTAssertEqual(state, .authorized)
        XCTAssertEqual(alert.sawPromptInFlight, [true])
        XCTAssertFalse(prompts.isPromptInFlight, "nothing stays in flight once the alert has been answered")
    }

    func testADeniedRequestIsReportedAndLeavesNothingInFlight() async {
        let prompts = SelfInitiatedPromptTracker()

        let state = await CameraAuthorizationState.requestAccess(tracking: prompts) { false }

        XCTAssertEqual(state, .denied)
        XCTAssertFalse(prompts.isPromptInFlight)
    }

    func testImmediateAutoLockDoesNotFireOnTheAlertsOwnResignActive() async {
        let prompts = SelfInitiatedPromptTracker()
        let clock = FakeAutoLockClock()
        let locks = LockCounter()
        let controller = AutoLockController(
            scheduler: FakeAutoLockScheduler(),
            clock: clock,
            prompts: prompts,
            timing: { .immediately },
            onLock: { locks.lock() }
        )

        let state = await CameraAuthorizationState.requestAccess(tracking: prompts) {
            // The alert is up: iOS tells the app it resigned active.
            controller.appWillResignActive()
            return true
        }
        clock.advance(by: 0.4)
        controller.appDidBecomeActive()

        XCTAssertEqual(state, .authorized)
        XCTAssertEqual(locks.count, 0, "answering the camera alert must not lock the vault")

        // And the next ordinary resign-active locks exactly as before.
        controller.appWillResignActive()
        XCTAssertEqual(locks.count, 1)
    }
}
