//
//  AutoLockControllerTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S4, FR-LK-2: drives `AutoLockController` with a fake
//  `AutoLockScheduler` so "1 minute"/"5 minutes" are proven by their
//  scheduled duration and an explicit, manual fire — never a live wait.
//

import XCTest
@testable import FerrumAuthenticator

@MainActor
final class AutoLockControllerTests: XCTestCase {

    private final class FakeCancellable: AutoLockCancellable {
        private(set) var cancelCount = 0
        func cancel() { cancelCount += 1 }
    }

    private final class FakeScheduler: AutoLockScheduler {
        struct Scheduled {
            let seconds: TimeInterval
            let action: () -> Void
            let cancellable: FakeCancellable
        }
        private(set) var scheduledCalls: [Scheduled] = []

        func schedule(after seconds: TimeInterval, action: @escaping () -> Void) -> AutoLockCancellable {
            let cancellable = FakeCancellable()
            scheduledCalls.append(Scheduled(seconds: seconds, action: action, cancellable: cancellable))
            return cancellable
        }

        func fireLast() {
            scheduledCalls.last?.action()
        }
    }

    func testImmediatelyLocksSynchronouslyWithoutSchedulingATimer() {
        let scheduler = FakeScheduler()
        var lockCount = 0
        let controller = AutoLockController(scheduler: scheduler, timing: { .immediately }, onLock: { lockCount += 1 })

        controller.appWillResignActive()

        XCTAssertEqual(lockCount, 1, "'immediately' must lock synchronously on resign-active, not on a timer")
        XCTAssertTrue(scheduler.scheduledCalls.isEmpty)
    }

    func testOneMinuteSchedulesA60SecondTimerAndOnlyLocksWhenItFires() {
        let scheduler = FakeScheduler()
        var lockCount = 0
        let controller = AutoLockController(scheduler: scheduler, timing: { .oneMinute }, onLock: { lockCount += 1 })

        controller.appWillResignActive()

        XCTAssertEqual(scheduler.scheduledCalls.count, 1)
        XCTAssertEqual(scheduler.scheduledCalls.first?.seconds, 60)
        XCTAssertEqual(lockCount, 0, "must not lock before the scheduled timer actually fires")

        scheduler.fireLast()
        XCTAssertEqual(lockCount, 1)
    }

    func testFiveMinutesSchedulesA300SecondTimer() {
        let scheduler = FakeScheduler()
        let controller = AutoLockController(scheduler: scheduler, timing: { .fiveMinutes }, onLock: {})

        controller.appWillResignActive()

        XCTAssertEqual(scheduler.scheduledCalls.first?.seconds, 300)
    }

    func testReturningBeforeTheTimerFiresCancelsItAndNeverLocks() {
        let scheduler = FakeScheduler()
        var lockCount = 0
        let controller = AutoLockController(scheduler: scheduler, timing: { .fiveMinutes }, onLock: { lockCount += 1 })

        controller.appWillResignActive()
        controller.appDidBecomeActive()

        XCTAssertEqual(scheduler.scheduledCalls.first?.cancellable.cancelCount, 1)
        XCTAssertEqual(lockCount, 0)
        XCTAssertFalse(controller.hasPendingLock)
    }

    func testResigningActiveAgainCancelsAnyStillPendingTimerFirst() {
        // Two resigns without a become-active in between (e.g. the system
        // calls willResignActive more than once) must not leave two
        // timers racing to lock.
        let scheduler = FakeScheduler()
        let controller = AutoLockController(scheduler: scheduler, timing: { .fiveMinutes }, onLock: {})

        controller.appWillResignActive()
        let firstCancellable = scheduler.scheduledCalls.first?.cancellable
        controller.appWillResignActive()

        XCTAssertEqual(firstCancellable?.cancelCount, 1)
        XCTAssertEqual(scheduler.scheduledCalls.count, 2)
    }

    func testTimingIsReadLiveOnEveryResignNotCachedAtConstruction() {
        // FR-ST-1: a Settings change must take effect without a restart —
        // this is what makes that true for auto-lock specifically.
        let scheduler = FakeScheduler()
        var currentTiming = AutoLockTiming.fiveMinutes
        let controller = AutoLockController(scheduler: scheduler, timing: { currentTiming }, onLock: {})

        controller.appWillResignActive()
        XCTAssertEqual(scheduler.scheduledCalls.first?.seconds, 300)

        controller.appDidBecomeActive()
        currentTiming = .oneMinute
        controller.appWillResignActive()

        XCTAssertEqual(scheduler.scheduledCalls.last?.seconds, 60)
    }
}
