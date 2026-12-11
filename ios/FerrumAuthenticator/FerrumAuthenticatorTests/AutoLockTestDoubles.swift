//
//  AutoLockTestDoubles.swift
//  FerrumAuthenticatorTests
//
//  The fakes `AutoLockController` and `AppLockCoordinator` are driven with
//  in tests: a scheduler that records instead of waiting, and a clock the
//  test moves by hand. Shared by `AutoLockControllerTests`,
//  `AppLockCoordinatorTests` and `VaultSessionReauthTests`.
//

import Foundation
@testable import FerrumAuthenticator

/// One call to `FakeAutoLockScheduler.schedule`.
final class FakeScheduledAction: AutoLockCancellable {
    let seconds: TimeInterval
    private let action: () -> Void
    private(set) var cancelCount = 0
    private(set) var hasFired = false

    init(seconds: TimeInterval, action: @escaping () -> Void) {
        self.seconds = seconds
        self.action = action
    }

    var isCancelled: Bool { cancelCount > 0 }

    /// Still waiting to run: neither cancelled nor already fired.
    var isOutstanding: Bool { !isCancelled && !hasFired }

    func cancel() { cancelCount += 1 }

    /// Runs the action the way a real timer would: at most once, and not
    /// at all once cancelled.
    func fire() {
        guard isOutstanding else { return }
        hasFired = true
        action()
    }
}

/// Never waits. A test decides whether, and when, a scheduled action runs.
/// Leaving one un-fired is how a test models the app being suspended (or
/// the device asleep) for the whole delay — the case a real dispatch timer
/// cannot be relied on for.
final class FakeAutoLockScheduler: AutoLockScheduler {
    private(set) var scheduledCalls: [FakeScheduledAction] = []

    func schedule(after seconds: TimeInterval, action: @escaping () -> Void) -> AutoLockCancellable {
        let scheduled = FakeScheduledAction(seconds: seconds, action: action)
        scheduledCalls.append(scheduled)
        return scheduled
    }

    var outstanding: [FakeScheduledAction] { scheduledCalls.filter(\.isOutstanding) }

    /// Fires the most recently scheduled action, if it is still due.
    func fireLast() {
        scheduledCalls.last?.fire()
    }

    /// Fires the next action that is still due, oldest first. Returns
    /// whether there was one.
    @discardableResult
    func fireNext() -> Bool {
        guard let next = outstanding.first else { return false }
        next.fire()
        return true
    }
}

/// A clock that only moves when the test says so — independent of the
/// scheduler, exactly as a continuous clock is independent of whether the
/// app's timers got to run.
final class FakeAutoLockClock: AutoLockClock {
    private var seconds: TimeInterval

    init(startingAt seconds: TimeInterval = 10_000) {
        self.seconds = seconds
    }

    func now() -> TimeInterval { seconds }

    func advance(by interval: TimeInterval) {
        seconds += interval
    }
}
