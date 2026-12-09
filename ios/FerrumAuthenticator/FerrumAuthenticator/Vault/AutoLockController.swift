//
//  AutoLockController.swift
//  FerrumAuthenticator
//
//  Sprint S4, FR-LK-2: starts/cancels the idle-lock timer. Deliberately
//  reacts to `UIApplication.willResignActiveNotification`/
//  `didBecomeActiveNotification` (per `ios-platform-security`), not
//  `didEnterBackgroundNotification` — resigning active also fires on an
//  incoming call, Control Center, or the notification-center swipe, none of
//  which reach "entered background," and all of which must still start the
//  idle clock (or lock immediately, for the default timing).
//
//  This file holds only the *decision* logic (when to call `onLock`), kept
//  deliberately free of `UIApplication`/`NotificationCenter` so a test can
//  drive it with a fake scheduler instead of waiting out a real 1- or
//  5-minute timer. `AppLockCoordinator` is what actually subscribes to the
//  app lifecycle notifications and feeds them into this type.
//

import Foundation

/// A pending, cancelable scheduled lock. `DispatchWorkItem` already
/// conforms to this shape; the protocol exists so tests can substitute a
/// fake that never really waits.
protocol AutoLockCancellable {
    func cancel()
}

/// Schedules `action` to run after `seconds`, returning a token that cancels
/// it. The production implementation wraps `DispatchQueue.main.asyncAfter`;
/// tests inject a fake that records the call instead of actually waiting.
protocol AutoLockScheduler {
    func schedule(after seconds: TimeInterval, action: @escaping () -> Void) -> AutoLockCancellable
}

struct DispatchAutoLockCancellable: AutoLockCancellable {
    let item: DispatchWorkItem
    func cancel() { item.cancel() }
}

final class DispatchAutoLockScheduler: AutoLockScheduler {
    func schedule(after seconds: TimeInterval, action: @escaping () -> Void) -> AutoLockCancellable {
        let item = DispatchWorkItem(block: action)
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: item)
        return DispatchAutoLockCancellable(item: item)
    }
}

/// FR-LK-2's idle timer. Reads the configured timing *live* (via the
/// `timing` closure) every time the app resigns active, not once at
/// `init` — so a Settings change takes effect on the very next
/// resign-active without an app restart (FR-ST-1), even if it was changed
/// while already backgrounded once and foregrounded again.
@MainActor
final class AutoLockController {
    private let scheduler: AutoLockScheduler
    private let timing: () -> AutoLockTiming
    private let onLock: () -> Void

    private var pending: AutoLockCancellable?

    init(
        scheduler: AutoLockScheduler = DispatchAutoLockScheduler(),
        timing: @escaping () -> AutoLockTiming,
        onLock: @escaping () -> Void
    ) {
        self.scheduler = scheduler
        self.timing = timing
        self.onLock = onLock
    }

    /// Call on `willResignActiveNotification`. "Immediately" locks
    /// synchronously, right here — not on a zero-length timer, and not
    /// deferred to `didEnterBackground` — matching FR-LK-2's "immediately
    /// means resigning active locks right away."
    func appWillResignActive() {
        cancelPending()
        guard let delay = timing().lockDelay else {
            onLock()
            return
        }
        pending = scheduler.schedule(after: delay) { [weak self] in
            self?.pending = nil
            self?.onLock()
        }
    }

    /// Call on `didBecomeActiveNotification`. Cancels any still-pending
    /// timer (the user returned before it fired) — it does NOT itself
    /// unlock anything; if "immediately" already locked synchronously in
    /// `appWillResignActive()`, the session stays locked and the Lock
    /// screen is what the user sees on return.
    func appDidBecomeActive() {
        cancelPending()
    }

    private func cancelPending() {
        pending?.cancel()
        pending = nil
    }

    /// Test-only introspection: whether a timer is currently pending.
    #if DEBUG
    var hasPendingLock: Bool { pending != nil }
    #endif
}
