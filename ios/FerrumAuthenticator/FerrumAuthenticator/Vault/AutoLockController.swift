//
//  AutoLockController.swift
//  FerrumAuthenticator
//
//  Sprint S4, FR-LK-2: decides when the vault auto-locks. Deliberately
//  reacts to `UIApplication.willResignActiveNotification`/
//  `didBecomeActiveNotification` (per `ios-platform-security`), not only
//  `didEnterBackgroundNotification` — resigning active also fires on an
//  incoming call, Control Center, or the notification-center swipe, none of
//  which reach "entered background," and all of which must still start the
//  idle clock (or lock immediately, for the default timing).
//
//  This file holds only the *decision* logic (when to call `onLock`), kept
//  deliberately free of `UIApplication`/`NotificationCenter` so a test can
//  drive it with a fake scheduler and a fake clock instead of waiting out a
//  real 1- or 5-minute timeout. `AppLockCoordinator` is what actually
//  subscribes to the app lifecycle notifications and feeds them into this
//  type.
//
//  Two things changed after the 2026-12-11 whole-app review:
//
//  1. The idle timeout is measured, not just timed (I8). It used to be a
//     `DispatchQueue.main.asyncAfter` and nothing else. A dispatch timer
//     does not run while the app is suspended and its clock does not
//     advance while the device sleeps, so "5 minutes" could be an hour
//     away with the codes still on screen on return. The moment the idle
//     clock starts is now recorded on `AutoLockClock` — a clock that keeps
//     counting through device sleep and app suspension — and
//     `appDidBecomeActive()` locks first if the delay has run out. The
//     dispatch timer is kept only as a best-effort early lock for when the
//     app is still running.
//
//  2. The app's own system prompts no longer count as the user leaving.
//     Face ID, the passcode sheet and the camera-permission alert are drawn
//     outside this process, so raising one makes the app resign active;
//     with "Immediately" that locked the vault under the prompt that was
//     authorising Delete/Show QR/Export (FR-LK-5) and the action never ran.
//     While `SelfInitiatedPromptTracker` reports such a prompt in flight, a
//     resign-active is *deferred*: no lock, no idle clock. Really leaving
//     the foreground (`appDidEnterBackground()`) ends the deferral and
//     applies the configured policy as usual. A resign-active with no such
//     prompt in flight — Control Centre, a call, the app switcher — is
//     handled exactly as before.
//
//     A deferral is bounded, so it cannot turn into "never locks":
//     - once the last prompt has completed the app has
//       `promptHandBackGrace` to become active again (iOS reports the
//       result of an authentication slightly before it hands the app back),
//       after which the deferred resign is treated as an ordinary one;
//     - a prompt left on screen is covered for at most
//       `maximumPromptSuppression` — two minutes (owner's decision,
//       2026-12-11; it was five).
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

/// Best-effort only: `DispatchTime` stops while the device sleeps and the
/// queue is not serviced while the app is suspended, so this can fire late
/// (never early). `AutoLockClock` is what the lock decision actually rests
/// on.
final class DispatchAutoLockScheduler: AutoLockScheduler {
    func schedule(after seconds: TimeInterval, action: @escaping () -> Void) -> AutoLockCancellable {
        let item = DispatchWorkItem(block: action)
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: item)
        return DispatchAutoLockCancellable(item: item)
    }
}

/// The clock idle time is measured on. Only differences between two
/// readings mean anything.
///
/// An implementation must keep counting while the device is asleep and
/// while the app is suspended, and must not be something the user can
/// change — which rules out `DispatchTime` and `ProcessInfo.systemUptime`
/// (both stop during sleep) and the wall clock (settable in Settings).
protocol AutoLockClock {
    /// Seconds since an arbitrary fixed point.
    func now() -> TimeInterval
}

/// `ContinuousClock` is the standard library's "does not stop incrementing
/// while the system is asleep" clock (`mach_continuous_time` underneath on
/// Apple platforms). Its instants are only comparable within one run of the
/// process, which is all this needs: a relaunched app starts locked anyway.
struct ContinuousAutoLockClock: AutoLockClock {
    private let origin = ContinuousClock.now

    func now() -> TimeInterval {
        let elapsed = (ContinuousClock.now - origin).components
        return TimeInterval(elapsed.seconds) + TimeInterval(elapsed.attoseconds) / 1e18
    }
}

/// FR-LK-2's auto-lock decision. Reads the configured timing *live* (via
/// the `timing` closure) every time it applies the policy, not once at
/// `init` — so a Settings change takes effect on the very next
/// resign-active without an app restart (FR-ST-1).
@MainActor
final class AutoLockController {
    /// How long after the last self-initiated prompt completes the app may
    /// stay inactive before the resign-active that prompt caused stops
    /// being excused. Long enough for iOS to finish dismissing its own
    /// authentication UI and reactivate the app (well under a second in
    /// practice); short enough that some *other* interruption which arrived
    /// on top of the prompt — a call, Control Centre — still locks.
    static let promptHandBackGrace: TimeInterval = 5

    /// The longest one resign-active can stay excused while a
    /// self-initiated prompt is still on screen: two minutes (owner's
    /// decision, 2026-12-11). It was five, which left a phone put down
    /// with the passcode sheet up unlocked behind that sheet for as long.
    /// Two minutes is still far more than answering Face ID, typing a
    /// passcode or reading the camera-permission alert takes; after it,
    /// the configured auto-lock applies as to any other absence.
    static let maximumPromptSuppression: TimeInterval = 120

    /// Where the app is between a resign-active and the next become-active.
    private enum Away {
        /// Active (or never resigned).
        case notAway
        /// Resigned active because of a prompt the app itself raised: no
        /// lock and no idle clock until `deadline`, after which the policy
        /// is applied as for any other resign-active.
        case deferred(deadline: TimeInterval)
        /// A timed setting's idle clock is running; lock once `delay` has
        /// passed since `since`.
        case idle(since: TimeInterval, delay: TimeInterval)
        /// `onLock` has been called for this absence.
        case locked
    }

    private let scheduler: AutoLockScheduler
    private let clock: AutoLockClock
    private let prompts: SelfInitiatedPromptTracker
    private let timing: () -> AutoLockTiming
    private let onLock: () -> Void

    private var away: Away = .notAway
    private var pending: AutoLockCancellable?

    init(
        scheduler: AutoLockScheduler = DispatchAutoLockScheduler(),
        clock: AutoLockClock = ContinuousAutoLockClock(),
        prompts: SelfInitiatedPromptTracker = SelfInitiatedPromptTracker(),
        timing: @escaping () -> AutoLockTiming,
        onLock: @escaping () -> Void
    ) {
        self.scheduler = scheduler
        self.clock = clock
        self.prompts = prompts
        self.timing = timing
        self.onLock = onLock
        prompts.observe { [weak self] inFlight in
            self?.selfInitiatedPromptsChanged(inFlight: inFlight)
        }
    }

    // MARK: App lifecycle

    /// Call on `willResignActiveNotification`. With no self-initiated
    /// prompt in flight this is unchanged from before: "Immediately" locks
    /// synchronously, right here — not on a zero-length timer, and not
    /// deferred to `didEnterBackground` — and a timed setting starts its
    /// idle clock.
    func appWillResignActive() {
        let now = clock.now()
        switch away {
        case .notAway:
            if prompts.isPromptInFlight {
                deferPolicy(until: now + Self.maximumPromptSuppression, now: now)
            } else {
                applyPolicy(idleSince: now, now: now)
            }
        case .deferred:
            // Already excused, and already bounded by its deadline.
            break
        case .idle(let since, _):
            // A second resign with no become-active in between must not
            // leave two timers racing — and must not push the deadline
            // back either, so the clock keeps its original start.
            if !prompts.isPromptInFlight {
                applyPolicy(idleSince: since, now: now)
            }
        case .locked:
            if !prompts.isPromptInFlight {
                applyPolicy(idleSince: now, now: now)
            }
        }
    }

    /// Call on `didEnterBackgroundNotification`. The app has really left
    /// the foreground, so a resign-active that was excused because of a
    /// self-initiated prompt is excused no longer: "Immediately" locks
    /// right now and a timed setting starts its clock. After an ordinary
    /// resign-active the policy has already been applied and there is
    /// nothing more to do.
    func appDidEnterBackground() {
        let now = clock.now()
        switch away {
        case .notAway, .deferred:
            applyPolicy(idleSince: now, now: now)
        case .idle, .locked:
            break
        }
    }

    /// Call on `didBecomeActiveNotification`, *before* the privacy cover is
    /// taken down. Locks if the idle delay ran out while the app was away
    /// — whether or not the in-process timer got to fire, which it does not
    /// while the app is suspended — and returns whether it did. It never
    /// unlocks anything: if "Immediately" already locked in
    /// `appWillResignActive()`, the session stays locked and the Lock
    /// screen is what the user sees on return.
    @discardableResult
    func appDidBecomeActive() -> Bool {
        let now = clock.now()
        let delayRanOut: Bool
        switch away {
        case .notAway, .locked:
            delayRanOut = false
        case .idle(let since, let delay):
            delayRanOut = now - since >= delay
        case .deferred(let deadline):
            // The in-process timer normally acts on an expired deferral;
            // this is for when it did not get to run. Past the deadline the
            // policy applies from the deadline onwards.
            if now < deadline {
                delayRanOut = false
            } else if let delay = timing().lockDelay {
                delayRanOut = now - deadline >= delay
            } else {
                delayRanOut = true
            }
        }
        cancelPending()
        away = .notAway
        if delayRanOut {
            onLock()
        }
        return delayRanOut
    }

    // MARK: Self-initiated prompts

    private func selfInitiatedPromptsChanged(inFlight: Bool) {
        let now = clock.now()
        if inFlight {
            // A prompt raised while an earlier one is still being handed
            // back (the app has not become active in between) gets the
            // full allowance again.
            if case .deferred = away {
                deferPolicy(until: now + Self.maximumPromptSuppression, now: now)
            }
            return
        }
        switch away {
        case .deferred(let deadline):
            // The prompt is gone but the app has not been handed back yet.
            deferPolicy(until: min(deadline, now + Self.promptHandBackGrace), now: now)
        case .locked:
            // A prompt completed while the app was away and locked — the
            // Lock screen's own unlock. If it succeeded the vault is open
            // again, so it is owed the same bounded hand-back; if the app
            // does not come back, the policy is applied afresh.
            deferPolicy(until: now + Self.promptHandBackGrace, now: now)
        case .notAway, .idle:
            break
        }
    }

    // MARK: Policy

    /// The configured policy, as if the app had resigned active at
    /// `idleSince` for a reason of its own: lock at once for "Immediately",
    /// otherwise run the idle clock from `idleSince`.
    private func applyPolicy(idleSince since: TimeInterval, now: TimeInterval) {
        cancelPending()
        guard let delay = timing().lockDelay, now - since < delay else {
            away = .locked
            onLock()
            return
        }
        away = .idle(since: since, delay: delay)
        // Best effort: locks early if the app is still running when the
        // delay ends. `appDidBecomeActive()` is the check that counts.
        pending = scheduler.schedule(after: delay - (now - since)) { [weak self] in
            self?.pendingTimerFired()
        }
    }

    private func deferPolicy(until deadline: TimeInterval, now: TimeInterval) {
        cancelPending()
        away = .deferred(deadline: deadline)
        pending = scheduler.schedule(after: max(0, deadline - now)) { [weak self] in
            self?.pendingTimerFired()
        }
    }

    private func pendingTimerFired() {
        pending = nil
        switch away {
        case .idle:
            away = .locked
            onLock()
        case .deferred:
            let now = clock.now()
            applyPolicy(idleSince: now, now: now)
        case .notAway, .locked:
            break
        }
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
