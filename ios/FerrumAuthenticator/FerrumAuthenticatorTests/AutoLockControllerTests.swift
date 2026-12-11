//
//  AutoLockControllerTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S4, FR-LK-2: drives `AutoLockController` with a fake
//  `AutoLockScheduler` so "1 minute"/"5 minutes" are proven by their
//  scheduled duration and an explicit, manual fire — never a live wait.
//
//  2026-12-11 review fixes, covered from "MARK: Elapsed time" down:
//  - the idle delay is measured on an injected `AutoLockClock`, so a lock
//    on return is proven for the case that matters — the clock says the
//    delay ran out and the scheduler never fired (app suspended, device
//    asleep);
//  - a resign-active caused by one of the app's own system prompts
//    (`SelfInitiatedPromptTracker`) neither locks nor starts the idle
//    clock, really entering the background still applies the policy, and
//    that exemption is bounded and balanced.
//
//  2026-12-11, owner's decision: that bound is two minutes, not five. The
//  tests below it refer to `AutoLockController.maximumPromptSuppression`
//  by name, so the number itself is pinned separately ("MARK: The
//  exemption is bounded").
//

import XCTest
@testable import FerrumAuthenticator

@MainActor
final class AutoLockControllerTests: XCTestCase {

    /// A controller wired to fakes, with the configured timing changeable
    /// mid-test and every `onLock` call counted.
    @MainActor
    private final class Harness {
        let scheduler = FakeAutoLockScheduler()
        let clock = FakeAutoLockClock()
        let prompts = SelfInitiatedPromptTracker()
        var timing: AutoLockTiming
        private(set) var lockCount = 0
        private(set) var controller: AutoLockController!

        init(_ timing: AutoLockTiming) {
            self.timing = timing
            controller = AutoLockController(
                scheduler: scheduler,
                clock: clock,
                prompts: prompts,
                timing: { [unowned self] in self.timing },
                onLock: { [unowned self] in self.lockCount += 1 }
            )
        }
    }

    private struct PromptFailed: Error {}

    // MARK: Behaviour unchanged from before the review

    func testImmediatelyLocksSynchronouslyWithoutSchedulingATimer() {
        let scheduler = FakeAutoLockScheduler()
        var lockCount = 0
        let controller = AutoLockController(scheduler: scheduler, timing: { .immediately }, onLock: { lockCount += 1 })

        controller.appWillResignActive()

        XCTAssertEqual(lockCount, 1, "'immediately' must lock synchronously on resign-active, not on a timer")
        XCTAssertTrue(scheduler.scheduledCalls.isEmpty)
    }

    func testOneMinuteSchedulesA60SecondTimerAndOnlyLocksWhenItFires() {
        let scheduler = FakeAutoLockScheduler()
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
        let scheduler = FakeAutoLockScheduler()
        let controller = AutoLockController(scheduler: scheduler, timing: { .fiveMinutes }, onLock: {})

        controller.appWillResignActive()

        XCTAssertEqual(scheduler.scheduledCalls.first?.seconds, 300)
    }

    func testReturningBeforeTheTimerFiresCancelsItAndNeverLocks() {
        let scheduler = FakeAutoLockScheduler()
        var lockCount = 0
        let controller = AutoLockController(scheduler: scheduler, timing: { .fiveMinutes }, onLock: { lockCount += 1 })

        controller.appWillResignActive()
        controller.appDidBecomeActive()

        XCTAssertEqual(scheduler.scheduledCalls.first?.cancelCount, 1)
        XCTAssertEqual(lockCount, 0)
        XCTAssertFalse(controller.hasPendingLock)
    }

    func testResigningActiveAgainCancelsAnyStillPendingTimerFirst() {
        // Two resigns without a become-active in between (e.g. the system
        // calls willResignActive more than once) must not leave two
        // timers racing to lock.
        let scheduler = FakeAutoLockScheduler()
        let controller = AutoLockController(scheduler: scheduler, timing: { .fiveMinutes }, onLock: {})

        controller.appWillResignActive()
        let firstCancellable = scheduler.scheduledCalls.first
        controller.appWillResignActive()

        XCTAssertEqual(firstCancellable?.cancelCount, 1)
        XCTAssertEqual(scheduler.scheduledCalls.count, 2)
    }

    func testTimingIsReadLiveOnEveryResignNotCachedAtConstruction() {
        // FR-ST-1: a Settings change must take effect without a restart —
        // this is what makes that true for auto-lock specifically.
        let scheduler = FakeAutoLockScheduler()
        var currentTiming = AutoLockTiming.fiveMinutes
        let controller = AutoLockController(scheduler: scheduler, timing: { currentTiming }, onLock: {})

        controller.appWillResignActive()
        XCTAssertEqual(scheduler.scheduledCalls.first?.seconds, 300)

        controller.appDidBecomeActive()
        currentTiming = .oneMinute
        controller.appWillResignActive()

        XCTAssertEqual(scheduler.scheduledCalls.last?.seconds, 60)
    }

    // MARK: Elapsed time (I8): the lock on return does not depend on the timer

    func testTimedSettingLocksOnReturnWhenTheClockSaysTheDelayElapsedEvenThoughTheSchedulerNeverFired() {
        // The reported failure: 5 minutes set, phone locked for an hour.
        // A dispatch timer never fires while the app is suspended, so the
        // scheduler is left untouched here; only the clock moves.
        let harness = Harness(.fiveMinutes)

        harness.controller.appWillResignActive()
        harness.controller.appDidEnterBackground()
        harness.clock.advance(by: 3_600)
        XCTAssertEqual(harness.lockCount, 0)

        let lockedOnReturn = harness.controller.appDidBecomeActive()

        XCTAssertTrue(lockedOnReturn)
        XCTAssertEqual(harness.lockCount, 1, "returning after the delay must lock even though no timer ever fired")
        XCTAssertFalse(harness.controller.hasPendingLock)
    }

    func testOneMinuteSettingLocksOnReturnAfterItsOwnDelay() {
        let harness = Harness(.oneMinute)

        harness.controller.appWillResignActive()
        harness.clock.advance(by: 61)

        XCTAssertTrue(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testReturningEarlyDoesNotLock() {
        let harness = Harness(.fiveMinutes)

        harness.controller.appWillResignActive()
        harness.controller.appDidEnterBackground()
        harness.clock.advance(by: 299)

        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 0)
        XCTAssertEqual(harness.scheduler.outstanding.count, 0, "the early-lock timer must be cancelled on return")
    }

    func testReturningExactlyAtTheDelayLocks() {
        // "At or over the configured delay."
        let harness = Harness(.fiveMinutes)

        harness.controller.appWillResignActive()
        harness.clock.advance(by: 300)

        XCTAssertTrue(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testTheIdleClockStartsAfreshOnEveryAbsence() {
        // Two short absences must not add up to one long one.
        let harness = Harness(.fiveMinutes)

        harness.controller.appWillResignActive()
        harness.clock.advance(by: 200)
        XCTAssertFalse(harness.controller.appDidBecomeActive())

        harness.clock.advance(by: 1_000) // in use, in the foreground

        harness.controller.appWillResignActive()
        harness.clock.advance(by: 200)
        XCTAssertFalse(harness.controller.appDidBecomeActive())

        XCTAssertEqual(harness.lockCount, 0)
    }

    func testTheInProcessTimerStillLocksEarlyAndTheReturnDoesNotLockASecondTime() {
        let harness = Harness(.oneMinute)

        harness.controller.appWillResignActive()
        harness.clock.advance(by: 60)
        harness.scheduler.fireLast()
        XCTAssertEqual(harness.lockCount, 1)

        harness.clock.advance(by: 600)
        XCTAssertFalse(harness.controller.appDidBecomeActive(), "already locked while away; nothing left to do on return")
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testASecondResignActiveDoesNotPushTheIdleDeadlineBack() {
        let harness = Harness(.fiveMinutes)

        harness.controller.appWillResignActive()
        harness.clock.advance(by: 200)
        harness.controller.appWillResignActive()

        XCTAssertEqual(harness.scheduler.outstanding.count, 1)
        XCTAssertEqual(harness.scheduler.outstanding.first?.seconds, 100, "the timer covers what is left of the original delay")

        harness.clock.advance(by: 100)
        XCTAssertTrue(harness.controller.appDidBecomeActive(), "300 seconds after the first resign, not the second")
    }

    func testEnteringTheBackgroundAfterAnOrdinaryResignActiveChangesNothing() {
        // The policy was applied on resign-active; did-enter-background
        // must not lock a second time or restart the clock.
        let immediate = Harness(.immediately)
        immediate.controller.appWillResignActive()
        immediate.controller.appDidEnterBackground()
        XCTAssertEqual(immediate.lockCount, 1)

        let timed = Harness(.fiveMinutes)
        timed.controller.appWillResignActive()
        timed.clock.advance(by: 10)
        timed.controller.appDidEnterBackground()
        XCTAssertEqual(timed.scheduler.scheduledCalls.count, 1)
        timed.clock.advance(by: 290)
        XCTAssertTrue(timed.controller.appDidBecomeActive(), "the clock still runs from the resign-active")
    }

    func testImmediatelyStaysLockedOnReturnAndNeverUnlocks() {
        let harness = Harness(.immediately)

        harness.controller.appWillResignActive()
        XCTAssertFalse(harness.controller.appDidBecomeActive())

        XCTAssertEqual(harness.lockCount, 1)
    }

    // MARK: The app's own system prompts (FR-LK-5 must be able to complete)

    func testImmediatelyDoesNotLockOnTheResignActiveCausedByASelfInitiatedPrompt() async {
        // The confirmed blocker: Face ID for Delete/Show QR/Export made
        // the app resign active, "Immediately" locked, and the action then
        // found no vault to act on.
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            XCTAssertEqual(harness.lockCount, 0, "the app's own prompt must not lock the vault")
        }
        // iOS reports the result just before it hands the app back.
        XCTAssertEqual(harness.lockCount, 0)
        harness.clock.advance(by: 0.6)

        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 0)
        XCTAssertFalse(harness.controller.hasPendingLock)
    }

    func testImmediatelyDoesNotLockWhenTheAppIsHandedBackBeforeThePromptReportsItsResult() async {
        // The other order: become-active first, the prompt's result after.
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            harness.clock.advance(by: 2)
            XCTAssertFalse(harness.controller.appDidBecomeActive())
        }

        XCTAssertEqual(harness.lockCount, 0)
        XCTAssertFalse(harness.controller.hasPendingLock)
    }

    func testEnteringTheBackgroundDuringASelfInitiatedPromptLocksImmediately() async {
        // Swiping to the home screen with the Face ID prompt still up is
        // really leaving: the configured policy applies right then.
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            XCTAssertEqual(harness.lockCount, 0)

            harness.controller.appDidEnterBackground()
            XCTAssertEqual(harness.lockCount, 1, "'immediately' must lock the moment the app is really backgrounded")
        }

        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testATimedSettingDoesNotStartItsIdleClockOnASelfInitiatedPrompt() async {
        // One-minute setting, 90 seconds spent typing the passcode: the
        // time on the app's own prompt is not idle time.
        let harness = Harness(.oneMinute)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            harness.clock.advance(by: 90)
        }
        harness.clock.advance(by: 0.5)

        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 0)
    }

    func testATimedSettingStartsItsClockWhenBackgroundedDuringASelfInitiatedPrompt() async {
        let harness = Harness(.fiveMinutes)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            harness.clock.advance(by: 20)
            harness.controller.appDidEnterBackground()
        }
        XCTAssertEqual(harness.scheduler.outstanding.first?.seconds, 300, "the clock starts when the app is backgrounded")

        // Suspended: no timer fires. Back after the delay.
        harness.clock.advance(by: 300)
        XCTAssertTrue(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testATimedSettingBackgroundedDuringASelfInitiatedPromptDoesNotLockOnAnEarlyReturn() async {
        let harness = Harness(.fiveMinutes)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            harness.controller.appDidEnterBackground()
        }
        harness.clock.advance(by: 120)

        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 0)
    }

    func testOnceThePromptHasCompletedAResignActiveLocksExactlyAsBefore() async {
        // Control Centre, a call, the app switcher: untouched by all this.
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
        }
        harness.controller.appDidBecomeActive()
        XCTAssertEqual(harness.lockCount, 0)

        harness.controller.appWillResignActive()

        XCTAssertEqual(harness.lockCount, 1)
    }

    func testSuppressionIsBalancedAfterAThrownAuthentication() async {
        // A failed or cancelled authentication throws out of the prompt.
        let harness = Harness(.immediately)

        do {
            try await harness.prompts.withPrompt {
                harness.controller.appWillResignActive()
                throw PromptFailed()
            }
            XCTFail("expected the prompt's error to propagate")
        } catch {
            // expected
        }
        XCTAssertFalse(harness.prompts.isPromptInFlight)
        harness.controller.appDidBecomeActive()
        XCTAssertEqual(harness.lockCount, 0, "a cancelled prompt must not lock either")

        harness.controller.appWillResignActive()

        XCTAssertEqual(harness.lockCount, 1, "nothing may stay suppressed after a prompt that threw")
    }

    func testSuppressionIsBalancedAfterACancelledAuthentication() async {
        let harness = Harness(.immediately)
        let promptIsUp = expectation(description: "the prompt went up")

        let authentication = Task { @MainActor in
            try await harness.prompts.withPrompt {
                harness.controller.appWillResignActive()
                promptIsUp.fulfill()
                try await Task.sleep(for: .seconds(600))
            }
        }
        await fulfillment(of: [promptIsUp], timeout: 5)
        XCTAssertTrue(harness.prompts.isPromptInFlight)

        authentication.cancel()
        _ = await authentication.result

        XCTAssertFalse(harness.prompts.isPromptInFlight)
        harness.controller.appDidBecomeActive()
        XCTAssertEqual(harness.lockCount, 0)

        harness.controller.appWillResignActive()

        XCTAssertEqual(harness.lockCount, 1, "nothing may stay suppressed after a cancelled prompt")
    }

    func testNestedPromptsKeepSuppressingUntilTheLastOneCompletes() async {
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            await harness.prompts.withPrompt {
                harness.controller.appWillResignActive()
            }
            // The outer prompt is still up: still excused, with the full
            // allowance rather than the short hand-back one.
            XCTAssertEqual(harness.lockCount, 0)
            XCTAssertEqual(harness.scheduler.outstanding.first?.seconds, AutoLockController.maximumPromptSuppression)
        }

        XCTAssertEqual(harness.scheduler.outstanding.first?.seconds, AutoLockController.promptHandBackGrace)
        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 0)
    }

    // MARK: The exemption is bounded

    func testAnAppThatIsNotHandedBackAfterThePromptCompletesLocks() async {
        // Something else took the screen while the prompt was up (a call,
        // Control Centre) and is still there after it: that is an ordinary
        // interruption and must lock like one.
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
        }
        XCTAssertEqual(harness.lockCount, 0)

        harness.clock.advance(by: AutoLockController.promptHandBackGrace)
        harness.scheduler.fireLast()

        XCTAssertEqual(harness.lockCount, 1)
        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testAnOverdueHandBackLocksOnReturnEvenIfItsTimerNeverFired() async {
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
        }
        harness.clock.advance(by: AutoLockController.promptHandBackGrace + 1)

        XCTAssertTrue(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testATimedSettingStartsItsClockOnceTheHandBackGraceRunsOut() async {
        let harness = Harness(.oneMinute)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
        }
        harness.clock.advance(by: AutoLockController.promptHandBackGrace)
        harness.scheduler.fireLast()
        XCTAssertEqual(harness.lockCount, 0)
        XCTAssertEqual(harness.scheduler.outstanding.first?.seconds, 60, "from here on it is an ordinary absence")

        harness.clock.advance(by: 60)
        XCTAssertTrue(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    func testTheOwnPromptExemptionIsTwoMinutes() {
        // Owner's decision, 2026-12-11. It was 300.
        XCTAssertEqual(AutoLockController.maximumPromptSuppression, 120)
    }

    func testAPromptStillOnScreenJustUnderTwoMinutesLaterHasNotLocked() async {
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            harness.clock.advance(by: 119)

            XCTAssertFalse(harness.controller.appDidBecomeActive())
            XCTAssertEqual(harness.lockCount, 0)
        }
    }

    func testAPromptStillOnScreenTwoMinutesLaterLocksOnReturnEvenIfItsTimerNeverFired() async {
        // The phone put down with the passcode sheet up: no timer runs
        // while it sleeps, and the vault must not still be open behind the
        // sheet when it is picked up again.
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            harness.clock.advance(by: 120)

            XCTAssertTrue(harness.controller.appDidBecomeActive())
            XCTAssertEqual(harness.lockCount, 1)
        }
    }

    func testATimedSettingStartsItsOwnClockOnceTheTwoMinutesAreUp() async {
        // One-minute setting, prompt left up: excused for two minutes, then
        // an ordinary absence — locked on return three minutes in, not yet
        // at two and a half.
        let early = Harness(.oneMinute)
        await early.prompts.withPrompt {
            early.controller.appWillResignActive()
            early.clock.advance(by: 150)
            XCTAssertFalse(early.controller.appDidBecomeActive())
            XCTAssertEqual(early.lockCount, 0)
        }

        let late = Harness(.oneMinute)
        await late.prompts.withPrompt {
            late.controller.appWillResignActive()
            late.clock.advance(by: 180)
            XCTAssertTrue(late.controller.appDidBecomeActive())
            XCTAssertEqual(late.lockCount, 1)
        }
    }

    func testAPromptLeftOnScreenIsOnlyExcusedForTheMaximumSuppression() async {
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            XCTAssertEqual(harness.scheduler.outstanding.first?.seconds, AutoLockController.maximumPromptSuppression)

            harness.clock.advance(by: AutoLockController.maximumPromptSuppression)
            harness.scheduler.fireLast()

            XCTAssertEqual(harness.lockCount, 1, "a prompt left up must not keep the vault open indefinitely")
        }
    }

    func testEnteringTheBackgroundDuringTheHandBackLocksImmediately() async {
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
        }
        harness.controller.appDidEnterBackground()

        XCTAssertEqual(harness.lockCount, 1)
    }

    func testAResignActiveAlreadyHandledIsNotReopenedByALaterPrompt() async {
        // Timed setting, clock already running from an ordinary
        // resign-active; a prompt that starts afterwards must not stop it.
        let harness = Harness(.oneMinute)

        harness.controller.appWillResignActive()
        await harness.prompts.withPrompt {
            harness.controller.appWillResignActive()
            harness.clock.advance(by: 60)
        }

        XCTAssertTrue(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1)
    }

    // MARK: The Lock screen's own unlock prompt

    func testAnUnlockCompletedWhileTheAppIsStillAwayIsLockedAgainIfTheAppDoesNotComeBack() async {
        // "Immediately" locked on resign-active; the Lock screen's unlock
        // then completed without the app ever becoming active. The vault
        // may be open again, so leaving for real must lock it again.
        let harness = Harness(.immediately)

        harness.controller.appWillResignActive()
        XCTAssertEqual(harness.lockCount, 1)

        await harness.prompts.withPrompt {}
        harness.controller.appDidEnterBackground()

        XCTAssertEqual(harness.lockCount, 2)
    }

    func testAnUnlockCompletedWhileTheAppIsStillAwayIsKeptWhenTheAppComesBack() async {
        let harness = Harness(.immediately)

        harness.controller.appWillResignActive()
        XCTAssertEqual(harness.lockCount, 1)

        await harness.prompts.withPrompt {}
        harness.clock.advance(by: 0.5)

        XCTAssertFalse(harness.controller.appDidBecomeActive())
        XCTAssertEqual(harness.lockCount, 1, "the unlock the user just completed must not be undone")
    }

    // MARK: The production clock

    func testTheContinuousClockOnlyMovesForward() {
        let clock = ContinuousAutoLockClock()

        let first = clock.now()
        let second = clock.now()

        XCTAssertGreaterThanOrEqual(first, 0)
        XCTAssertGreaterThanOrEqual(second, first)
    }
}
