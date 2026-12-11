//
//  AppLockCoordinatorTests.swift
//  FerrumAuthenticatorTests
//
//  `AppLockCoordinator` is where the app-lifecycle notifications meet the
//  auto-lock decision (FR-LK-2) and the switcher-privacy cover (FR-LK-3 /
//  I8). These tests post the real `UIApplication` notifications on a
//  private `NotificationCenter` and check what the 2026-12-11 review asked
//  for, in terms of order:
//
//  - the cover is up before anything else happens on resign-active, for
//    every cause, including the app's own Face ID/passcode/camera prompt —
//    which raises the cover but must not lock;
//  - really entering the background while such a prompt is up does lock;
//  - on return, the lock decision is made first and the cover comes down
//    second — and while the vault is locked, not until nothing the
//    unlocked app had presented is still on screen.
//
//  The cover here is a recording fake; the real window is covered by
//  `PrivacyCoverWindowTests`.
//

import UIKit
import XCTest
@testable import FerrumAuthenticator

@MainActor
final class AppLockCoordinatorTests: XCTestCase {

    @MainActor
    private final class RecordingCover: PrivacyCovering {
        private let record: (String) -> Void
        private(set) var isRaised = false
        private(set) var appearances: [AppearanceMode] = []
        var hasModalContentBehindCover = false

        init(record: @escaping (String) -> Void) {
            self.record = record
        }

        func raise(appearance: AppearanceMode) {
            appearances.append(appearance)
            guard !isRaised else { return }
            isRaised = true
            record("cover up")
        }

        func lower() {
            isRaised = false
            record("cover down")
        }

        /// Like the real cover, this only *asks*: UIKit finishes removing a
        /// sheet some time later, so the content stays reported until the
        /// test says the removal has finished.
        func dismissModalContentBehindCover() {
            record("modals dismissed")
        }
    }

    /// A coordinator on a private notification centre, with the vault
    /// reduced to "is it locked" and every lock and cover change recorded
    /// in the order it happened.
    @MainActor
    private final class Harness {
        let center = NotificationCenter()
        let lockScheduler = FakeAutoLockScheduler()
        let coverScheduler = FakeAutoLockScheduler()
        let clock = FakeAutoLockClock()
        let prompts = SelfInitiatedPromptTracker()
        var timing: AutoLockTiming
        var appearance = AppearanceMode.system
        var vaultIsLocked = false
        /// How often the coordinator asked for the device to be read
        /// again. Entered in `events` too when `logsRereads` is set — off
        /// by default, so the tests about locking and the cover read as
        /// they always did.
        private(set) var rereadCount = 0
        var logsRereads = false
        private(set) var events: [String] = []
        private(set) var cover: RecordingCover!
        private(set) var coordinator: AppLockCoordinator!

        init(_ timing: AutoLockTiming) {
            self.timing = timing
            cover = RecordingCover(record: { [unowned self] in self.events.append($0) })
            coordinator = AppLockCoordinator(
                timing: { [unowned self] in self.timing },
                appearance: { [unowned self] in self.appearance },
                prompts: prompts,
                isVaultLocked: { [unowned self] in self.vaultIsLocked },
                lockVault: { [unowned self] in
                    self.vaultIsLocked = true
                    self.events.append("lock")
                },
                deviceMayHaveChanged: { [unowned self] in
                    self.rereadCount += 1
                    if self.logsRereads {
                        self.events.append("re-read")
                    }
                },
                scheduler: lockScheduler,
                clock: clock,
                cover: cover,
                coverScheduler: coverScheduler,
                notificationCenter: center
            )
        }

        func resignActive() {
            center.post(name: UIApplication.willResignActiveNotification, object: nil)
        }

        func enterBackground() {
            center.post(name: UIApplication.didEnterBackgroundNotification, object: nil)
        }

        func becomeActive() {
            center.post(name: UIApplication.didBecomeActiveNotification, object: nil)
        }

        /// Runs the cover's next "can I come down yet" check, as the real
        /// scheduler would after `coverSettleInterval`.
        @discardableResult
        func runNextCoverCheck() -> Bool {
            coverScheduler.fireNext()
        }
    }

    // MARK: Resign-active

    func testResignActiveRaisesTheCoverBeforeItLocks() {
        let harness = Harness(.immediately)

        harness.resignActive()

        XCTAssertEqual(harness.events, ["cover up", "lock"])
        XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised, "the cover must be up by the time the handler returns")
    }

    func testResignActiveRaisesTheCoverForATimedSettingWithoutLocking() {
        let harness = Harness(.fiveMinutes)

        harness.resignActive()

        XCTAssertEqual(harness.events, ["cover up"])
        XCTAssertEqual(harness.lockScheduler.outstanding.first?.seconds, 300)
    }

    func testTheCoverFollowsTheAppearanceSettingAtTheMomentItGoesUp() {
        let harness = Harness(.fiveMinutes)

        harness.appearance = .dark
        harness.resignActive()
        harness.becomeActive()
        harness.appearance = .light
        harness.resignActive()

        XCTAssertEqual(harness.cover.appearances, [.dark, .light])
    }

    // MARK: The app's own prompts

    func testASelfInitiatedPromptRaisesTheCoverButDoesNotLock() async {
        // Fix A, end to end at this level: Face ID for Delete makes the
        // app resign active; the cover goes up, the vault stays open, and
        // the cover comes straight back down when the app is handed back.
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.resignActive()
            XCTAssertEqual(harness.events, ["cover up"])
        }
        harness.becomeActive()

        XCTAssertEqual(harness.events, ["cover up", "cover down"])
        XCTAssertFalse(harness.vaultIsLocked)
        XCTAssertTrue(harness.coverScheduler.scheduledCalls.isEmpty, "an unlocked return lowers the cover at once")
    }

    func testEnteringTheBackgroundDuringASelfInitiatedPromptLocks() async {
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.resignActive()
            harness.enterBackground()
        }

        XCTAssertEqual(harness.events, ["cover up", "lock"])
        XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised)
    }

    func testAnOrdinaryResignActiveAfterAPromptHasCompletedLocksAsBefore() async {
        let harness = Harness(.immediately)

        await harness.prompts.withPrompt {
            harness.resignActive()
        }
        harness.becomeActive()
        harness.resignActive()

        XCTAssertEqual(harness.events, ["cover up", "cover down", "cover up", "lock"])
    }

    // MARK: What is on the device is read again on return

    func testBecomingActiveReadsTheDeviceAgainAfterTheLockDecisionAndBeforeTheCoverComesDown() {
        // Security review, 2026-12-11: the user may be coming back from
        // Settings with a passcode set, or removed. After the lock
        // decision, because nothing is read while the vault is open;
        // before the cover is lowered, so a stale verdict is never shown.
        let harness = Harness(.fiveMinutes)
        harness.logsRereads = true

        harness.resignActive()
        harness.enterBackground()
        harness.clock.advance(by: 3_600)
        harness.becomeActive()

        XCTAssertEqual(harness.events, ["cover up", "lock", "re-read"])

        harness.runNextCoverCheck()

        XCTAssertEqual(harness.events, ["cover up", "lock", "re-read", "cover down"])
    }

    func testAnEarlyReturnReadsTheDeviceAgainBeforeTheCoverComesDownToo() {
        let harness = Harness(.fiveMinutes)
        harness.logsRereads = true

        harness.resignActive()
        harness.clock.advance(by: 10)
        harness.becomeActive()

        XCTAssertEqual(harness.events, ["cover up", "re-read", "cover down"])
    }

    func testTheDeviceIsReadAgainOnEveryReturnAndOnlyThen() {
        let harness = Harness(.immediately)

        harness.resignActive()
        harness.enterBackground()
        XCTAssertEqual(harness.rereadCount, 0, "leaving reads nothing")

        harness.becomeActive()
        XCTAssertEqual(harness.rereadCount, 1)

        harness.resignActive()
        harness.becomeActive()
        XCTAssertEqual(harness.rereadCount, 2)
    }

    func testTheVeryFirstActivationReadsTheDeviceToo() {
        // Launch: `didBecomeActive` with no resign-active before it.
        let harness = Harness(.immediately)

        harness.becomeActive()

        XCTAssertEqual(harness.rereadCount, 1)
    }

    // MARK: Return to the foreground

    func testATimedLockOnReturnHappensBeforeTheCoverComesDown() {
        // Fix B at this level: five minutes set, an hour away, and no
        // in-process timer ever fired.
        let harness = Harness(.fiveMinutes)

        harness.resignActive()
        harness.enterBackground()
        harness.clock.advance(by: 3_600)
        harness.becomeActive()

        XCTAssertEqual(harness.events, ["cover up", "lock"], "locked, and the cover is still up")
        XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised)

        harness.runNextCoverCheck()

        XCTAssertEqual(harness.events, ["cover up", "lock", "cover down"])
    }

    func testReturningEarlyDoesNotLockAndLowersTheCoverAtOnce() {
        let harness = Harness(.fiveMinutes)

        harness.resignActive()
        harness.enterBackground()
        harness.clock.advance(by: 120)
        harness.becomeActive()

        XCTAssertEqual(harness.events, ["cover up", "cover down"])
        XCTAssertFalse(harness.vaultIsLocked)
    }

    func testTheCoverStaysUpWhileALockedAppStillHasASheetOnScreen() {
        // Locking swaps the root view to the Lock screen and SwiftUI
        // dismisses the open sheet with an animation. The cover must
        // outlast that animation — the sheet may be the seed QR code.
        let harness = Harness(.fiveMinutes)
        harness.cover.hasModalContentBehindCover = true

        harness.resignActive()
        harness.clock.advance(by: 600)
        harness.becomeActive()

        for _ in 0..<5 {
            harness.runNextCoverCheck()
            XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised, "still dismissing: the cover stays")
        }

        harness.cover.hasModalContentBehindCover = false
        harness.runNextCoverCheck()

        XCTAssertEqual(harness.events, ["cover up", "lock", "cover down"])
        XCTAssertTrue(harness.coverScheduler.outstanding.isEmpty)
    }

    func testContentThatDoesNotLeaveByItselfIsRemovedAndTheCoverWaitsForThatToo() {
        // UIKit finishes dismissing a sheet a few tenths of a second after
        // it is asked to, even without animation. Lowering the cover in
        // the same turn as the request showed the sheet over the Lock
        // screen until UIKit caught up.
        let harness = Harness(.immediately)
        harness.cover.hasModalContentBehindCover = true

        harness.resignActive()
        harness.becomeActive()

        for _ in 0..<AppLockCoordinator.maximumCoverChecks {
            XCTAssertFalse(harness.events.contains("modals dismissed"), "it is given the whole wait to leave by itself")
            harness.runNextCoverCheck()
        }
        XCTAssertEqual(harness.events, ["cover up", "lock", "modals dismissed"])
        XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised, "asked for, not yet gone: the cover stays")

        for _ in 0..<3 {
            harness.runNextCoverCheck()
            XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised, "still being removed: the cover stays")
        }

        harness.cover.hasModalContentBehindCover = false
        harness.runNextCoverCheck()

        XCTAssertEqual(harness.events, ["cover up", "lock", "modals dismissed", "cover down"])
        XCTAssertTrue(harness.coverScheduler.outstanding.isEmpty)
    }

    func testTheCoverHoldIsBoundedEvenIfTheRemovalNeverFinishes() {
        // The cover must not strand the user: if UIKit never reports the
        // content gone, the cover still comes down — after the removal was
        // asked for (which takes the content off screen) and given its
        // own bounded wait.
        let harness = Harness(.immediately)
        harness.cover.hasModalContentBehindCover = true

        harness.resignActive()
        harness.becomeActive()

        let longestHold = AppLockCoordinator.maximumCoverChecks + AppLockCoordinator.maximumRemovalChecks
        var checks = 0
        while harness.runNextCoverCheck() {
            checks += 1
            XCTAssertLessThanOrEqual(checks, longestHold, "the hold must end")
        }

        XCTAssertEqual(checks, longestHold)
        XCTAssertEqual(
            harness.events, ["cover up", "lock", "modals dismissed", "cover down"],
            "the removal is asked for exactly once, and before the cover comes down"
        )
    }

    func testLeavingAgainWhileTheRemovalIsFinishingKeepsTheCoverUp() {
        let harness = Harness(.immediately)
        harness.cover.hasModalContentBehindCover = true

        harness.resignActive()
        harness.becomeActive()
        for _ in 0..<AppLockCoordinator.maximumCoverChecks {
            harness.runNextCoverCheck()
        }
        XCTAssertEqual(harness.events.last, "modals dismissed")

        harness.resignActive()

        XCTAssertFalse(harness.runNextCoverCheck(), "the check left over from the last return is cancelled")
        XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised)
        XCTAssertFalse(harness.events.contains("cover down"))
    }

    func testReturningToAVaultLockedOnResignActiveKeepsTheCoverForOneCheck() {
        // "Immediately": locked on the way out, so on the way back the
        // cover waits for the Lock screen to be what is underneath it.
        let harness = Harness(.immediately)

        harness.resignActive()
        harness.becomeActive()

        XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised)
        XCTAssertEqual(harness.coverScheduler.outstanding.first?.seconds, AppLockCoordinator.coverSettleInterval)

        harness.runNextCoverCheck()

        XCTAssertEqual(harness.events, ["cover up", "lock", "cover down"])
    }

    func testResigningActiveAgainDuringTheHoldKeepsTheCoverUp() {
        let harness = Harness(.immediately)

        harness.resignActive()
        harness.becomeActive()
        let pendingCheck = harness.coverScheduler.scheduledCalls.last
        harness.resignActive()

        XCTAssertEqual(pendingCheck?.isCancelled, true, "a check left over from the last return must not lower the cover now")
        XCTAssertFalse(harness.runNextCoverCheck())
        XCTAssertTrue(harness.coordinator.isPrivacyCoverRaised)
        XCTAssertFalse(harness.events.contains("cover down"))
    }

    func testBecomingActiveWithoutAPriorResignDoesNothingToTheCover() {
        // First activation after launch: nothing was ever raised.
        let harness = Harness(.immediately)
        harness.vaultIsLocked = true

        harness.becomeActive()

        XCTAssertEqual(harness.events, [])
        XCTAssertTrue(harness.coverScheduler.scheduledCalls.isEmpty)
    }

    // MARK: Screenshot warning (unchanged)

    func testAScreenshotShowsTheWarningUntilItIsDismissed() {
        let harness = Harness(.immediately)

        harness.center.post(name: UIApplication.userDidTakeScreenshotNotification, object: nil)
        XCTAssertTrue(harness.coordinator.screenshotWarningVisible)

        harness.coordinator.dismissScreenshotWarning()
        XCTAssertFalse(harness.coordinator.screenshotWarningVisible)
    }
}
