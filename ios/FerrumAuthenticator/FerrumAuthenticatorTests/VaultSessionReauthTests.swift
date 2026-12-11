//
//  VaultSessionReauthTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S4, FR-LK-5: `VaultSession.withFreshAuthentication` is the
//  mechanism export/show-QR/delete will call in later sprints — exercised
//  directly here via an injected `ReauthenticationProvider` fake, per this
//  sprint's own instruction not to fake a delete screen just to drive it.
//
//  2026-12-11 review fix (from "MARK: Auto-lock and the session's own
//  prompts" down): the re-authentication and unlock prompts make the app
//  resign active, and the default "Immediately" auto-lock used to lock the
//  vault underneath them. These tests run the real `VaultSession` against
//  the real `AppLockCoordinator`/`AutoLockController`, with the resign-
//  active posted from *inside* the fake prompt — the point at which the
//  system would post it — to prove the session's own prompts are excused,
//  that the excuse ends with the prompt however it ends, and that every
//  other resign-active still locks.
//

import Combine
import LocalAuthentication
import UIKit
import XCTest
@testable import FerrumAuthenticator

@MainActor
final class VaultSessionReauthTests: XCTestCase {

    private struct FakeReauthenticationProvider: ReauthenticationProvider {
        let shouldSucceed: Bool

        func reauthenticate(reason: String) async throws {
            if !shouldSucceed {
                throw VaultSessionError.authenticationFailed
            }
        }
    }

    func testActionRunsAndItsResultIsReturnedAfterSuccessfulReauthentication() async throws {
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.success"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: true)
        )

        var actionRan = false
        let result = try await session.withFreshAuthentication(reason: "Confirm it's you") {
            actionRan = true
            return 42
        }

        XCTAssertTrue(actionRan)
        XCTAssertEqual(result, 42)
    }

    func testActionNeverRunsWhenFreshReauthenticationFails() async {
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.failure"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: false)
        )

        var actionRan = false
        do {
            _ = try await session.withFreshAuthentication(reason: "Confirm it's you") {
                actionRan = true
            }
            XCTFail("expected the reauthentication failure to propagate")
        } catch {
            // expected: cancellation/failure propagates, the gated action
            // must not have run.
        }

        XCTAssertFalse(actionRan, "the gated action must never run when fresh re-authentication fails")
    }

    func testReauthenticationGateIsIndependentOfWhetherTheSessionIsAlreadyUnlocked() async throws {
        // FR-LK-5's whole point, per `ios-platform-security`: "a fresh
        // evaluatePolicy call scoped to that action, not a check of 'is
        // the app currently unlocked'." Exercised here with a session that
        // was never unlocked at all.
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.independent"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: true)
        )
        XCTAssertFalse(session.isUnlocked)

        let didRun = try await session.withFreshAuthentication(reason: "Confirm it's you") { true }

        XCTAssertTrue(didRun, "withFreshAuthentication must not require isUnlocked to already be true")
    }

    func testThrownErrorsFromTheActionItselfStillPropagate() async {
        struct ActionError: Error, Equatable {}
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.actionThrows"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: true)
        )

        do {
            _ = try await session.withFreshAuthentication(reason: "Confirm it's you") {
                throw ActionError()
            }
            XCTFail("expected the action's own error to propagate")
        } catch is ActionError {
            // expected
        } catch {
            XCTFail("expected ActionError, got \(error)")
        }
    }

    // MARK: Auto-lock and the session's own prompts

    /// Stands in for the system prompt: runs `whilePromptIsUp` at the point
    /// where the real Face ID/passcode UI would be on screen (and the app
    /// would have resigned active because of it), then succeeds or fails.
    private struct InterruptingReauthenticationProvider: ReauthenticationProvider {
        let shouldSucceed: Bool
        let whilePromptIsUp: @MainActor () -> Void

        func reauthenticate(reason: String) async throws {
            await whilePromptIsUp()
            if !shouldSucceed {
                throw VaultSessionError.authenticationFailed
            }
        }
    }

    @MainActor
    private final class RecordingCover: PrivacyCovering {
        private(set) var isRaised = false
        var hasModalContentBehindCover: Bool { false }
        func raise(appearance: AppearanceMode) { isRaised = true }
        func lower() { isRaised = false }
        func dismissModalContentBehindCover() {}
    }

    /// The real session and the real coordinator, wired together the way
    /// `FerrumAuthenticatorApp` wires them, on a private notification
    /// centre. A session cannot be unlocked in a unit test (that needs the
    /// device's own authentication), so a lock is observed the only way it
    /// shows from outside: `lock()` publishes changes, and nothing else in
    /// these tests does.
    @MainActor
    private final class Wiring {
        let center = NotificationCenter()
        let lockScheduler = FakeAutoLockScheduler()
        let clock = FakeAutoLockClock()
        let cover = RecordingCover()
        let settings: AppSettings
        private(set) var session: VaultSession!
        private(set) var coordinator: AppLockCoordinator!
        private(set) var keys: FakeVaultKeyProvider!
        private(set) var sessionChangeCount = 0
        /// Whatever a `whilePromptIsUp` closure wants to hand back to its
        /// test.
        var observations: [Bool] = []
        private var observation: AnyCancellable?
        private let defaultsSuiteName: String
        /// Stands in for Application Support. `unlock()` now looks for a
        /// vault file before it asks the key store for anything; without
        /// this it would look at — and, finding nothing, clear the
        /// onboarding flag of — the test host app itself.
        private let vaultDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultSessionReauthTests-\(UUID().uuidString)", isDirectory: true)

        init(
            timing: AutoLockTiming,
            name: String,
            reauthenticationSucceeds: Bool = true,
            whilePromptIsUp: @escaping @MainActor (Wiring) -> Void = { _ in }
        ) {
            defaultsSuiteName = "VaultSessionReauthTests.\(name).\(UUID().uuidString)"
            let defaults = UserDefaults(suiteName: defaultsSuiteName)!
            settings = AppSettings(defaults: defaults)
            settings.autoLockTiming = timing

            // The key store is stood in for: a device with a passcode and
            // nothing of Ferrum's on it, whose unlock "prompt" runs
            // `whilePromptIsUp` and is then cancelled. (It used to be the
            // real `VaultKeyStore` with a fake that reported no device
            // passcode and observed the unlock from inside that question.
            // The passcode is now asked about before every reading of the
            // device, not only inside an unlock, so that was no longer a
            // place to observe the prompt's scope from.)
            let keyStore = FakeVaultKeyProvider(
                presence: .none,
                whileUnlocking: { [unowned self] in whilePromptIsUp(self) }
            )
            keys = keyStore
            session = VaultSession(
                keyStore: keyStore,
                reauthProvider: InterruptingReauthenticationProvider(
                    shouldSucceed: reauthenticationSucceeds,
                    whilePromptIsUp: { [unowned self] in whilePromptIsUp(self) }
                ),
                storage: .system(defaults: defaults, applicationSupportDirectory: vaultDirectory),
                secrets: SecretHolderRegistry()
            )
            // As `FerrumAuthenticatorApp` does at launch. Every later
            // reading — the coordinator takes one each time the app
            // becomes active — finds the device as it was and publishes
            // nothing, so a change still means a lock.
            session.assessDevice()
            coordinator = AppLockCoordinator(
                settings: settings,
                session: session,
                scheduler: lockScheduler,
                clock: clock,
                cover: cover,
                coverScheduler: FakeAutoLockScheduler(),
                notificationCenter: center
            )
            observation = session.objectWillChange.sink { [unowned self] _ in
                self.sessionChangeCount += 1
            }
        }

        deinit {
            UserDefaults.standard.removePersistentDomain(forName: defaultsSuiteName)
            try? FileManager.default.removeItem(at: vaultDirectory)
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
    }

    func testAnOrdinaryResignActiveLocksTheRealSession() {
        // The control for every test below: this is what "locked" looks
        // like through `Wiring`.
        let wiring = Wiring(timing: .immediately, name: "control")

        wiring.resignActive()

        XCTAssertGreaterThan(wiring.sessionChangeCount, 0, "'immediately' must call VaultSession.lock() on resign-active")
        XCTAssertTrue(wiring.cover.isRaised)
    }

    func testImmediateAutoLockDoesNotFireOnTheReauthenticationPromptsOwnResignActive() async throws {
        // The confirmed blocker, reproduced: Delete/Show QR/Export call
        // `withFreshAuthentication`, the prompt makes the app resign
        // active, and the vault was locked before `action` could run.
        let wiring = Wiring(timing: .immediately, name: "reauth.success") { wiring in
            XCTAssertTrue(wiring.session.systemPrompts.isPromptInFlight)
            wiring.resignActive()
        }

        var actionRan = false
        try await wiring.session.withFreshAuthentication(reason: "Confirm it's you to delete this account") {
            XCTAssertEqual(wiring.sessionChangeCount, 0, "the vault must still be open when the action runs")
            actionRan = true
        }
        wiring.becomeActive()

        XCTAssertTrue(actionRan)
        XCTAssertEqual(wiring.sessionChangeCount, 0, "the app's own prompt must not lock the session")
        XCTAssertFalse(wiring.session.systemPrompts.isPromptInFlight)
    }

    func testThePrivacyCoverStillGoesUpForTheReauthenticationPrompt() async throws {
        let wiring = Wiring(timing: .immediately, name: "reauth.cover") { wiring in
            wiring.resignActive()
            XCTAssertTrue(wiring.cover.isRaised, "the prompt's resign-active still raises the cover")
        }

        try await wiring.session.withFreshAuthentication(reason: "Confirm it's you to export your vault") {}

        XCTAssertEqual(wiring.sessionChangeCount, 0)
    }

    func testEnteringTheBackgroundDuringTheReauthenticationPromptLocksTheSession() async throws {
        let wiring = Wiring(timing: .immediately, name: "reauth.background") { wiring in
            wiring.resignActive()
            XCTAssertEqual(wiring.sessionChangeCount, 0)
            wiring.enterBackground()
        }

        try await wiring.session.withFreshAuthentication(reason: "Confirm it's you to export your vault") {}

        XCTAssertGreaterThan(wiring.sessionChangeCount, 0, "really leaving the foreground must lock, prompt or no prompt")
    }

    func testSuppressionIsBalancedAfterAFailedReauthentication() async {
        // A cancelled or failed authentication throws; nothing may be left
        // suppressed afterwards.
        let wiring = Wiring(timing: .immediately, name: "reauth.failure", reauthenticationSucceeds: false) { wiring in
            wiring.resignActive()
        }

        do {
            try await wiring.session.withFreshAuthentication(reason: "Confirm it's you to delete this account") {
                XCTFail("the action must not run after a failed re-authentication")
            }
            XCTFail("expected the re-authentication failure to propagate")
        } catch {
            // expected
        }
        XCTAssertFalse(wiring.session.systemPrompts.isPromptInFlight)
        wiring.becomeActive()
        XCTAssertEqual(wiring.sessionChangeCount, 0)

        wiring.resignActive()

        XCTAssertGreaterThan(wiring.sessionChangeCount, 0, "the next ordinary resign-active must lock exactly as before")
    }

    func testATimedSettingStillLocksTheRealSessionOnReturnAfterTheDelay() {
        // Fix B through the real wiring: no timer fires, only the clock
        // moves.
        let wiring = Wiring(timing: .fiveMinutes, name: "timed")

        wiring.resignActive()
        wiring.enterBackground()
        XCTAssertEqual(wiring.sessionChangeCount, 0)
        wiring.clock.advance(by: 3_600)

        wiring.becomeActive()

        XCTAssertGreaterThan(wiring.sessionChangeCount, 0)
    }

    func testTheUnlockPromptIsCountedAsSelfInitiatedAndIsBalancedWhenUnlockFails() async {
        let wiring = Wiring(timing: .oneMinute, name: "unlock") { wiring in
            wiring.observations.append(wiring.session.systemPrompts.isPromptInFlight)
            wiring.resignActive()
        }

        let unlocked = await wiring.session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertEqual(wiring.session.lastError, .authenticationFailed)
        XCTAssertEqual(wiring.observations, [true], "unlock() must run the key-store call inside the prompt scope")
        XCTAssertFalse(wiring.session.systemPrompts.isPromptInFlight, "and leave nothing in flight when it fails")
        XCTAssertEqual(
            wiring.lockScheduler.outstanding.first?.seconds,
            AutoLockController.promptHandBackGrace,
            "the unlock prompt's resign-active did not start the one-minute idle clock"
        )
    }

    // MARK: Coming back to the app reads the device again

    func testComingBackWithNoPasscodeSaysSoAndComingBackWithOneTakesItAway() {
        // Security review, 2026-12-11. The real session behind the real
        // coordinator, wired as the app wires them: the only thing that
        // happens between the user switching the passcode off in Settings
        // and the Lock screen saying so is the app becoming active.
        let wiring = Wiring(timing: .immediately, name: "passcode")
        XCTAssertNil(wiring.session.lastError)

        wiring.resignActive()
        wiring.enterBackground()
        wiring.keys.devicePasscode = .notSet
        wiring.becomeActive()

        XCTAssertEqual(wiring.session.lastError, .devicePasscodeNotSet)
        XCTAssertEqual(wiring.session.deviceAssessment, .noDevicePasscode)

        wiring.resignActive()
        wiring.enterBackground()
        wiring.keys.devicePasscode = .set
        wiring.becomeActive()

        XCTAssertNil(wiring.session.lastError)
        XCTAssertEqual(wiring.session.deviceAssessment, .firstRun)
    }

    func testComingBackToADeviceThatHasNotChangedPublishesNothing() {
        // The re-read runs on every activation. `Wiring` tells a lock by
        // the session publishing a change — and so, in the app, does every
        // view observing the session — so a reading that finds nothing new
        // has to be silent.
        let wiring = Wiring(timing: .fiveMinutes, name: "unchanged")

        for _ in 1...3 {
            wiring.becomeActive()
        }

        XCTAssertEqual(wiring.sessionChangeCount, 0)
    }

    // MARK: Coming back to a vault that was left open

    func testComingBackWithNoPasscodeLocksAVaultThatWasLeftOpen() async {
        // On a timed auto-lock, leaving the app does not lock. The user
        // switches the device passcode off in Settings and is back inside
        // the delay: the vault locks at once, and the cover — which went up
        // on the way out — stays up, as after any lock on return, until
        // nothing of the unlocked app can still be on screen.
        let wiring = Wiring(timing: .fiveMinutes, name: "passcode.open")
        wiring.keys.unlockResult = .success(
            ReleasedVaultKey(key: Data(repeating: 7, count: 32), origin: .newlyGenerated)
        )
        let unlocked = await wiring.session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")

        wiring.resignActive()
        wiring.enterBackground()
        wiring.clock.advance(by: 30)
        XCTAssertTrue(wiring.session.isUnlocked, "five minutes: thirty seconds away locks nothing")
        wiring.keys.devicePasscode = .notSet
        wiring.becomeActive()

        XCTAssertFalse(wiring.session.isUnlocked)
        XCTAssertEqual(wiring.session.lastError, .devicePasscodeNotSet)
        XCTAssertTrue(wiring.cover.isRaised, "locked on return: the cover is not lowered in the same turn")
    }

    func testComingBackWithThePasscodeStillSetLeavesAnOpenVaultOpen() async {
        // The control.
        let wiring = Wiring(timing: .fiveMinutes, name: "passcode.kept")
        wiring.keys.unlockResult = .success(
            ReleasedVaultKey(key: Data(repeating: 7, count: 32), origin: .newlyGenerated)
        )
        let unlocked = await wiring.session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")

        wiring.resignActive()
        wiring.enterBackground()
        wiring.clock.advance(by: 30)
        wiring.becomeActive()

        XCTAssertTrue(wiring.session.isUnlocked)
        XCTAssertNil(wiring.session.lastError)
        XCTAssertFalse(wiring.cover.isRaised)
    }

    // MARK: An unlock prompt the user walked away from

    func testAnUnlockThatCompletesAfterTheAppWasReallyLeftDoesNotOpenTheVault() async {
        // The unlock prompt's own resign-active is excused; entering the
        // background is not, and locks. If the key store then reports
        // success — the authentication finished as the user left — the
        // vault must not be open when they come back.
        let wiring = Wiring(timing: .immediately, name: "unlock.left") { wiring in
            wiring.resignActive()
            wiring.enterBackground()
        }
        wiring.keys.unlockResult = .success(
            ReleasedVaultKey(key: Data(repeating: 7, count: 32), origin: .newlyGenerated)
        )

        let unlocked = await wiring.session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertFalse(wiring.session.isUnlocked)
        XCTAssertNil(wiring.session.lastError, "nothing failed; the Lock screen simply waits")
    }

    func testAnUnlockWhosePromptOnlyMadeTheAppResignActiveOpensTheVault() async {
        // The control: the prompt's own resign-active ends nothing.
        let wiring = Wiring(timing: .immediately, name: "unlock.stayed") { wiring in
            wiring.resignActive()
        }
        wiring.keys.unlockResult = .success(
            ReleasedVaultKey(key: Data(repeating: 7, count: 32), origin: .newlyGenerated)
        )

        let unlocked = await wiring.session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertTrue(wiring.session.isUnlocked)
    }
}
