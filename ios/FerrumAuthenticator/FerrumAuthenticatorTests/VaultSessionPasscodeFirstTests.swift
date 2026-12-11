//
//  VaultSessionPasscodeFirstTests.swift
//  FerrumAuthenticatorTests
//
//  Security review, 2026-12-11, finding 1: the "cannot be opened" verdict
//  must not be reachable with no device passcode, and must not go stale.
//
//  The case behind it: the user switches the device passcode off and opens
//  Ferrum. Nobody can say from reading how the Keychain then answers for
//  the wrapping key, which sits behind an access control that needs the
//  passcode, or whether that key works again once a passcode is back. If
//  the answer is "not found", the facts read "vault file, wrapped key
//  only" — an unopenable vault — and the Lock screen would have offered to
//  erase something that might have recovered by itself.
//
//  Pinned here through the real `VaultSession`, a real vault file in a
//  temporary directory, and the key store stood in for:
//
//  - with no passcode the session reports that and nothing else — no
//    verdict, no erase, no unlock attempt — and the eraser refuses on its
//    own account as well;
//  - once the passcode is back, the next reading says what is true then;
//  - a verdict is withdrawn as soon as a reading no longer supports it,
//    and an erase confirmed against a stale verdict removes nothing;
//  - a rejected key, which no reading can show, stands only for the vault
//    file it was refused for.
//

import Combine
import LocalAuthentication
import XCTest
@testable import FerrumAuthenticator

final class VaultSessionPasscodeFirstTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("VaultSessionPasscodeFirstTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    @MainActor
    private func makeSession(_ keys: FakeVaultKeyProvider, storage: VaultStorage? = nil) -> VaultSession {
        VaultSession(
            keyStore: keys,
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: storage ?? sandbox.storage,
            secrets: SecretHolderRegistry()
        )
    }

    private func released(_ seed: UInt8, _ origin: ReleasedVaultKey.Origin = .unwrappedExisting)
        -> Result<ReleasedVaultKey, Error> {
        .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: seed), origin: origin))
    }

    @MainActor
    private func route(_ session: VaultSession) -> LaunchRoute {
        LaunchRoute.decide(assessment: session.deviceAssessment, onboardingComplete: sandbox.onboardingFlag)
    }

    // MARK: No passcode: that, and nothing else

    @MainActor
    func testWithNoPasscodeAVaultThatLooksUnopenableIsAPasscodeMessageAndNothingElse() async throws {
        // The reviewer's case exactly: passcode off, and the Keychain
        // answers "not found" for the wrapping key.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1), accounts: 2)
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .wrappedKeyOnly, unlockResult: released(1))
        keys.devicePasscode = .notSet
        let session = makeSession(keys)

        XCTAssertEqual(session.assessDevice(), .noDevicePasscode)

        XCTAssertEqual(session.lastError, .devicePasscodeNotSet, "the set-a-passcode message")
        XCTAssertEqual(session.deviceAssessment, .noDevicePasscode, "and no verdict about the vault")
        XCTAssertEqual(route(session), .vault, "on the Lock screen, which shows that message and no buttons")

        // No erase: not offered (the Lock screen keys its erase layout on
        // `.vaultUnopenable`), and refused if asked for anyway.
        XCTAssertFalse(session.eraseUnopenableVault())
        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertTrue(sandbox.onboardingFlag)

        // And no unlock attempt: nothing is asked of the key store.
        let unlocked = await session.unlock()
        XCTAssertFalse(unlocked)
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)
        XCTAssertEqual(keys.unlockCallCount, 0)
    }

    @MainActor
    func testWithNoPasscodeNothingIsConcludedFromAnyReading() {
        // Not even "first run": the flag and the baseline are left alone.
        let readings: [(Bool, KeyMaterialPresence)] = [
            (false, .none), (false, .complete), (false, .wrappedKeyOnly),
            (true, .none), (true, .wrappingKeyOnly), (true, .wrappedKeyOnly), (true, .complete), (true, .unknown),
        ]
        for (hasVaultFile, presence) in readings {
            let sandbox = VaultSessionSandbox("VaultSessionPasscodeFirstTests.any")
            if hasVaultFile {
                XCTAssertNoThrow(try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1)))
            }
            sandbox.onboardingFlag = true
            let keys = FakeVaultKeyProvider(presence: presence)
            keys.devicePasscode = .notSet
            let session = VaultSession(
                keyStore: keys,
                reauthProvider: ScriptedReauthenticationProvider(answers: []),
                storage: sandbox.storage,
                secrets: SecretHolderRegistry()
            )

            XCTAssertEqual(session.assessDevice(), .noDevicePasscode, "\(hasVaultFile) + \(presence)")
            XCTAssertEqual(session.lastError, .devicePasscodeNotSet, "\(hasVaultFile) + \(presence)")
            XCTAssertTrue(sandbox.onboardingFlag, "\(hasVaultFile) + \(presence): the flag is not cleared")
            XCTAssertEqual(keys.baselineClearCount, 0, "\(hasVaultFile) + \(presence)")
            XCTAssertFalse(session.eraseUnopenableVault())
            XCTAssertEqual(keys.removeCallCount, 0)
        }
    }

    @MainActor
    func testAVerdictGivesWayToThePasscodeMessageWhenThePasscodeIsRemoved() throws {
        // Unopenable at launch, with a passcode. Then the passcode goes.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .none)
        let session = makeSession(keys)
        XCTAssertEqual(session.assessDevice(), .unopenable(.keyMissing))
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))

        keys.devicePasscode = .notSet

        // Confirming the erase the old screen was offering removes nothing,
        // and what the screen says is corrected by that same call.
        XCTAssertFalse(session.eraseUnopenableVault())
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)
        XCTAssertEqual(session.deviceAssessment, .noDevicePasscode)
    }

    // MARK: The passcode comes back

    @MainActor
    func testOnceThePasscodeIsSetAgainTheNextReadingSaysWhatIsTrueThen() throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .wrappedKeyOnly, unlockResult: released(1))
        keys.devicePasscode = .notSet
        let session = makeSession(keys)
        session.assessDevice()
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)

        // Back from Settings with a passcode — and, in this branch, with
        // the wrapping key answering again. The vault was never lost.
        keys.devicePasscode = .set
        keys.presence = .complete

        XCTAssertEqual(session.assessDevice(), .openable)
        XCTAssertNil(session.lastError, "the passcode message is withdrawn; the unlock buttons are back")
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
    }

    @MainActor
    func testIfTheKeyIsStillMissingWithAPasscodeTheVerdictIsReachedThenAndOnlyThen() throws {
        // The other branch: the passcode is back and the wrapping key is
        // still not found. Now — with a passcode — that is a verdict.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .wrappedKeyOnly)
        keys.devicePasscode = .notSet
        let session = makeSession(keys)
        session.assessDevice()
        XCTAssertNotEqual(session.lastError, .vaultUnopenable(.keyMissing))

        keys.devicePasscode = .set

        XCTAssertEqual(session.assessDevice(), .unopenable(.keyMissing))
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))
        XCTAssertTrue(session.eraseUnopenableVault())
        XCTAssertEqual(sandbox.vaultFilePresence, .absent)
    }

    @MainActor
    func testAnUnlockAfterThePasscodeIsBackSimplyWorks() async throws {
        // The stuck state the Lock screen used to have: the message stayed
        // until the app was force-quit.
        let saved = try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        keys.devicePasscode = .notSet
        let session = makeSession(keys)
        let refused = await session.unlock()
        XCTAssertFalse(refused)
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)

        keys.devicePasscode = .set
        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(session.entries.map(\.id), saved.map(\.id))
    }

    // MARK: A verdict does not go stale

    @MainActor
    func testAVerdictFromLaunchIsWithdrawnWhenALaterReadingNoLongerSupportsIt() throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .none, unlockResult: released(1))
        let session = makeSession(keys)
        XCTAssertEqual(session.assessDevice(), .unopenable(.keyMissing))

        // The key material is found after all.
        keys.presence = .complete

        XCTAssertEqual(session.assessDevice(), .openable)
        XCTAssertNil(session.lastError, "the unopenable layout and its erase button are gone")
        XCTAssertEqual(session.deviceAssessment, .openable)
    }

    @MainActor
    func testAnEraseConfirmedAgainstAStaleVerdictRemovesNothing() async throws {
        // The screen still shows the verdict from launch; nothing has
        // re-read since; the user confirms the erase.
        let saved = try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .none, unlockResult: released(1))
        let session = makeSession(keys)
        session.assessDevice()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))
        keys.presence = .complete

        XCTAssertFalse(session.eraseUnopenableVault())

        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertTrue(sandbox.onboardingFlag)
        XCTAssertNil(session.lastError, "and the screen is corrected by the attempt")
        // The vault it would have erased opens.
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertEqual(session.entries.map(\.id), saved.map(\.id))
    }

    @MainActor
    func testAVerdictThatCanNoLongerBeReadGivesWayToCouldNotCheck() throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .none)
        let session = makeSession(keys)
        session.assessDevice()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))

        keys.presence = .unknown

        XCTAssertEqual(session.assessDevice(), .undetermined)
        XCTAssertEqual(session.lastError, .vaultStateUnknown, "no erase is offered on a device that cannot be read")
        XCTAssertFalse(session.eraseUnopenableVault())
        XCTAssertEqual(keys.removeCallCount, 0)

        // Readable again, and still unopenable: the verdict is back.
        keys.presence = .none
        XCTAssertEqual(session.assessDevice(), .unopenable(.keyMissing))
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))
    }

    @MainActor
    func testCouldNotCheckIsWithdrawnOnceTheDeviceCanBeReadAgain() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .unknown, unlockResult: released(1))
        let session = makeSession(keys)
        let refused = await session.unlock()
        XCTAssertFalse(refused)
        XCTAssertEqual(session.lastError, .vaultStateUnknown)

        keys.presence = .complete

        XCTAssertEqual(session.assessDevice(), .openable)
        XCTAssertNil(session.lastError)
    }

    @MainActor
    func testAReadingDoesNotClearWhatAnUnlockAttemptReported() async throws {
        // "Authentication was cancelled" is not the reading's to withdraw.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete)
        let session = makeSession(keys)
        let cancelled = await session.unlock()
        XCTAssertFalse(cancelled)
        XCTAssertEqual(session.lastError, .authenticationFailed)

        session.assessDevice()

        XCTAssertEqual(session.lastError, .authenticationFailed)
    }

    @MainActor
    func testAReadingThatFindsEverythingAsItWasPublishesNothing() throws {
        // It runs every time the app becomes active; the Lock screen must
        // not be redrawn — and nothing observing the session must be told
        // anything — when nothing changed.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete)
        let session = makeSession(keys)
        session.assessDevice()
        var changes = 0
        let observation = session.objectWillChange.sink { changes += 1 }

        for _ in 1...3 {
            session.assessDevice()
        }

        XCTAssertEqual(changes, 0)
        observation.cancel()
    }

    @MainActor
    func testNothingButThePasscodeIsLookedAtWhileTheVaultIsOpen() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)

        // Whatever the Keychain would say about the key now, an open
        // vault is open.
        keys.presence = .none

        XCTAssertEqual(session.assessDevice(), .openable)
        XCTAssertNil(session.lastError)
        XCTAssertTrue(session.isUnlocked)
    }

    @MainActor
    func testAnOpenVaultLocksAtOnceWhenThePasscodeIsGone() async throws {
        // The one thing an open vault is looked at for. On a timed
        // auto-lock the user can switch the passcode off in Settings and
        // be back inside the delay; the vault does not stay open on a
        // device that can no longer authenticate its owner. (More of this,
        // with the core's handle watched, in `VaultSessionCoreLockTests`.)
        let saved = try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1), accounts: 2)
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertEqual(session.entries.count, 2)

        keys.devicePasscode = .notSet

        XCTAssertEqual(session.assessDevice(), .noDevicePasscode)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)
        XCTAssertThrowsError(try session.currentCode(entryId: saved[0].id)) { error in
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked)
        }
        XCTAssertFalse(session.eraseUnopenableVault(), "and it is a passcode message, not an erasable vault")
        XCTAssertEqual(sandbox.vaultFilePresence, .present)

        // With a passcode again, the vault is there as it was.
        keys.devicePasscode = .set
        XCTAssertEqual(session.assessDevice(), .openable)
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        XCTAssertEqual(Set(session.entries.map(\.id)), Set(saved.map(\.id)))
    }

    // MARK: While an unlock is running

    @MainActor
    func testWhileAnUnlockIsRunningNothingElseReadsTheDeviceAndTheReadingIsTakenWhenItEnds() async throws {
        // The Face ID prompt going away makes the app become active, which
        // asks for a reading — as a matter of course, on every unlock. The
        // attempt has read the device itself and is still using it; the
        // request waits until the attempt has said what it found.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let during = DuringUnlock()
        let keys = FakeVaultKeyProvider(presence: .complete, whileUnlocking: { during.run() })
        let session = makeSession(keys)
        during.session = session
        var answeredMeanwhile: [DeviceVaultAssessment] = []
        var reportedMeanwhile: [VaultSessionError?] = []
        during.body = { session in
            // Had this been read now, it would be reported now.
            keys.devicePasscode = .notSet
            answeredMeanwhile.append(session.assessDevice())
            reportedMeanwhile.append(session.lastError)
        }

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked, "the stand-in prompt is cancelled")
        XCTAssertEqual(answeredMeanwhile, [.openable], "what the attempt itself read; nothing new")
        XCTAssertEqual(reportedMeanwhile, [nil])
        // The reading that was asked for, taken once the attempt ended.
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)
        XCTAssertEqual(session.deviceAssessment, .noDevicePasscode)
    }

    @MainActor
    func testAReadingAskedForDuringAnUnlockThatSucceedsIsNotTakenAgainstTheOpenVault() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let during = DuringUnlock()
        let keys = FakeVaultKeyProvider(
            presence: .complete, unlockResult: released(1), whileUnlocking: { during.run() }
        )
        let session = makeSession(keys)
        during.session = session
        during.body = { session in
            keys.presence = .unknown
            session.assessDevice()
        }

        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(session.deviceAssessment, .openable)
    }

    @MainActor
    func testNothingIsErasedWhileAnUnlockIsRunning() async throws {
        // Whatever is asked of the eraser while an attempt is running, it
        // does not run — even if the device read as a dead end just then.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let during = DuringUnlock()
        let keys = FakeVaultKeyProvider(
            presence: .complete, unlockResult: released(1), whileUnlocking: { during.run() }
        )
        let session = makeSession(keys)
        during.session = session
        var erasedMeanwhile: [Bool] = []
        during.body = { session in
            // Even if the device now read as a dead end.
            keys.presence = .none
            erasedMeanwhile.append(session.eraseUnopenableVault())
            erasedMeanwhile.append(session.startOverWithNothingStored())
            keys.presence = .complete
        }

        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertEqual(erasedMeanwhile, [false, false])
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
    }

    // MARK: A rejected key stands only for the file it was refused for

    @MainActor
    func testARejectedKeyVerdictStandsAcrossReadingsWhileNothingHasChanged() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(200))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyRejected))

        // Coming back to the app, the Lock screen appearing, the erase
        // button: each reads again, and the facts — a vault file, a
        // complete key — look openable. The proof is the failed open.
        for _ in 1...3 {
            XCTAssertEqual(session.assessDevice(), .unopenable(.keyRejected))
        }

        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyRejected))
        XCTAssertTrue(session.eraseUnopenableVault())
        XCTAssertEqual(sandbox.vaultFilePresence, .absent)
    }

    @MainActor
    func testARejectedKeyVerdictDoesNotOutliveTheVaultFileItWasAbout() async throws {
        // The key on this device was refused for the vault file that was
        // there. That file is then replaced by one the key *does* open.
        // Nothing in the device's facts changes — a vault file, a complete
        // key — but the verdict was about the other file.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(200))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyRejected))

        try FileManager.default.removeItem(at: try sandbox.vaultFileURL())
        let saved = try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 200), accounts: 3)

        // The stale screen's erase removes nothing…
        XCTAssertFalse(session.eraseUnopenableVault())
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(session.deviceAssessment, .openable)

        // …and the vault it would have destroyed opens.
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertEqual(Set(session.entries.map(\.id)), Set(saved.map(\.id)))
    }

    @MainActor
    func testARejectedKeyVerdictIsDroppedWhenThePasscodeGoesAndNotAssumedWhenItReturns() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(200))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyRejected))

        keys.devicePasscode = .notSet
        XCTAssertEqual(session.assessDevice(), .noDevicePasscode)
        XCTAssertFalse(session.eraseUnopenableVault())

        keys.devicePasscode = .set
        XCTAssertEqual(session.assessDevice(), .openable, "back to an ordinary locked vault: it has to be proved again")
        XCTAssertNil(session.lastError)
        XCTAssertFalse(session.eraseUnopenableVault())
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
    }

    // MARK: Where the passcode reading comes from

    private struct StubAvailability: DeviceAuthenticationAvailability {
        let canEvaluate: Bool
        let errorCode: LAError.Code

        func canEvaluateDeviceOwnerAuthentication() -> (canEvaluate: Bool, error: NSError?) {
            canEvaluate ? (true, nil) : (false, NSError(domain: LAError.errorDomain, code: errorCode.rawValue))
        }
    }

    func testTheKeyStoreReadsThePasscodeFromTheSameQuestionItsUnlockGateAsks() {
        // `canEvaluatePolicy(.deviceOwnerAuthentication)`, behind the seam
        // FR-LK-6's gate already uses — and nothing else: no Keychain
        // query, so the answer does not depend on how the Keychain behaves
        // without a passcode, which is the whole point of asking first.
        func store(_ canEvaluate: Bool, _ code: LAError.Code = .passcodeNotSet) -> VaultKeyStore {
            VaultKeyStore(
                keyTagSuffix: "VaultSessionPasscodeFirstTests.presence",
                authenticationAvailability: StubAvailability(canEvaluate: canEvaluate, errorCode: code)
            )
        }

        XCTAssertEqual(store(true).devicePasscodePresence(), .set)
        XCTAssertEqual(store(false).devicePasscodePresence(), .notSet)
        // Whatever reason iOS gives for not being able to authenticate
        // the owner, the shell concludes nothing about the vault.
        XCTAssertEqual(store(false, .biometryNotAvailable).devicePasscodePresence(), .notSet)
        XCTAssertEqual(store(false, .invalidContext).devicePasscodePresence(), .notSet)
    }

    func testTheVaultFilesIdentityChangesWithEverySaveAndNeedsNoContents() throws {
        XCTAssertNil(VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory))

        let handle = try VaultHandle(path: try sandbox.vaultFileURL().path, vaultKey: VaultSessionSandbox.key(seed: 1))
        func add(_ account: String) throws {
            let draft = try validateManualEntry(
                otpType: .totp, issuer: "Example", account: account, secretBase32: "JBSWY3DPEHPK3PXP",
                algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
            )
            _ = try handle.addEntry(draft: draft)
        }
        try add("alice")
        let first = try XCTUnwrap(VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory))
        XCTAssertEqual(first, VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory))

        try add("bob")
        let second = try XCTUnwrap(VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory))

        XCTAssertNotEqual(first, second)
    }
}
