//
//  VaultSessionUnopenableTests.swift
//  FerrumAuthenticatorTests
//
//  "A vault that can no longer be opened needs an honest way out" (owner's
//  decision, 2026-12-11), through the real `VaultSession` and the real
//  core: real vault files in a temporary directory, sealed and opened by
//  `VaultHandle`, with only the key store stood in for
//  (`FakeVaultKeyProvider`) — the one part that needs a device.
//
//  What is pinned here:
//
//  - first run is decided from the device, and a restored onboarding flag
//    and biometric baseline are cleared when there is nothing on it;
//  - a vault whose key material is gone is reported without a prompt;
//  - the core refusing a key that was really unwrapped is reported as
//    permanent — and it is the real core doing the refusing;
//  - every failed, cancelled or unclassifiable unlock stays "try again",
//    and erasing does nothing in any of those states;
//  - erasing removes the vault file, the key material, the baseline and
//    the flag, ends at a first run, and never runs against an open vault;
//  - nothing on this path shows an error's own text (I2).
//

import LocalAuthentication
import XCTest
@testable import FerrumAuthenticator

/// Not `@MainActor` as a class — `setUp`/`tearDown` are XCTest's own
/// nonisolated overrides — so each test that drives the session says so
/// itself, as `EntryDetailActionsTests` does.
final class VaultSessionUnopenableTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("VaultSessionUnopenableTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    @MainActor
    private func makeSession(_ keys: FakeVaultKeyProvider) -> VaultSession {
        VaultSession(
            keyStore: keys,
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage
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

    // MARK: First run is decided from the device

    @MainActor
    func testCreatingASessionReadsNothing() {
        let session = makeSession(FakeVaultKeyProvider(presence: .none))

        XCTAssertEqual(session.deviceAssessment, .undetermined)
        XCTAssertNil(session.lastError)
    }

    @MainActor
    func testARestoredFlagAndBaselineAreClearedWhenTheDeviceHoldsNothing() {
        // Restore to a new iPhone: the preferences came along, the vault
        // file and the Keychain items did not.
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .none)
        let session = makeSession(keys)

        XCTAssertEqual(session.assessDevice(), .firstRun)

        XCTAssertFalse(sandbox.onboardingFlag, "the stale onboarding flag must be cleared")
        XCTAssertEqual(keys.baselineClearCount, 1, "and so must the other phone's biometric baseline")
        XCTAssertNil(session.lastError)
        XCTAssertEqual(route(session), .onboarding)
        XCTAssertEqual(keys.unlockCallCount, 0, "deciding this must not prompt for anything")
    }

    @MainActor
    func testASetUpDeviceKeepsItsFlagAndItsBaseline() throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete)
        let session = makeSession(keys)

        XCTAssertEqual(session.assessDevice(), .openable)

        XCTAssertTrue(sandbox.onboardingFlag)
        XCTAssertEqual(keys.baselineClearCount, 0, "FR-LK-4's baseline is only ever cleared when there is no key")
        XCTAssertEqual(route(session), .vault)
    }

    @MainActor
    func testASetUpDeviceWithNoAccountsYetIsNotMistakenForAFirstRun() {
        // Key material, no vault file: the core writes the file on the
        // first save.
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete)
        let session = makeSession(keys)

        XCTAssertEqual(session.assessDevice(), .openable)
        XCTAssertTrue(sandbox.onboardingFlag)
        XCTAssertEqual(keys.baselineClearCount, 0)
    }

    @MainActor
    func testAnUnreadableKeychainClearsNothingAndConcludesNothing() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .unknown, unlockResult: released(1))
        let session = makeSession(keys)

        XCTAssertEqual(session.assessDevice(), .undetermined)
        XCTAssertTrue(sandbox.onboardingFlag)
        XCTAssertEqual(keys.baselineClearCount, 0)
        XCTAssertNil(session.lastError)

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertEqual(session.lastError, .vaultStateUnknown)
        XCTAssertEqual(keys.unlockCallCount, 0, "no key is asked for — or generated — on a reading that failed")
        XCTAssertFalse(session.eraseUnopenableVault(), "and nothing is erased on one either")
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
    }

    @MainActor
    func testFirstRunSetUpThroughTheSessionEndsOpenableAndStaysInOnboardingUntilFinished() async {
        let keys = FakeVaultKeyProvider(presence: .none, unlockResult: released(7, .newlyGenerated))
        let session = makeSession(keys)
        session.assessDevice()
        XCTAssertEqual(route(session), .onboarding)

        // Onboarding's app-lock step. Afterwards the real key store holds
        // both items.
        let unlocked = await session.unlock()
        keys.presence = .complete

        XCTAssertTrue(unlocked)
        XCTAssertEqual(session.deviceAssessment, .openable)
        XCTAssertEqual(route(session), .onboarding, "the flag is not set until the last step is finished")
        sandbox.onboardingFlag = true
        XCTAssertEqual(route(session), .vault)
    }

    // MARK: Key material gone while a vault file exists

    @MainActor
    func testAVaultFileWithNoKeyMaterialIsReportedAtLaunchWithoutAPrompt() throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .none, unlockResult: released(2, .newlyGenerated))
        let session = makeSession(keys)

        XCTAssertEqual(session.assessDevice(), .unopenable(.keyMissing))

        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))
        XCTAssertEqual(route(session), .vault, "the Lock screen explains it, even with the flag unset")
        XCTAssertEqual(keys.unlockCallCount, 0)
    }

    @MainActor
    func testUnlockDoesNotPromptOrGenerateAKeyBesideAVaultItCouldNeverOpen() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        for presence in [KeyMaterialPresence.none, .wrappingKeyOnly, .wrappedKeyOnly] {
            let keys = FakeVaultKeyProvider(presence: presence, unlockResult: released(2, .newlyGenerated))
            let session = makeSession(keys)

            let unlocked = await session.unlock()

            XCTAssertFalse(unlocked, "\(presence)")
            XCTAssertFalse(session.isUnlocked, "\(presence)")
            XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing), "\(presence)")
            XCTAssertEqual(keys.unlockCallCount, 0, "\(presence): the key store must not be asked at all")
        }
    }

    @MainActor
    func testAnOrphanedWrappedKeyWithNoVaultFileIsADeadEndToo() async {
        let keys = FakeVaultKeyProvider(presence: .wrappedKeyOnly)
        let session = makeSession(keys)

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))
        XCTAssertEqual(keys.unlockCallCount, 0)
    }

    @MainActor
    func testTheKeyStoresOwnInconsistentStateErrorIsPermanentToo() {
        XCTAssertEqual(
            VaultSessionError.forUnlockFailure(VaultKeyStoreError.inconsistentKeyState, keyOrigin: nil),
            .vaultUnopenable(.keyMissing)
        )
    }

    // MARK: The core rejects the key

    @MainActor
    func testTheRealCoreRejectingAnUnwrappedKeyIsReportedAsPermanent() async throws {
        // The vault was sealed under one key; the key store hands back a
        // different one, after what was — as far as the session can tell —
        // a successful, authenticated unwrap.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(200))
        let session = makeSession(keys)

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyRejected))
        XCTAssertEqual(session.deviceAssessment, .unopenable(.keyRejected))
        XCTAssertEqual(keys.unlockCallCount, 1)
        XCTAssertEqual(keys.lastReleased?.bytes.isWiped, true, "the shell's copy of the rejected key is overwritten")
        XCTAssertEqual(sandbox.vaultFilePresence, .present, "reporting it removes nothing")
    }

    @MainActor
    func testAKeyGeneratedByThisUnlockBeingRejectedMeansTheVaultsOwnKeyWasMissing() {
        XCTAssertEqual(
            VaultSessionError.forUnlockFailure(FfiVaultError.Tampered, keyOrigin: .newlyGenerated),
            .vaultUnopenable(.keyMissing)
        )
        XCTAssertEqual(
            VaultSessionError.forUnlockFailure(FfiVaultError.Tampered, keyOrigin: .unwrappedExisting),
            .vaultUnopenable(.keyRejected)
        )
    }

    @MainActor
    func testTheRightKeyStillOpensTheVault() async throws {
        // The control for the test above: same wiring, matching key.
        let saved = try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1), accounts: 2)
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)

        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(session.deviceAssessment, .openable)
        XCTAssertEqual(Set(session.entries.map(\.id)), Set(saved.map(\.id)))
    }

    // MARK: Everything else stays "try again"

    @MainActor
    func testAFailedOrCancelledAuthenticationIsNeverPermanent() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        // What the key store reports for a cancelled prompt, a failed
        // match, a lockout and a Secure Enclave refusal alike.
        for status: OSStatus in [-128, -25293, -2, -8, -50] {
            let keys = FakeVaultKeyProvider(
                presence: .complete,
                unlockResult: .failure(VaultKeyStoreError.authenticationFailed(status))
            )
            let session = makeSession(keys)

            let unlocked = await session.unlock()

            XCTAssertFalse(unlocked)
            XCTAssertEqual(session.lastError, .authenticationFailed, "\(status)")
            XCTAssertEqual(session.deviceAssessment, .openable, "\(status)")
            XCTAssertFalse(session.eraseUnopenableVault(), "\(status): erase must not be available")
            XCTAssertEqual(keys.removeCallCount, 0, "\(status)")
            XCTAssertEqual(sandbox.vaultFilePresence, .present, "\(status)")
        }
    }

    @MainActor
    func testEveryOtherKeyStoreFailureIsRetryable() {
        let retryable: [(VaultKeyStoreError, VaultSessionError)] = [
            (.passcodeNotSet, .devicePasscodeNotSet),
            (.authenticationFailed(-128), .authenticationFailed),
            (.biometryEnrollmentChanged, .biometryEnrollmentChanged),
            (.keyGenerationFailed(-25293), .unlockFailed),
            (.keychainFailed(-25308), .unlockFailed),
            (.cryptoOperationFailed(-50), .unlockFailed),
            (.unexpectedKeyLength(31), .unlockFailed),
        ]
        for (error, expected) in retryable {
            for origin in [ReleasedVaultKey.Origin?.none, .unwrappedExisting, .newlyGenerated] {
                XCTAssertEqual(VaultSessionError.forUnlockFailure(error, keyOrigin: origin), expected, "\(error)")
            }
        }
    }

    @MainActor
    func testOnlyTheCoresRejectionOfTheKeyIsPermanentAmongItsErrors() {
        // A file the core cannot read, parse or recognise proves nothing
        // about the key — and a newer build may open what this one cannot.
        let notProof: [FfiVaultError] = [
            .Io("x"), .Malformed("x"), .UnsupportedFormat("x"), .UnsupportedVersion(99), .UnsupportedCipher("x"),
            .NoPassphraseSlot, .WrongPassphrase, .Kdf("x"), .InvalidKeyLength(31), .EntryNotFound, .CodeGeneration("x"),
        ]
        for error in notProof {
            let mapped = VaultSessionError.forUnlockFailure(error, keyOrigin: .unwrappedExisting)
            guard case .vaultFileError(let message) = mapped else {
                XCTFail("\(error) must stay a retryable vault-file error, got \(mapped)")
                continue
            }
            XCTAssertEqual(message, VaultFileErrorMessage.message(for: error))
        }
        // And without knowing where the key came from, not even that one.
        guard case .vaultFileError = VaultSessionError.forUnlockFailure(FfiVaultError.Tampered, keyOrigin: nil) else {
            return XCTFail("a rejection is only proof together with the key's origin")
        }
    }

    @MainActor
    func testADamagedVaultFileIsNotOfferedForErasing() async throws {
        // Deliberately conservative: a file the core cannot parse may be
        // readable by a later build, so it stays "try again".
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        try Data("this is not a vault file".utf8).write(to: try sandbox.vaultFileURL())
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        guard case .vaultFileError = session.lastError else {
            return XCTFail("expected a retryable vault-file error, got \(String(describing: session.lastError))")
        }
        XCTAssertFalse(session.eraseUnopenableVault())
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
    }

    @MainActor
    func testAnUnknownErrorIsRetryableAndItsTextIsNotShown() {
        let raw = NSError(domain: "Anything", code: 77, userInfo: [NSLocalizedDescriptionKey: "RAW_ERROR_TEXT"])

        let mapped = VaultSessionError.forUnlockFailure(raw, keyOrigin: .unwrappedExisting)

        XCTAssertEqual(mapped, .unlockFailed)
        XCTAssertFalse(mapped.message.contains("RAW_ERROR_TEXT"))
        XCTAssertFalse(mapped.message.contains("77"))
    }

    @MainActor
    func testNoKeychainStatusOrCoreTextReachesAnyUnlockMessage() {
        // I2: fixed strings only on the Lock screen.
        let errors: [Error] = [
            VaultKeyStoreError.keychainFailed(-25308),
            VaultKeyStoreError.keyGenerationFailed(-25293),
            VaultKeyStoreError.cryptoOperationFailed(-67673),
            VaultKeyStoreError.unexpectedKeyLength(31),
            VaultKeyStoreError.authenticationFailed(-25293),
            VaultKeyStoreError.inconsistentKeyState,
            FfiVaultError.Tampered,
            FfiVaultError.Malformed("CORE_DETAIL_TEXT 25308"),
            FfiVaultError.Io("CORE_DETAIL_TEXT 25293"),
            VaultPathsError.applicationSupportDirectoryUnavailable,
            LAError(.userCancel),
        ]
        for error in errors {
            for origin in [ReleasedVaultKey.Origin?.none, .unwrappedExisting, .newlyGenerated] {
                let message = VaultSessionError.forUnlockFailure(error, keyOrigin: origin).message
                for forbidden in ["25308", "25293", "67673", "31", "CORE_DETAIL_TEXT", "keychainFailed", "OSStatus"] {
                    XCTAssertFalse(message.contains(forbidden), "\(error) leaked \(forbidden): \(message)")
                }
            }
        }
        XCTAssertFalse(VaultSessionError.vaultStateUnknown.message.isEmpty)
    }

    // MARK: Erasing

    @MainActor
    func testErasingAVaultWithAMissingKeyRemovesEverythingAndEndsAtOnboarding() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1), accounts: 3)
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .wrappingKeyOnly)
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))

        XCTAssertTrue(session.eraseUnopenableVault())

        XCTAssertEqual(sandbox.vaultFilePresence, .absent, "the vault file")
        XCTAssertEqual(keys.removeCallCount, 1, "the wrapped key and the wrapping key")
        XCTAssertEqual(keys.presence, .none)
        XCTAssertGreaterThanOrEqual(keys.baselineClearCount, 1, "the biometric baseline")
        XCTAssertFalse(sandbox.onboardingFlag, "the onboarding flag")
        XCTAssertNil(session.lastError)
        XCTAssertFalse(session.isUnlocked, "erasing opens nothing")
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertEqual(session.deviceAssessment, .firstRun)
        XCTAssertEqual(route(session), .onboarding)
    }

    @MainActor
    func testErasingAVaultWhoseKeyWasRejectedRemovesEverythingToo() async throws {
        let url = try sandbox.vaultFileURL()
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        try Data("left behind by an interrupted save".utf8)
            .write(to: url.deletingLastPathComponent().appendingPathComponent(url.lastPathComponent + ".tmp"))
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(200))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyRejected))

        XCTAssertTrue(session.eraseUnopenableVault())

        XCTAssertEqual(sandbox.vaultFilePresence, .absent)
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: url.deletingLastPathComponent().path)
        XCTAssertEqual(leftovers, [], "nothing of the vault is left beside where it was")
        XCTAssertEqual(keys.presence, .none)
        XCTAssertFalse(sandbox.onboardingFlag)
        XCTAssertEqual(route(session), .onboarding)
    }

    @MainActor
    func testAfterErasingTheAppCanBeSetUpAgainAndStartsEmpty() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1), accounts: 2)
        let keys = FakeVaultKeyProvider(presence: .none)
        let session = makeSession(keys)
        session.assessDevice()
        XCTAssertTrue(session.eraseUnopenableVault())

        // Onboarding's app-lock step, with a brand-new key.
        keys.unlockResult = released(50, .newlyGenerated)
        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertTrue(session.entries.isEmpty, "none of the erased accounts comes back")
    }

    @MainActor
    func testEraseDoesNothingWithoutAProvenDeadEnd() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)

        // Never assessed, never unlocked.
        XCTAssertFalse(session.eraseUnopenableVault())
        // Assessed and openable.
        session.assessDevice()
        XCTAssertFalse(session.eraseUnopenableVault())

        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertTrue(sandbox.onboardingFlag)
    }

    @MainActor
    func testEraseNeverRunsAgainstAnOpenVault() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertTrue(session.isUnlocked)

        XCTAssertFalse(session.eraseUnopenableVault())

        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertEqual(session.entries.count, 1)
    }

    @MainActor
    func testAFailedEraseKeepsTheVaultFileTheFlagAndTheOffer() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(200))
        keys.removalError = VaultKeyStoreError.keychainFailed(-25308)
        let session = makeSession(keys)
        await session.unlock()

        XCTAssertFalse(session.eraseUnopenableVault())

        XCTAssertEqual(sandbox.vaultFilePresence, .present, "the file is only removed after the key")
        XCTAssertTrue(sandbox.onboardingFlag)
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyRejected), "still true, and erase can be tried again")
        XCTAssertEqual(route(session), .vault)

        keys.removalError = nil
        XCTAssertTrue(session.eraseUnopenableVault())
        XCTAssertEqual(sandbox.vaultFilePresence, .absent)
        XCTAssertEqual(route(session), .onboarding)
    }

    @MainActor
    func testEraseIsWithdrawnIfTheDeviceCanNoLongerBeReadWhenItIsConfirmed() async throws {
        // Unopenable when the Lock screen was drawn; unreadable by the
        // time the user confirmed. Nothing is removed on the old reading.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(presence: .none)
        let session = makeSession(keys)
        session.assessDevice()
        XCTAssertEqual(session.lastError, .vaultUnopenable(.keyMissing))

        keys.presence = .unknown
        XCTAssertFalse(session.eraseUnopenableVault())

        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertEqual(session.lastError, .vaultStateUnknown)
        XCTAssertEqual(session.deviceAssessment, .undetermined)
    }

    @MainActor
    func testTheUnopenableMessageIsTheFixedCopy() {
        for reason in [VaultUnopenableReason.keyMissing, .keyRejected] {
            let message = VaultSessionError.vaultUnopenable(reason).message
            XCTAssertTrue(message.contains(UnopenableVaultCopy.headline))
            XCTAssertTrue(message.contains(UnopenableVaultCopy.explanation(for: reason)))
        }
    }

    @MainActor
    func testTheOnboardingNoteSaysCodesDoNotComeWithARestoreAndHowToGetThemBack() {
        XCTAssertTrue(OnboardingCopy.restoreNote.contains("don't come back with a restore"))
        XCTAssertTrue(OnboardingCopy.restoreNote.contains("new phone"))
        XCTAssertTrue(OnboardingCopy.restoreNote.contains("import a backup file you exported"))
    }
}
