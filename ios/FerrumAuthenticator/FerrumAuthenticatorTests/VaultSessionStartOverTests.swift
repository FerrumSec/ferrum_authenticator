//
//  VaultSessionStartOverTests.swift
//  FerrumAuthenticatorTests
//
//  Security review, 2026-12-11, finding 2: no vault file but key material
//  present — a dead end with nothing to lose.
//
//  After an erase-all and a restore onto the same iPhone, the Keychain rows
//  of Ferrum's key can come back while the vault file does not. If the
//  Secure Enclave no longer honours the key, every unlock failed for ever
//  with no way out, and reinstalling does not clear the Keychain.
//
//  The same readings — no vault file, a complete key — are also the
//  ordinary state of someone who has set Ferrum up and not saved an account
//  yet (the core writes the vault file on the first save, not at set-up:
//  see `testSettingUpWritesNoVaultFile`). So nothing may change there until
//  an unlock has actually failed, and failed for a reason the user did not
//  cause. Pinned here, through the real `VaultSession`:
//
//  - the offer appears only when the vault file is definitely absent *and*
//    an unlock failed for something other than a cancelled prompt or a
//    biometric lockout;
//  - never with a vault file present, never when its presence cannot be
//    told, never without a device passcode;
//  - it goes through the eraser, which reads the device again and refuses
//    on its own account;
//  - nothing is removed automatically.
//

import CryptoTokenKit
import LocalAuthentication
import XCTest
@testable import FerrumAuthenticator

final class VaultSessionStartOverTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("VaultSessionStartOverTests")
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

    private func failing(_ error: VaultKeyStoreError) -> Result<ReleasedVaultKey, Error> {
        .failure(error)
    }

    private func released(_ seed: UInt8, _ origin: ReleasedVaultKey.Origin = .unwrappedExisting)
        -> Result<ReleasedVaultKey, Error> {
        .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: seed), origin: origin))
    }

    /// What a key that came back with a restore and is no longer honoured
    /// would do: the unwrap is refused, and not because of the user.
    private static let refused = VaultKeyStoreError.unwrapRefused(errSecAuthFailed)

    private static let localAuthentication = LAError.errorDomain
    private static let cryptoTokenKit = VaultKeyStore.cryptoTokenKitErrorDomain

    // MARK: The ordinary state stays ordinary

    func testSettingUpWritesNoVaultFile() throws {
        // The fact the whole finding turns on, checked against the real
        // core: opening a vault where there is no file creates none. The
        // file appears with the first saved account.
        let url = try sandbox.vaultFileURL()
        let handle = try VaultHandle(path: url.path, vaultKey: VaultSessionSandbox.key(seed: 1))
        XCTAssertTrue(try handle.listEntries().isEmpty)

        XCTAssertEqual(sandbox.vaultFilePresence, .absent, "set up, no account yet: no vault file")

        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
    }

    @MainActor
    func testASetUpUserWithNoAccountsYetSeesTheNormalLockScreenAndUnlocksIntoAnEmptyList() async {
        // No vault file, a complete key, onboarding done: nothing is
        // offered, before the unlock or after it.
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)

        XCTAssertEqual(session.assessDevice(), .openable)
        XCTAssertFalse(session.startOverOffered)
        XCTAssertNil(session.lastError)
        XCTAssertFalse(session.startOverWithNothingStored(), "and it cannot be asked for either")

        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertFalse(session.startOverOffered)
        XCTAssertEqual(keys.removeCallCount, 0)
    }

    // MARK: When it is offered

    @MainActor
    func testWithNoVaultFileAnUnlockRefusedForNoFaultOfTheUsersOffersToStartOver() async {
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys)

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertEqual(session.lastError, .unlockFailed)
        XCTAssertTrue(session.startOverOffered)
        XCTAssertEqual(keys.removeCallCount, 0, "offered — nothing is removed automatically")
        XCTAssertEqual(session.deviceAssessment, .openable, "and it is not an unopenable-vault verdict")
        XCTAssertFalse(session.eraseUnopenableVault())
    }

    @MainActor
    func testStartingOverRemovesTheKeyMaterialAndEndsAtOnboarding() async {
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)

        XCTAssertTrue(session.startOverWithNothingStored())

        XCTAssertEqual(keys.removeCallCount, 1)
        XCTAssertEqual(keys.presence, .none)
        XCTAssertGreaterThanOrEqual(keys.baselineClearCount, 1)
        XCTAssertFalse(sandbox.onboardingFlag)
        XCTAssertFalse(session.startOverOffered)
        XCTAssertNil(session.lastError)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertEqual(session.deviceAssessment, .firstRun)
        XCTAssertEqual(
            LaunchRoute.decide(assessment: session.deviceAssessment, onboardingComplete: sandbox.onboardingFlag),
            .onboarding
        )
    }

    @MainActor
    func testAfterStartingOverSetUpWorksAgain() async {
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertTrue(session.startOverWithNothingStored())

        // Onboarding's app-lock step: a brand-new key this time.
        keys.unlockResult = released(9, .newlyGenerated)
        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertFalse(session.startOverOffered)
    }

    @MainActor
    func testEveryFailureThatIsNotTheUsersOwnOffersItWhereNothingIsStored() async {
        let notTheUsers: [VaultKeyStoreError] = [
            .unwrapRefused(errSecAuthFailed),
            .unwrapRefused(-50),
            .keychainFailed(-25291),
            .cryptoOperationFailed(-50),
            .unexpectedKeyLength(31),
            .keyGenerationFailed(-25293),
        ]
        for error in notTheUsers {
            let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(error))
            let session = makeSession(keys)

            await session.unlock()

            XCTAssertTrue(session.startOverOffered, "\(error)")
        }
    }

    // MARK: When it is not: the user's own cancelling, a lockout

    @MainActor
    func testACancelledFaceIDDoesNotProduceTheOffer() async {
        // By the user, by the system (the app left the foreground), by the
        // app; the fallback button; a prompt raised while not active — in
        // each of the shapes the Security framework can report it.
        let cancelled: [(String, Int)] = [
            (Self.localAuthentication, LAError.Code.userCancel.rawValue),
            (Self.localAuthentication, LAError.Code.systemCancel.rawValue),
            (Self.localAuthentication, LAError.Code.appCancel.rawValue),
            (Self.localAuthentication, LAError.Code.userFallback.rawValue),
            (Self.localAuthentication, LAError.Code.notInteractive.rawValue),
            (NSOSStatusErrorDomain, Int(errSecUserCanceled)),
            (Self.cryptoTokenKit, TKError.Code.canceledByUser.rawValue),
        ]
        for (domain, code) in cancelled {
            // Through the key store's own classification of that error.
            let keys = FakeVaultKeyProvider(
                presence: .complete,
                unlockResult: failing(VaultKeyStore.unwrapFailure(domain: domain, code: code))
            )
            let session = makeSession(keys)

            await session.unlock()

            XCTAssertEqual(session.lastError, .authenticationFailed, "\(domain) \(code)")
            XCTAssertFalse(session.startOverOffered, "\(domain) \(code)")
            XCTAssertFalse(session.startOverWithNothingStored(), "\(domain) \(code)")
            XCTAssertEqual(keys.removeCallCount, 0, "\(domain) \(code)")
        }
    }

    @MainActor
    func testABiometricLockoutDoesNotProduceTheOffer() async {
        let lockout = VaultKeyStore.unwrapFailure(
            domain: Self.localAuthentication, code: LAError.Code.biometryLockout.rawValue
        )
        XCTAssertEqual(lockout, .authenticationFailed(OSStatus(LAError.Code.biometryLockout.rawValue)))
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(lockout))
        let session = makeSession(keys)

        await session.unlock()

        XCTAssertEqual(session.lastError, .authenticationFailed)
        XCTAssertFalse(session.startOverOffered)
        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertEqual(keys.removeCallCount, 0)
    }

    @MainActor
    func testTheFailuresWithAScreenOfTheirOwnDoNotProduceTheOffer() async {
        for error in [VaultKeyStoreError.biometryEnrollmentChanged, .passcodeNotSet] {
            let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(error))
            let session = makeSession(keys)

            await session.unlock()

            XCTAssertFalse(session.startOverOffered, "\(error)")
            XCTAssertFalse(session.startOverWithNothingStored(), "\(error)")
        }
    }

    func testWhichFailuresAllowStartingOverIsDecidedInOnePlace() {
        let never: [VaultKeyStoreError] = [
            .authenticationFailed(-2), .authenticationFailed(-8), .authenticationFailed(-128),
            .passcodeNotSet, .biometryEnrollmentChanged, .inconsistentKeyState,
        ]
        for error in never {
            XCTAssertFalse(VaultSessionError.unlockFailureAllowsStartingOver(error), "\(error)")
        }
        let allowed: [Error] = [
            VaultKeyStoreError.unwrapRefused(-25293), VaultKeyStoreError.keychainFailed(-25291),
            VaultKeyStoreError.cryptoOperationFailed(-50), VaultKeyStoreError.unexpectedKeyLength(0),
            VaultKeyStoreError.keyGenerationFailed(-25293),
            FfiVaultError.InvalidKeyLength(31), FfiVaultError.Io("x"),
            NSError(domain: "Anything", code: 1),
        ]
        for error in allowed {
            XCTAssertTrue(VaultSessionError.unlockFailureAllowsStartingOver(error), "\(error)")
        }
        XCTAssertFalse(
            VaultSessionError.unlockFailureAllowsStartingOver(VaultPathsError.applicationSupportDirectoryUnavailable),
            "where the vault's location cannot be resolved, nothing is known about what is stored"
        )
    }

    func testTheKeyStoreTellsAnAuthenticationThatDidNotCompleteFromAKeyThatWasNotReleased() {
        let notCompleted: [(String, Int)] = [
            (Self.localAuthentication, -2), (Self.localAuthentication, -3), (Self.localAuthentication, -4),
            (Self.localAuthentication, -8), (Self.localAuthentication, -9), (Self.localAuthentication, -1004),
            (NSOSStatusErrorDomain, -128),
            (Self.cryptoTokenKit, -4),
        ]
        for (domain, code) in notCompleted {
            XCTAssertEqual(
                VaultKeyStore.unwrapFailure(domain: domain, code: code), .authenticationFailed(OSStatus(code)),
                "\(domain) \(code)"
            )
        }
        // Everything else. From LocalAuthentication: failed credentials,
        // "ACL operation is not allowed", an invalidated context. From the
        // Security framework: anything but its own "cancelled".
        let refused: [(String?, Int)] = [
            (Self.localAuthentication, LAError.Code.authenticationFailed.rawValue),
            (Self.localAuthentication, -1009),
            (Self.localAuthentication, LAError.Code.invalidContext.rawValue),
            (Self.localAuthentication, LAError.Code.passcodeNotSet.rawValue),
            (NSOSStatusErrorDomain, Int(errSecAuthFailed)),
            (NSOSStatusErrorDomain, Int(errSecParam)),
            (NSOSStatusErrorDomain, Int(errSecInteractionNotAllowed)),
            (NSOSStatusErrorDomain, Int(errSecItemNotFound)),
            (NSOSStatusErrorDomain, 0),
            (NSCocoaErrorDomain, -2),
            ("SomeDomainNobodyHasHeardOf", -2),
            (nil, -2),
            (nil, Int(errSecUserCanceled)),
        ]
        for (domain, code) in refused {
            XCTAssertEqual(
                VaultKeyStore.unwrapFailure(domain: domain, code: code), .unwrapRefused(OSStatus(code)),
                "\(domain ?? "nil") \(code)"
            )
        }
    }

    func testTheSameNumberFromAnotherDomainIsNotACancellation() {
        // Why the domain is part of the answer. Every Secure Enclave key
        // operation goes through CryptoTokenKit, whose codes are the same
        // small negative numbers as LocalAuthentication's and mean
        // unrelated things. "Corrupted data" — what a key the Secure
        // Enclave no longer honours may well answer with — is -3, which
        // from LocalAuthentication is the user choosing the fallback; "bad
        // parameter" is -8, a biometric lockout over there.
        XCTAssertEqual(TKError.Code.corruptedData.rawValue, LAError.Code.userFallback.rawValue)
        XCTAssertEqual(TKError.Code.communicationError.rawValue, LAError.Code.userCancel.rawValue)
        XCTAssertEqual(TKError.Code.badParameter.rawValue, LAError.Code.biometryLockout.rawValue)
        XCTAssertEqual(TKError.Code.authenticationNeeded.rawValue, LAError.Code.appCancel.rawValue)

        let notTheUsers: [TKError.Code] = [
            .notImplemented, .communicationError, .corruptedData, .authenticationFailed,
            .objectNotFound, .tokenNotFound, .badParameter, .authenticationNeeded,
        ]
        for code in notTheUsers {
            XCTAssertEqual(
                VaultKeyStore.unwrapFailure(domain: Self.cryptoTokenKit, code: code.rawValue),
                .unwrapRefused(OSStatus(code.rawValue)),
                "CryptoTokenKit \(code.rawValue)"
            )
        }
        // The same goes for the Security framework's own domain.
        for code in [-2, -3, -4, -8, -9, -1004] {
            XCTAssertEqual(
                VaultKeyStore.unwrapFailure(domain: NSOSStatusErrorDomain, code: code), .unwrapRefused(OSStatus(code))
            )
        }
    }

    func testTheConstantsSpelledOutInTheAppAreTheFrameworksOwn() {
        // The app does not link CryptoTokenKit for two constants; this
        // test does, and holds them to it.
        XCTAssertEqual(VaultKeyStore.cryptoTokenKitErrorDomain, TKErrorDomain)
        XCTAssertEqual(VaultKeyStore.cryptoTokenKitCanceledByUser, TKError.Code.canceledByUser.rawValue)
        XCTAssertEqual(LAError.errorDomain, "com.apple.LocalAuthentication")
        XCTAssertEqual(LAError.Code.userCancel.rawValue, -2)
        XCTAssertEqual(LAError.Code.biometryLockout.rawValue, -8)
        XCTAssertEqual(errSecUserCanceled, -128)
    }

    @MainActor
    func testWithNoVaultFileADeadSecureEnclaveKeyOffersToStartOver() async {
        // The case the finding is about, in the shape it most plausibly
        // arrives in: CryptoTokenKit, "corrupted data" — the number that
        // would read as a cancellation if only the number were looked at.
        sandbox.onboardingFlag = true
        let error = VaultKeyStore.unwrapFailure(
            domain: Self.cryptoTokenKit, code: TKError.Code.corruptedData.rawValue
        )
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(error))
        let session = makeSession(keys)

        await session.unlock()

        XCTAssertEqual(session.lastError, .unlockFailed)
        XCTAssertTrue(session.startOverOffered)
        XCTAssertTrue(session.startOverWithNothingStored())
        XCTAssertFalse(sandbox.onboardingFlag)
    }

    func testAnErrorHandedBackByTheSecurityFrameworkIsReleasedOnceItsCodeHasBeenRead() {
        // The three older failure paths in the key store (creating the
        // access control, creating the wrapping key, wrapping the vault
        // key) read the error with `takeUnretainedValue` and never
        // released it. The reference handed over here stands for the one
        // the Security framework hands back through its out-parameter.
        weak var observed: AnyObject?
        let status: OSStatus = autoreleasepool {
            let error = CFErrorCreate(nil, NSOSStatusErrorDomain as CFString, CFIndex(errSecInteractionNotAllowed), nil)!
            observed = error
            return VaultKeyStore.osStatus(from: Unmanaged.passRetained(error))
        }

        XCTAssertEqual(status, errSecInteractionNotAllowed)
        XCTAssertNil(observed, "the error must not outlive the call that read its code")
        XCTAssertEqual(VaultKeyStore.osStatus(from: nil), errSecParam, "no error at all: the fallback")
        XCTAssertEqual(VaultKeyStore.osStatus(from: nil, fallback: errSecAuthFailed), errSecAuthFailed)
    }

    // MARK: Never with a vault file present, or possibly present

    @MainActor
    func testWithAVaultFilePresentTheSameFailureOffersNothing() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1), accounts: 2)
        sandbox.onboardingFlag = true
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys)

        await session.unlock()

        XCTAssertEqual(session.lastError, .unlockFailed, "try again, and nothing else")
        XCTAssertFalse(session.startOverOffered)
        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertFalse(session.eraseUnopenableVault())
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertTrue(sandbox.onboardingFlag)
    }

    @MainActor
    func testWhenTheVaultFilesPresenceCannotBeToldNothingIsOffered() async {
        var storage = sandbox.storage
        storage.vaultFilePresence = { .unknown }
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys, storage: storage)

        await session.unlock()

        XCTAssertEqual(session.lastError, .vaultStateUnknown)
        XCTAssertFalse(session.startOverOffered)
        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertEqual(keys.removeCallCount, 0)
    }

    @MainActor
    func testAnOfferIsWithdrawnWhenAVaultFileTurnsUp() async throws {
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)

        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))

        // The stale screen's button: refused, nothing removed, and the
        // offer is gone afterwards.
        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(sandbox.vaultFilePresence, .present)
        XCTAssertFalse(session.startOverOffered)
    }

    @MainActor
    func testAnOfferIsWithdrawnWhenThePresenceOfAVaultFileCanNoLongerBeTold() async {
        var presence = VaultFilePresence.absent
        var storage = sandbox.storage
        storage.vaultFilePresence = { presence }
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys, storage: storage)
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)

        presence = .unknown
        session.assessDevice()

        XCTAssertFalse(session.startOverOffered)
        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertEqual(keys.removeCallCount, 0)
    }

    @MainActor
    func testAnOfferIsWithdrawnWhenThePasscodeIsRemoved() async {
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)

        keys.devicePasscode = .notSet

        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertFalse(session.startOverOffered)
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)
    }

    @MainActor
    func testTheNextUnlockAttemptTakesTheOfferAwayUntilItFailsThatWayAgain() async {
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        let session = makeSession(keys)
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)

        // This time the user cancels.
        keys.unlockResult = failing(.authenticationFailed(OSStatus(LAError.Code.userCancel.rawValue)))
        await session.unlock()
        XCTAssertFalse(session.startOverOffered)

        // And this time it works.
        keys.unlockResult = released(1)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertFalse(session.startOverOffered)
    }

    @MainActor
    func testStartingOverNeverRunsAgainstAnOpenVault() async {
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: released(1))
        let session = makeSession(keys)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)

        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertEqual(keys.removeCallCount, 0)
    }

    @MainActor
    func testStartingOverCannotRunUnderAnUnlockThatIsInProgress() async {
        // Otherwise: the key material is removed under an unlock that then
        // succeeds, leaving an open, empty vault whose key is gone — and
        // the first account saved into it sealed under a key that nothing
        // can ever unwrap again.
        let during = DuringUnlock()
        let keys = FakeVaultKeyProvider(
            presence: .complete, unlockResult: failing(Self.refused), whileUnlocking: { during.run() }
        )
        let session = makeSession(keys)
        during.session = session
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)

        // The user tries once more, and this time the key is released.
        keys.unlockResult = released(1)
        var startedOverMeanwhile: [Bool] = []
        var offeredMeanwhile: [Bool] = []
        during.body = { session in
            offeredMeanwhile.append(session.startOverOffered)
            startedOverMeanwhile.append(session.startOverWithNothingStored())
        }
        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertEqual(offeredMeanwhile, [false], "the offer is not on screen during an attempt")
        XCTAssertEqual(startedOverMeanwhile, [false], "and could not be acted on if it were")
        XCTAssertEqual(keys.removeCallCount, 0)
        XCTAssertEqual(keys.presence, .complete)
    }

    @MainActor
    func testAFailedStartOverKeepsTheOfferAndCanBeTriedAgain() async {
        let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: failing(Self.refused))
        keys.removalError = VaultKeyStoreError.keychainFailed(-25308)
        let session = makeSession(keys)
        await session.unlock()

        XCTAssertFalse(session.startOverWithNothingStored())
        XCTAssertTrue(session.startOverOffered, "nothing was removed; it is still true that nothing is stored")

        keys.removalError = nil
        XCTAssertTrue(session.startOverWithNothingStored())
        XCTAssertEqual(session.deviceAssessment, .firstRun)
    }

    // MARK: What the screen says

    func testTheCopySaysThatNoAccountsAreStoredSoNothingIsLost() {
        XCTAssertTrue(StartOverCopy.offer.contains("No accounts are stored in Ferrum on this iPhone"))
        XCTAssertTrue(StartOverCopy.offer.contains("nothing would be lost"))
        XCTAssertTrue(StartOverCopy.confirmationMessage.contains("No accounts are stored here, so nothing is lost"))
        XCTAssertTrue(StartOverCopy.confirmationMessage.contains("backup file you exported is not affected"))
        XCTAssertEqual(StartOverCopy.cancelButton, "Cancel")
        for text in [
            StartOverCopy.offer, StartOverCopy.button, StartOverCopy.confirmationTitle,
            StartOverCopy.confirmationMessage, StartOverCopy.confirmButton, StartOverCopy.failed,
        ] {
            XCTAssertFalse(text.isEmpty)
            XCTAssertNil(text.rangeOfCharacter(from: .decimalDigits), text)
        }
    }
}
