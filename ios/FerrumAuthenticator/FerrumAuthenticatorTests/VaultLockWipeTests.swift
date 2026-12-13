//
//  VaultLockWipeTests.swift
//  FerrumAuthenticatorTests
//
//  "Seeds and keys do not outlive their use in the shell" (2026-12-11),
//  through the real `VaultSession`: `lock()` is the one place the vault
//  locking is handled, and these tests pin what it gives up and when —
//  with the session really unlocked over a real vault file (the key store
//  stood in for, as in `VaultSessionUnopenableTests`), so that "the core
//  had the key before the shell overwrote its copy" is shown by entries
//  actually being read.
//
//  And the one thing a lock must *not* give up (owner's decision,
//  2026-12-11): an `otpauth://` link that was opened and has not yet
//  reached Confirm entry. It survives any number of locks — including the
//  "cancel Face ID, go Home, come back, unlock" round trip — and is
//  dropped only by being consumed.
//
//  What no test here can show, because it is SwiftUI's doing and not this
//  code's: that a screen's holders are released when the screen goes away.
//  Each screen keeps them as `@StateObject`s for exactly that reason.
//

import Combine
import Security
import XCTest
@testable import FerrumAuthenticator

final class VaultLockWipeTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("VaultLockWipeTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    private static let link = URL(string: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example")!

    @MainActor
    private func makeSession(
        _ keys: FakeVaultKeyProvider,
        secrets: SecretHolderRegistry,
        storage: VaultStorage? = nil
    ) -> VaultSession {
        VaultSession(
            keyStore: keys,
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: storage ?? sandbox.storage,
            secrets: secrets
        )
    }

    /// A session unlocked over a real vault holding `accounts` accounts.
    @MainActor
    private func unlockedSession(
        secrets: SecretHolderRegistry,
        accounts: Int = 1
    ) async throws -> (VaultSession, FakeVaultKeyProvider) {
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: accounts)
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
        )
        let session = makeSession(keys, secrets: secrets)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        return (session, keys)
    }

    // MARK: lock() gives up everything the shell holds

    @MainActor
    func testLockWipesEverySecretTheShellIsHolding() async throws {
        let secrets = SecretHolderRegistry()
        let (session, _) = try await unlockedSession(secrets: secrets)

        // One of each thing a screen can be holding when the lock lands.
        let exportPassphrase = SecretText(registry: secrets)
        let typedSecret = SecretText(registry: secrets)
        let pastedList = SecretText(registry: secrets)
        let qrLink = SecretValue<String>(registry: secrets)
        let drafts = PendingEntryDrafts(registry: secrets)
        let plainTextExport = SecretBytes(registry: secrets)
        exportPassphrase.text = "correct horse battery staple"
        typedSecret.text = "JBSWY3DPEHPK3PXP"
        pastedList.text = Self.link.absoluteString
        qrLink.hold(Self.link.absoluteString)
        let token = drafts.hold(try parseOtpauth(uri: Self.link.absoluteString))
        plainTextExport.hold(WipeableBytes.utf8(of: Self.link.absoluteString))
        let documentBytes = plainTextExport.data

        session.lock()

        XCTAssertFalse(session.isUnlocked)
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertEqual(exportPassphrase.text, "", "a passphrase field")
        XCTAssertEqual(typedSecret.text, "", "the secret key being typed")
        XCTAssertEqual(pastedList.text, "", "a pasted list")
        XCTAssertNil(qrLink.value, "the link behind an open QR sheet")
        XCTAssertNil(drafts.value(for: token), "an account waiting on Confirm entry")
        XCTAssertNil(plainTextExport.data, "a plain-text export not yet saved")
        XCTAssertEqual(
            documentBytes.map { $0.allSatisfy { $0 == 0 } }, true,
            "and its bytes are overwritten under the document that was sharing them"
        )
    }

    @MainActor
    func testTheSecretsAreGoneBeforeAnythingIsToldTheVaultLocked() async throws {
        // The wipe is the first thing `lock()` does: by the time anything
        // observing the session hears "locked" — which is what swaps the
        // screens — there is nothing left for a late reader to find.
        let secrets = SecretHolderRegistry()
        let (session, _) = try await unlockedSession(secrets: secrets)
        let passphrase = SecretText(registry: secrets)
        passphrase.text = "still here?"

        var heldWhenLockedWasPublished: [String] = []
        let observation = session.$isUnlocked.dropFirst().sink { isUnlocked in
            if !isUnlocked {
                heldWhenLockedWasPublished.append(passphrase.text)
            }
        }

        session.lock()

        XCTAssertEqual(heldWhenLockedWasPublished, [""])
        observation.cancel()
    }

    @MainActor
    func testLockingAVaultThatIsAlreadyLockedStillWipes() {
        // "Immediately" calls `lock()` on every resign-active, locked or
        // not; whatever a holder was given in the meantime goes then too.
        let secrets = SecretHolderRegistry()
        let session = makeSession(FakeVaultKeyProvider(presence: .complete), secrets: secrets)
        let text = SecretText(registry: secrets)
        text.text = "typed while locked"
        XCTAssertFalse(session.isUnlocked)

        session.lock()

        XCTAssertEqual(text.text, "")
        session.lock()
        XCTAssertFalse(session.isUnlocked)
    }

    @MainActor
    func testLockLeavesHoldersOutsideItsOwnRegistryAlone() async throws {
        let secrets = SecretHolderRegistry()
        let (session, _) = try await unlockedSession(secrets: secrets)
        let elsewhere = SecretText(registry: SecretHolderRegistry())
        elsewhere.text = "not this session's"

        session.lock()

        XCTAssertEqual(elsewhere.text, "not this session's")
    }

    // MARK: A failed unlock goes through lock() too

    /// Security review, 2026-12-11: the failed-unlock path used to put the
    /// session back to "locked" by itself, past `lock()`. Whatever
    /// `lock()` does — today the wipe, later the core's own call — it now
    /// does for a failed unlock as well, because there is one place.
    @MainActor
    func testAFailedUnlockGivesUpEverythingALockDoes() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let failures: [(String, Result<ReleasedVaultKey, Error>)] = [
            ("the prompt was cancelled", .failure(VaultKeyStoreError.authenticationFailed(-2))),
            ("the key was not released", .failure(VaultKeyStoreError.unwrapRefused(errSecAuthFailed))),
            ("the Keychain failed", .failure(VaultKeyStoreError.keychainFailed(errSecInteractionNotAllowed))),
            ("Face ID was re-enrolled", .failure(VaultKeyStoreError.biometryEnrollmentChanged)),
            (
                "the core refused the key",
                .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 200), origin: .unwrappedExisting))
            ),
        ]
        for (name, result) in failures {
            let secrets = SecretHolderRegistry()
            let keys = FakeVaultKeyProvider(presence: .complete, unlockResult: result)
            let session = makeSession(keys, secrets: secrets)
            let typed = SecretText(registry: secrets)
            let drafts = PendingEntryDrafts(registry: secrets)
            typed.text = "JBSWY3DPEHPK3PXP"
            let token = drafts.hold(try parseOtpauth(uri: Self.link.absoluteString))

            let unlocked = await session.unlock()

            XCTAssertFalse(unlocked, name)
            XCTAssertFalse(session.isUnlocked, name)
            XCTAssertTrue(session.entries.isEmpty, name)
            XCTAssertEqual(typed.text, "", "\(name): what lock() wipes, a failed unlock wipes")
            XCTAssertNil(drafts.value(for: token), name)
        }
    }

    @MainActor
    func testAFailedUnlockWipesBeforeItReportsWhatWentWrong() async throws {
        // The same order as any lock: by the time the failure is published
        // — which is what redraws the Lock screen — nothing is held.
        let secrets = SecretHolderRegistry()
        let keys = FakeVaultKeyProvider(presence: .complete)
        let session = makeSession(keys, secrets: secrets)
        let typed = SecretText(registry: secrets)
        typed.text = "still here?"

        var heldWhenTheFailureWasPublished: [String] = []
        let observation = session.$lastError.dropFirst().sink { error in
            if error != nil {
                heldWhenTheFailureWasPublished.append(typed.text)
            }
        }

        await session.unlock()

        XCTAssertEqual(session.lastError, .authenticationFailed)
        XCTAssertEqual(heldWhenTheFailureWasPublished, [""])
        observation.cancel()
    }

    @MainActor
    func testAFailedUnlockOfAnOpenVaultLeavesItLockedLikeAnyOtherLock() async throws {
        // Not something a screen does today, but the one place handles it:
        // the open vault is closed and what the shell held is given up.
        let secrets = SecretHolderRegistry()
        let (session, keys) = try await unlockedSession(secrets: secrets, accounts: 2)
        XCTAssertEqual(session.entries.count, 2)
        let passphrase = SecretText(registry: secrets)
        passphrase.text = "correct horse battery staple"

        keys.unlockResult = .failure(VaultKeyStoreError.authenticationFailed(-2))
        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertEqual(passphrase.text, "")
        XCTAssertThrowsError(try session.currentCode(entryId: "anything")) { error in
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked)
        }
    }

    @MainActor
    func testAnUnlockThatSucceedsWipesNothing() async throws {
        // The control: only the failing path goes through `lock()`.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let secrets = SecretHolderRegistry()
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 1), origin: .unwrappedExisting))
        )
        let session = makeSession(keys, secrets: secrets)
        let held = SecretText(registry: secrets)
        held.text = "kept"

        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertEqual(held.text, "kept")
    }

    // MARK: A held link is the one thing a lock leaves alone

    @MainActor
    func testALockOnItsOwnDoesNotClearAHeldLink() async throws {
        // Opened while the vault is open but before the code list has
        // taken it — and then the vault locks. The link is still there.
        // The session and the coordinator are both the ones the app uses:
        // the app's own registry, which is what `lock()` wipes.
        let secrets = SecretHolderRegistry.shared
        let (session, _) = try await unlockedSession(secrets: secrets)
        let deepLink = DeepLinkCoordinator(activity: ImportActivity())
        deepLink.handle(url: Self.link)
        let held = try XCTUnwrap(deepLink.pendingDraft)

        session.lock()
        session.lock()

        XCTAssertFalse(session.isUnlocked)
        XCTAssertEqual(deepLink.pendingDraft, held, "a held otpauth:// link stays held across a lock")
    }

    @MainActor
    func testALinkOpenedWhileLockedSurvivesACancelledUnlockLeavingAndComingBack() async throws {
        // The owner's case, step by step: the link is opened with Ferrum
        // locked; Face ID is cancelled; the user goes Home (under
        // "Immediately" that locks again) and comes back; the unlock then
        // succeeds — and the link must still lead to Confirm entry.
        let secrets = SecretHolderRegistry()
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key)
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .failure(VaultKeyStoreError.authenticationFailed(-128))
        )
        let session = makeSession(keys, secrets: secrets)
        let deepLink = DeepLinkCoordinator(activity: ImportActivity())
        let drafts = PendingEntryDrafts(registry: secrets)

        deepLink.handle(url: Self.link)
        let expected = try parseOtpauth(uri: Self.link.absoluteString)

        let cancelled = await session.unlock()
        XCTAssertFalse(cancelled)
        XCTAssertEqual(session.lastError, .authenticationFailed)
        session.lock() // going Home
        session.lock() // and the lock the hand-back grace applies a few seconds later
        XCTAssertEqual(deepLink.pendingDraft, expected, "still held after leaving without unlocking")

        keys.unlockResult = .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertEqual(deepLink.pendingDraft, expected, "and still there for the code list to hand to Confirm entry")

        // What the code list does with it once it is on screen.
        let draft = try XCTUnwrap(deepLink.pendingDraft)
        _ = deepLink.takePendingDraft()
        let token = drafts.hold(draft)

        XCTAssertNil(deepLink.pendingDraft, "consumed: handed over exactly once")
        XCTAssertEqual(drafts.value(for: token), expected, "and waiting on Confirm entry")
    }

    @MainActor
    func testOnceHandedToConfirmEntryALinkIsAnAccountLikeAnyOtherAndALockDropsIt() async throws {
        // The decision is about a link that has not been consumed yet.
        // After that it is a Confirm-entry draft, which a lock drops.
        let secrets = SecretHolderRegistry()
        let (session, _) = try await unlockedSession(secrets: secrets)
        let deepLink = DeepLinkCoordinator(activity: ImportActivity())
        let drafts = PendingEntryDrafts(registry: secrets)
        deepLink.handle(url: Self.link)
        let token = drafts.hold(try XCTUnwrap(deepLink.pendingDraft))
        _ = deepLink.takePendingDraft()

        session.lock()

        XCTAssertNil(drafts.value(for: token))
        XCTAssertNil(deepLink.pendingDraft)
    }

    @MainActor
    func testTheCoordinatorIsNotOneOfTheThingsALockWipes() {
        // Pinned as a fact about the type, so that the exception cannot be
        // undone by registering it "for consistency".
        let registry = SecretHolderRegistry()
        let deepLink = DeepLinkCoordinator(activity: ImportActivity())
        deepLink.handle(url: Self.link)

        XCTAssertFalse((deepLink as AnyObject) is any SecretHolder)
        registry.wipeAll()
        SecretHolderRegistry.shared.wipeAll()
        XCTAssertNotNil(deepLink.pendingDraft)
    }

    @MainActor
    func testAHeldLinkIsDroppedByBeingConsumedOrReplacedByAMalformedOne() {
        let deepLink = DeepLinkCoordinator(activity: ImportActivity())

        deepLink.handle(url: Self.link)
        _ = deepLink.takePendingDraft()
        XCTAssertNil(deepLink.pendingDraft, "handed to Confirm entry")

        deepLink.handle(url: Self.link)
        deepLink.handle(url: URL(string: "otpauth://totp/Example:alice")!)
        XCTAssertNil(deepLink.pendingDraft, "a link that does not parse is reported, not held")
        XCTAssertNotNil(deepLink.pendingErrorMessage)
    }

    // MARK: The vault key is in the shell only for the length of unlock()

    @MainActor
    func testTheKeyIsOverwrittenOnceTheCoreHasItAndTheVaultIsOpenAllTheSame() async throws {
        let (session, keys) = try await unlockedSession(secrets: SecretHolderRegistry(), accounts: 2)

        let released = try XCTUnwrap(keys.lastReleased)
        XCTAssertTrue(released.bytes.isWiped)
        XCTAssertEqual(released.key.count, 32)
        XCTAssertTrue(released.key.allSatisfy { $0 == 0 }, "the bytes the key store released are zeros now")
        // And the core really did get the key first: the entries were
        // decrypted with it, and it goes on working.
        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.entries.count, 2)
        XCTAssertNoThrow(try session.currentCode(entryId: session.entries[0].id))
    }

    @MainActor
    func testTheKeyIsOverwrittenWhenTheCoreRefusesIt() async throws {
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 200), origin: .unwrappedExisting))
        )
        let session = makeSession(keys, secrets: SecretHolderRegistry())

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        let released = try XCTUnwrap(keys.lastReleased)
        XCTAssertTrue(released.bytes.isWiped)
        XCTAssertTrue(released.key.allSatisfy { $0 == 0 })
    }

    @MainActor
    func testTheKeyIsOverwrittenWhenTheUnlockFailsBeforeTheCoreIsReached() async throws {
        // The key was released and then the vault's location could not be
        // resolved: the core is never called, and the key must not be left
        // behind for that.
        try sandbox.createVault(sealedUnder: VaultSessionSandbox.key(seed: 1))
        var storage = sandbox.storage
        storage.vaultFilePath = { throw VaultPathsError.applicationSupportDirectoryUnavailable }
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 1), origin: .unwrappedExisting))
        )
        let session = makeSession(keys, secrets: SecretHolderRegistry(), storage: storage)

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertEqual(session.lastError, .unlockFailed)
        XCTAssertEqual(keys.lastReleased?.bytes.isWiped, true)
    }

    @MainActor
    func testEachUnlockIsHandedAKeyOfItsOwnSoOverwritingOneDoesNotBreakTheNext() async throws {
        // Lock and unlock again: the second unlock must not be handed the
        // zeros the first one left.
        let (session, keys) = try await unlockedSession(secrets: SecretHolderRegistry())
        let first = try XCTUnwrap(keys.lastReleased)
        session.lock()

        let unlockedAgain = await session.unlock()

        XCTAssertTrue(unlockedAgain)
        XCTAssertEqual(session.entries.count, 1)
        let second = try XCTUnwrap(keys.lastReleased)
        XCTAssertFalse(first.bytes === second.bytes)
        XCTAssertTrue(second.bytes.isWiped)
    }

    func testAReleasedKeyReadsAsZerosAfterItIsWiped() {
        let key = Data((0..<32).map { UInt8($0) &+ 1 })
        let released = ReleasedVaultKey(key: key, origin: .newlyGenerated)
        XCTAssertEqual(released.key, key)

        released.wipe()

        XCTAssertEqual(released.key, Data(count: 32))
        XCTAssertEqual(key.first, 1, "the Data it was made from is the caller's, and untouched")
    }
}
