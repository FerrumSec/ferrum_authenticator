//
//  VaultSessionCoreLockTests.swift
//  FerrumAuthenticatorTests
//
//  The core's explicit lock (core c4fd747), through the real `VaultSession`
//  with the core's handle stood in for (`FakeVaultHandle`), so that every
//  case happens at an exact moment instead of by luck:
//
//  - `lock()` calls the core's `lock()` on the handle it is about to let
//    go, once, before anything is told the vault locked;
//  - **a late result is discarded** — an import's report, an export, a
//    link for a QR code, a delete confirmed under a prompt — when the
//    vault locked while the call was suspended, *and* when it locked and
//    was opened again: one opening of the vault is not the next
//    (`VaultOpening`, `VaultSession.requireStill`);
//  - the core's own `Locked` leaves the session as `.notUnlocked` from
//    every call, and every screen shows that as nothing;
//  - an open vault locks at once when the device has no passcode any more.
//
//  The same things against the real core — the real `Locked`, the real
//  key derivation, the vault file compared byte for byte — are in
//  `VaultSessionRealCoreLockTests`.
//

import Combine
import XCTest
@testable import FerrumAuthenticator

final class VaultSessionCoreLockTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("VaultSessionCoreLockTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    /// Hands the session a new `FakeVaultHandle` for each unlock and keeps
    /// them, in order.
    @MainActor
    private final class Handles {
        private(set) var opened: [FakeVaultHandle] = []
        var openingFails: Error?

        func open() throws -> FakeVaultHandle {
            if let openingFails { throw openingFails }
            let handle = FakeVaultHandle(label: "handle \(opened.count + 1)")
            opened.append(handle)
            return handle
        }
    }

    @MainActor
    private struct Fixture {
        let session: VaultSession
        let handles: Handles
        let keys: FakeVaultKeyProvider
        let secrets: SecretHolderRegistry
    }

    @MainActor
    private func makeFixture(
        reauth: ReauthenticationProvider = ScriptedReauthenticationProvider(answers: []),
        whileUnlocking: (@MainActor @Sendable () -> Void)? = nil
    ) -> Fixture {
        let handles = Handles()
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 1), origin: .unwrappedExisting)),
            whileUnlocking: whileUnlocking
        )
        var storage = sandbox.storage
        storage.openVault = { _, _ in try handles.open() }
        let secrets = SecretHolderRegistry()
        let session = VaultSession(keyStore: keys, reauthProvider: reauth, storage: storage, secrets: secrets)
        return Fixture(session: session, handles: handles, keys: keys, secrets: secrets)
    }

    @MainActor
    private func openFixture(
        reauth: ReauthenticationProvider = ScriptedReauthenticationProvider(answers: [])
    ) async -> Fixture {
        let fixture = makeFixture(reauth: reauth)
        let unlocked = await fixture.session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        return fixture
    }

    private static let draftLink = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    /// Asserts that `body` ended the way a call on a vault that is no
    /// longer open must: `.notUnlocked`, which no screen shows as anything.
    @MainActor
    private func assertEndsQuietly(
        _ what: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("\(what): expected the call to end in .notUnlocked", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked, what, file: file, line: line)
            XCTAssertNil(
                VaultFailureMessage.message(for: error, otherwise: "GENERIC FAILURE"),
                "\(what): a locked vault is shown as nothing", file: file, line: line
            )
        }
    }

    // MARK: A. lock() is the core's lock

    @MainActor
    func testLockLocksTheCoresHandleOnceBeforeLettingItGo() async {
        let fixture = await openFixture()
        let handle = fixture.handles.opened[0]
        XCTAssertFalse(handle.isLocked)
        XCTAssertNotNil(fixture.session.opening)

        fixture.session.lock()

        XCTAssertEqual(handle.lockCallCount, 1)
        XCTAssertEqual(handle.calls.last, "lock", "and nothing is asked of it afterwards")
        XCTAssertNil(fixture.session.opening)
        XCTAssertFalse(fixture.session.isUnlocked)
        XCTAssertTrue(fixture.session.entries.isEmpty)
    }

    @MainActor
    func testTheCoreIsLockedAndTheShellsSecretsAreGoneBeforeAnythingIsToldTheVaultLocked() async {
        let fixture = await openFixture()
        let handle = fixture.handles.opened[0]
        let held = SecretText(registry: fixture.secrets)
        held.text = "still here?"

        var seenWhenLockedWasPublished: [String] = []
        let observation = fixture.session.$isUnlocked.dropFirst().sink { isUnlocked in
            if !isUnlocked {
                seenWhenLockedWasPublished.append("core locked: \(handle.isLocked), held: '\(held.text)'")
            }
        }

        fixture.session.lock()

        XCTAssertEqual(seenWhenLockedWasPublished, ["core locked: true, held: ''"])
        observation.cancel()
    }

    @MainActor
    func testLockingAnAlreadyLockedSessionAsksNothingMoreOfTheCore() async {
        let fixture = await openFixture()
        let handle = fixture.handles.opened[0]

        fixture.session.lock()
        fixture.session.lock()
        fixture.session.lock()

        XCTAssertEqual(handle.lockCallCount, 1, "the handle was let go with the first lock")
    }

    @MainActor
    func testEachUnlockIsAnOpeningOfItsOwn() async {
        let fixture = makeFixture()
        XCTAssertNil(fixture.session.opening, "locked: no opening")

        await fixture.session.unlock()
        let first = fixture.session.opening
        fixture.session.lock()
        XCTAssertNil(fixture.session.opening)
        await fixture.session.unlock()
        let second = fixture.session.opening

        XCTAssertNotNil(first)
        XCTAssertNotNil(second)
        XCTAssertNotEqual(first, second, "the same vault, opened again, is another opening")
        XCTAssertEqual(fixture.handles.opened.count, 2, "and another handle: a locked one is never used again")
    }

    @MainActor
    func testUnlockingOverAnOpenVaultLocksTheHandleItReplaces() async {
        // Nothing in the app unlocks an open vault; if something did, the
        // opening it replaced would end the way every opening ends.
        let fixture = await openFixture()
        let first = fixture.session.opening

        await fixture.session.unlock()

        XCTAssertEqual(fixture.handles.opened.count, 2)
        XCTAssertEqual(fixture.handles.opened[0].lockCallCount, 1)
        XCTAssertFalse(fixture.handles.opened[1].isLocked)
        XCTAssertNotEqual(fixture.session.opening, first)
        XCTAssertThrowsError(try fixture.session.requireStill(first))
    }

    @MainActor
    func testAFailedUnlockLeavesNoOpening() async {
        let fixture = makeFixture()
        fixture.keys.unlockResult = .failure(VaultKeyStoreError.authenticationFailed(-2))

        let unlocked = await fixture.session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertNil(fixture.session.opening)
        XCTAssertTrue(fixture.handles.opened.isEmpty)
    }

    @MainActor
    func testTheCoreAnsweringLockedAsTheVaultIsOpenedIsReportedAsNothing() async {
        // Not "Ferrum couldn't open your vault", and not a generic failure:
        // the user is on the Lock screen and can simply try again.
        let fixture = makeFixture()
        fixture.handles.openingFails = FfiVaultError.Locked

        let unlocked = await fixture.session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertNil(fixture.session.lastError)
        XCTAssertFalse(fixture.session.isUnlocked)
        XCTAssertFalse(fixture.session.startOverOffered)
    }

    // MARK: B. An unlock that a lock overtook

    @MainActor
    func testAKeyThatArrivesAfterTheVaultWasLockedUnderItsPromptOpensNothing() async {
        // The unlock prompt is up; the user really leaves the app, which
        // locks; the authentication is then reported as having succeeded.
        // The vault must not come open behind the user's back.
        let during = DuringUnlock()
        let fixture = makeFixture(whileUnlocking: { during.run() })
        let session = fixture.session
        during.session = session
        during.body = { $0.lock() }

        let unlocked = await session.unlock()

        XCTAssertFalse(unlocked)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertNil(session.opening)
        XCTAssertTrue(fixture.handles.opened.isEmpty, "the vault file was never opened")
        XCTAssertNil(session.lastError, "nothing failed: nothing is said")
        XCTAssertFalse(session.startOverOffered)
        XCTAssertEqual(
            fixture.keys.lastReleased.map { [UInt8]($0.key) }, [UInt8](repeating: 0, count: 32),
            "and the key that arrived is overwritten like any other"
        )

        // The next attempt, with no lock in its way, opens it.
        during.body = { _ in }
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        XCTAssertEqual(fixture.handles.opened.count, 1)
    }

    @MainActor
    func testAnUnlockWithNoLockInItsWayIsNotMistakenForOne() async {
        // The control: earlier locks do not count against a later unlock.
        let fixture = makeFixture()
        fixture.session.lock()
        fixture.session.lock()

        let unlocked = await fixture.session.unlock()

        XCTAssertTrue(unlocked)
    }

    // MARK: B. The one check: is the vault still in the opening this began in?

    @MainActor
    func testRequireStillPassesOnlyForTheOpeningInProgress() async throws {
        let fixture = makeFixture()
        XCTAssertThrowsError(try fixture.session.requireStill(nil), "locked, and nothing was open when it began")

        await fixture.session.unlock()
        let first = fixture.session.opening
        XCTAssertNoThrow(try fixture.session.requireStill(first))
        XCTAssertThrowsError(try fixture.session.requireStill(nil), "began while locked; the vault has been opened since")

        fixture.session.lock()
        XCTAssertThrowsError(try fixture.session.requireStill(first)) { error in
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked)
        }

        await fixture.session.unlock()
        let second = fixture.session.opening
        XCTAssertTrue(fixture.session.isUnlocked, "a vault is open —")
        XCTAssertThrowsError(try fixture.session.requireStill(first), "— but not the opening this began in")
        XCTAssertNoThrow(try fixture.session.requireStill(second))
    }

    // MARK: B. A backup being imported (off the main actor)

    @MainActor
    func testAnImportWithNoLockInTheWayIsReportedAndTheListReRead() async throws {
        let fixture = await openFixture()
        let handle = fixture.handles.opened[0]

        let result = try await fixture.session.importFerrumvault(bytes: Data([1, 2, 3]), passphrase: "passphrase")

        XCTAssertEqual(try result.outcome.report(), handle.importReport)
        XCTAssertEqual(Array(handle.calls.suffix(2)), ["importFerrumvault", "listEntries"])
        XCTAssertEqual(fixture.session.entries, [handle.entry])
    }

    @MainActor
    func testTheMainActorIsFreeWhileABackupIsBeingImported() async throws {
        // What moving it off the main actor is for: codes go on being
        // generated — and a lock can happen — while a key is derived.
        let fixture = await openFixture()
        let handle = fixture.handles.opened[0]
        handle.holdsSlowCalls = true
        let session = fixture.session
        let importing = Task { @MainActor in
            try await session.importFerrumvault(bytes: Data(), passphrase: "passphrase")
        }
        await handle.waitUntilInsideSlowCall()

        XCTAssertEqual(try session.currentCode(entryId: "any").code, "123456")
        XCTAssertTrue(session.isUnlocked)

        handle.releaseSlowCalls()
        let result = try await importing.value
        XCTAssertEqual(try result.outcome.report(), handle.importReport)
    }

    @MainActor
    func testAnImportTheLockStoppedReportsNothing() async {
        // The core had not reached the vault: `Locked`, nothing merged.
        let fixture = await openFixture()
        let handle = fixture.handles.opened[0]
        handle.holdsSlowCalls = true
        handle.heldCallEnding = .stoppedByTheLock
        let session = fixture.session
        let importing = Task { @MainActor in
            try await session.importFerrumvault(bytes: Data(), passphrase: "passphrase")
        }
        await handle.waitUntilInsideSlowCall()

        session.lock()
        handle.releaseSlowCalls()

        await assertEndsQuietly("an import stopped by the lock") { _ = try await importing.value }
        XCTAssertFalse(session.isUnlocked)
        XCTAssertTrue(session.entries.isEmpty)
    }

    @MainActor
    func testAnImportThatFinishedAsTheLockArrivedDeliversItsReportToNobody() async {
        // The core was already saving: the merge stands, and its report
        // reaches the shell a moment after the lock. It is dropped.
        let fixture = await openFixture()
        let handle = fixture.handles.opened[0]
        handle.holdsSlowCalls = true
        handle.heldCallEnding = .finishedFirst
        let session = fixture.session
        let importing = Task { @MainActor in
            try await session.importFerrumvault(bytes: Data(), passphrase: "passphrase")
        }
        await handle.waitUntilInsideSlowCall()

        session.lock()
        let callsAtTheLock = handle.calls
        handle.releaseSlowCalls()

        await assertEndsQuietly("a report that arrived after the lock") { _ = try await importing.value }
        XCTAssertTrue(session.entries.isEmpty, "nothing is listed from a handle that is no longer the session's")
        XCTAssertEqual(handle.calls, callsAtTheLock, "and the stale handle is asked nothing more")
    }

    @MainActor
    func testAnImportsReportIsNotDeliveredIntoALaterOpeningOfTheVault() async {
        // Locked, and unlocked again, while the import was still running:
        // a vault is open when the report comes back — but not the opening
        // it was asked of.
        let fixture = await openFixture()
        let first = fixture.handles.opened[0]
        first.holdsSlowCalls = true
        first.heldCallEnding = .finishedFirst
        let session = fixture.session
        let importing = Task { @MainActor in
            try await session.importFerrumvault(bytes: Data(), passphrase: "passphrase")
        }
        await first.waitUntilInsideSlowCall()

        session.lock()
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        let second = fixture.handles.opened[1]
        let secondsCallsBefore = second.calls
        first.releaseSlowCalls()

        await assertEndsQuietly("a report from an opening that is over") { _ = try await importing.value }
        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.entries, [second.entry], "the list is the new opening's own")
        XCTAssertEqual(second.calls, secondsCallsBefore, "the new handle was asked nothing on the old call's behalf")
        XCTAssertFalse(second.calls.contains("importFerrumvault"))
    }

    // MARK: B. An encrypted export (a prompt, then off the main actor)

    @MainActor
    func testAnExportWithNoLockInTheWayReturnsTheFile() async throws {
        let fixture = await openFixture(reauth: ScriptedReauthenticationProvider(answers: [true]))

        let file = try await fixture.session.exportToPassphrase(passphrase: "correct horse battery staple")

        XCTAssertEqual(file, fixture.handles.opened[0].exportedFile)
    }

    @MainActor
    func testAnExportStillDerivingItsKeyWhenTheVaultLocksReturnsNoFile() async {
        for ending in [FakeVaultHandle.HeldCallEnding.stoppedByTheLock, .finishedFirst] {
            let fixture = await openFixture(reauth: ScriptedReauthenticationProvider(answers: [true]))
            let handle = fixture.handles.opened[0]
            handle.holdsSlowCalls = true
            handle.heldCallEnding = ending
            let session = fixture.session
            let exporting = Task { @MainActor in
                try await session.exportToPassphrase(passphrase: "correct horse battery staple")
            }
            await handle.waitUntilInsideSlowCall()

            session.lock()
            handle.releaseSlowCalls()

            await assertEndsQuietly("an export, \(ending)") { _ = try await exporting.value }
        }
    }

    @MainActor
    func testAnExportIsNotDeliveredIntoALaterOpeningOfTheVault() async {
        let fixture = await openFixture(reauth: ScriptedReauthenticationProvider(answers: [true]))
        let first = fixture.handles.opened[0]
        first.holdsSlowCalls = true
        first.heldCallEnding = .finishedFirst
        let session = fixture.session
        let exporting = Task { @MainActor in
            try await session.exportToPassphrase(passphrase: "correct horse battery staple")
        }
        await first.waitUntilInsideSlowCall()

        session.lock()
        await session.unlock()
        first.releaseSlowCalls()

        await assertEndsQuietly("an export from an opening that is over") { _ = try await exporting.value }
        XCTAssertFalse(fixture.handles.opened[1].calls.contains("exportToPassphrase"))
    }

    // MARK: B. What comes back from under a Face ID prompt

    /// A session whose re-authentication prompt runs `whilePromptIsUp`
    /// (given the session) and then succeeds or fails as told.
    @MainActor
    private func openFixture(
        promptSucceeds: Bool,
        whilePromptIsUp: @escaping @MainActor @Sendable (VaultSession) async -> Void
    ) async -> Fixture {
        let box = SessionBox()
        let fixture = await openFixture(
            reauth: InterposingReauthentication(succeeds: promptSucceeds) {
                if let session = box.session {
                    await whilePromptIsUp(session)
                }
            }
        )
        box.session = fixture.session
        return fixture
    }

    @MainActor
    private final class SessionBox {
        var session: VaultSession?
    }

    @MainActor
    func testAnExportAskedForBeforeALockIsNeverMade() async {
        // The prompt is up, the user leaves, the vault locks — and the
        // authentication is then reported as having succeeded.
        let exports: [(String, (VaultSession) async throws -> Void)] = [
            ("exportOtpauthList", { _ = try await $0.exportOtpauthList() }),
            ("exportCxf", { _ = try await $0.exportCxf() }),
            ("exportToPassphrase", { _ = try await $0.exportToPassphrase(passphrase: "correct horse battery staple") }),
        ]
        for (name, export) in exports {
            let fixture = await openFixture(promptSucceeds: true) { $0.lock() }
            let handle = fixture.handles.opened[0]

            await assertEndsQuietly(name) { try await export(fixture.session) }

            XCTAssertFalse(handle.calls.contains(name), "\(name): the core was never asked for it")
        }
    }

    @MainActor
    func testAPlainTextExportAskedForInOneOpeningIsNotMadeInTheNext() async {
        let fixture = await openFixture(promptSucceeds: true) { session in
            session.lock()
            await session.unlock()
        }

        await assertEndsQuietly("the list") { _ = try await fixture.session.exportOtpauthList() }

        XCTAssertTrue(fixture.session.isUnlocked, "a vault is open again —")
        for handle in fixture.handles.opened {
            XCTAssertFalse(handle.calls.contains("exportOtpauthList"), "— and neither handle was asked for the list")
        }
    }

    @MainActor
    func testALinkForAQrCodeAskedForBeforeALockIsNeverReadOrHeld() async {
        // What `EntryDetailView.showQrTapped` does, step for step.
        let fixture = await openFixture(promptSucceeds: true) { $0.lock() }
        let session = fixture.session
        let handle = fixture.handles.opened[0]
        let qrLink = SecretValue<String>(registry: fixture.secrets)
        var message: String? = "untouched"

        let opening = session.opening
        do {
            let uri = try await session.withFreshAuthentication(reason: "Confirm it's you") {
                try session.entryOtpauthUri(id: "any")
            }
            try session.requireStill(opening)
            qrLink.hold(uri)
        } catch {
            message = VaultFailureMessage.message(
                for: error,
                notAuthenticated: VaultFailureMessage.qrCodeNotAuthenticated,
                otherwise: VaultFailureMessage.couldNotShowQrCode
            )
        }

        XCTAssertNil(qrLink.value, "the holder the lock emptied stays empty")
        XCTAssertNil(message, "and nothing is said")
        XCTAssertFalse(handle.calls.contains("entryOtpauthUri"), "the link was never read")
    }

    @MainActor
    func testALinkForAQrCodeAskedForInOneOpeningIsNotShownInTheNext() async {
        let fixture = await openFixture(promptSucceeds: true) { session in
            session.lock()
            await session.unlock()
        }
        let session = fixture.session
        let qrLink = SecretValue<String>(registry: fixture.secrets)

        let opening = session.opening
        do {
            let uri = try await session.withFreshAuthentication(reason: "Confirm it's you") {
                try session.entryOtpauthUri(id: "any")
            }
            try session.requireStill(opening)
            qrLink.hold(uri)
        } catch {
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked)
        }

        XCTAssertNil(qrLink.value)
        for handle in fixture.handles.opened {
            XCTAssertFalse(handle.calls.contains("entryOtpauthUri"))
        }
    }

    @MainActor
    func testADeleteConfirmedInOneOpeningIsNotCarriedOutInTheNext() async {
        let fixture = await openFixture(promptSucceeds: true) { session in
            session.lock()
            await session.unlock()
        }
        let session = fixture.session

        await assertEndsQuietly("the delete") {
            try await session.withFreshAuthentication(reason: "Confirm it's you to delete this account") {
                try session.deleteEntry(id: "any")
            }
        }

        XCTAssertTrue(session.isUnlocked)
        for handle in fixture.handles.opened {
            XCTAssertFalse(handle.calls.contains("deleteEntry"))
        }
    }

    @MainActor
    func testAPromptThatFailsBecauseTheVaultLockedIsLockedNotAFailedAuthentication() async {
        // Leaving the app cancels the prompt *and* locks. What the user
        // comes back to is the Lock screen, not "couldn't confirm it's you".
        let fixture = await openFixture(promptSucceeds: false) { $0.lock() }

        await assertEndsQuietly("a prompt cancelled by leaving") {
            try await fixture.session.withFreshAuthentication(reason: "Confirm it's you") {}
        }
    }

    @MainActor
    func testAFailedAuthenticationIsOneFixedErrorAndNeverTheSystemsOwn() async {
        let fixture = await openFixture(promptSucceeds: false) { _ in }

        do {
            try await fixture.session.withFreshAuthentication(reason: "Confirm it's you") {
                XCTFail("the action must not run")
            }
            XCTFail("expected the failure to be thrown")
        } catch {
            XCTAssertEqual(error as? VaultSessionError, .authenticationFailed)
            let shown = VaultFailureMessage.message(
                for: error,
                notAuthenticated: VaultFailureMessage.deleteNotAuthenticated,
                otherwise: VaultFailureMessage.couldNotDeleteAccount
            )
            XCTAssertEqual(shown, VaultFailureMessage.deleteNotAuthenticated)
            XCTAssertEqual(shown?.contains("RAW_LOCALAUTHENTICATION_TEXT"), false)
        }
        XCTAssertTrue(fixture.session.isUnlocked, "a cancelled prompt alone locks nothing")
    }

    @MainActor
    func testAChangeDeferredToTheNextTurnIsNotMadeInALaterOpening() async {
        // What Entry detail's Favourite toggle does: the opening is read
        // at the tap, the change is made a turn later.
        let fixture = await openFixture()
        let session = fixture.session
        let openingAtTheTap = session.opening

        session.lock()
        await session.unlock()

        XCTAssertThrowsError(try {
            try session.requireStill(openingAtTheTap)
            try session.setFavorite(id: "any", favorite: true)
        }())
        for handle in fixture.handles.opened {
            XCTAssertFalse(handle.calls.contains("setFavorite"))
        }
    }

    // MARK: C. Locked, from every call

    /// Every throwing call a screen makes on the session, by name.
    @MainActor
    private func everyThrowingCall(on session: VaultSession) throws -> [(String, () async throws -> Void)] {
        let draft = try parseOtpauth(uri: Self.draftLink)
        return [
            ("addEntry", { _ = try session.addEntry(draft: draft) }),
            ("currentCode", { _ = try session.currentCode(entryId: "any") }),
            ("generateHotpCode", { _ = try session.generateHotpCode(entryId: "any") }),
            ("updateEntry", { _ = try session.updateEntry(id: "any", issuer: nil, account: "a", note: nil) }),
            ("setFavorite", { _ = try session.setFavorite(id: "any", favorite: true) }),
            ("reorder", { try session.reorder(orderedIds: ["any"]) }),
            ("deleteEntry", { try session.deleteEntry(id: "any") }),
            ("entryOtpauthUri", { _ = try session.entryOtpauthUri(id: "any") }),
            ("importGoogleMigration", { _ = try session.importGoogleMigration(migrationUri: "otpauth-migration://offline?data=") }),
            ("importPlainOtpauthList", { _ = try session.importPlainOtpauthList(text: Self.draftLink) }),
            ("importCxf", { _ = try session.importCxf(text: "{}") }),
            ("importAegis", { _ = try session.importAegis(text: "{}") }),
            ("importTwofas", { _ = try session.importTwofas(text: "{}") }),
            ("importEnte", { _ = try session.importEnte(text: Self.draftLink) }),
            ("importProton", { _ = try session.importProton(text: "{}") }),
            ("importFerrumvault", { _ = try await session.importFerrumvault(bytes: Data(), passphrase: "p") }),
            ("resolveImport", { _ = try await session.resolveImport(importId: 1, choices: [.keepPhone]) }),
            ("exportToPassphrase", { _ = try await session.exportToPassphrase(passphrase: "correct horse battery staple") }),
            ("exportOtpauthList", { _ = try await session.exportOtpauthList() }),
            ("exportCxf", { _ = try await session.exportCxf() }),
        ]
    }

    @MainActor
    func testTheCoresLockedLeavesEverySessionCallAsNotUnlocked() async throws {
        // The core answering `Locked` on a handle the session still holds
        // — which nothing in the shell brings about. Whatever does, one
        // day: every call ends as "the vault is not open", and none as an
        // error a screen would put into words.
        let fixture = await openFixture(reauth: ScriptedReauthenticationProvider(answers: [true, true, true]))
        let session = fixture.session
        fixture.handles.opened[0].answersLockedAnyway = true

        for (name, call) in try everyThrowingCall(on: session) {
            await assertEndsQuietly(name) { try await call() }
        }

        let draft = try parseOtpauth(uri: Self.draftLink)
        // A locked vault cannot say — which is not "no duplicate", and not
        // "no account is in the way": both say that they were not answered.
        XCTAssertThrowsError(try session.findDuplicate(draft: draft)) { XCTAssertEqual($0 as? VaultSessionError, .notUnlocked) }
        XCTAssertFalse(session.hasChangedSince(unixTime: 0), "a locked vault cannot say; no banner")
        session.cancelImport(importId: 1)
        XCTAssertThrowsError(try session.entriesBlockingExport()) { XCTAssertEqual($0 as? VaultSessionError, .notUnlocked) }
        session.refreshEntries()
        XCTAssertTrue(session.entries.isEmpty, "a locked vault has no list")
    }

    @MainActor
    func testAfterALockNothingIsAskedOfTheHandleAndEveryCallEndsQuietly() async throws {
        let reauth = ScriptedReauthenticationProvider(answers: [true, true, true])
        let fixture = await openFixture(reauth: reauth)
        let session = fixture.session
        let handle = fixture.handles.opened[0]

        session.lock()
        let callsAtTheLock = handle.calls

        for (name, call) in try everyThrowingCall(on: session) {
            await assertEndsQuietly(name) { try await call() }
        }
        XCTAssertThrowsError(try session.findDuplicate(draft: try parseOtpauth(uri: Self.draftLink))) { XCTAssertEqual($0 as? VaultSessionError, .notUnlocked) }
        XCTAssertFalse(session.hasChangedSince(unixTime: 0))
        session.cancelImport(importId: 1)
        XCTAssertThrowsError(try session.entriesBlockingExport()) { XCTAssertEqual($0 as? VaultSessionError, .notUnlocked) }
        session.refreshEntries()

        XCTAssertEqual(handle.calls, callsAtTheLock, "the session let the handle go; it calls nothing on it")
        XCTAssertEqual(reauth.requestCount, 0, "and no export asks for Face ID over a locked vault")
        XCTAssertTrue(session.entries.isEmpty)
    }

    @MainActor
    func testReadingTheBannerOrTheListPublishesNothingWhenTheCoreSaysLocked() async throws {
        // `hasChangedSince` and `currentCode` are called while a view is
        // being drawn; they must not change what the session publishes.
        let fixture = await openFixture()
        let session = fixture.session
        fixture.handles.opened[0].answersLockedAnyway = true
        var changes = 0
        let observation = session.objectWillChange.sink { changes += 1 }

        _ = session.hasChangedSince(unixTime: 0)
        _ = try? session.currentCode(entryId: "any")
        _ = try? session.findDuplicate(draft: try parseOtpauth(uri: Self.draftLink))

        XCTAssertEqual(changes, 0)
        observation.cancel()
    }

    // MARK: F. An open vault and a device that has no passcode any more

    @MainActor
    func testAnOpenVaultLocksAtOnceWhenTheDeviceHasNoPasscodeAnyMore() async {
        // On a timed auto-lock: the user switches the passcode off in
        // Settings and is back inside the delay. `assessDevice()` is what
        // every return to the app calls (`AppLockCoordinator`).
        let fixture = await openFixture()
        let session = fixture.session
        let handle = fixture.handles.opened[0]
        let held = SecretText(registry: fixture.secrets)
        held.text = "correct horse battery staple"

        fixture.keys.devicePasscode = .notSet
        let assessment = session.assessDevice()

        XCTAssertEqual(assessment, .noDevicePasscode)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertNil(session.opening)
        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertEqual(handle.lockCallCount, 1, "through lock(): the core's handle is locked")
        XCTAssertEqual(held.text, "", "through lock(): what the shell held is wiped")
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet, "and the Lock screen says a passcode is needed")
        XCTAssertEqual(session.deviceAssessment, .noDevicePasscode)
    }

    @MainActor
    func testAnOpenVaultOnADeviceThatStillHasItsPasscodeIsLeftAlone() async {
        let fixture = await openFixture()
        let session = fixture.session
        let handle = fixture.handles.opened[0]
        var changes = 0
        let observation = session.objectWillChange.sink { changes += 1 }

        // Whatever else the Keychain would say now, an open vault is open.
        fixture.keys.presence = .none
        for _ in 1...3 {
            XCTAssertEqual(session.assessDevice(), .openable)
        }

        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(handle.lockCallCount, 0)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(changes, 0, "and coming back to the app publishes nothing")
        observation.cancel()
    }

    @MainActor
    func testOnceThePasscodeIsBackTheVaultCanBeUnlockedAgain() async {
        let fixture = await openFixture()
        let session = fixture.session
        fixture.keys.devicePasscode = .notSet
        session.assessDevice()
        XCTAssertFalse(session.isUnlocked)
        let refused = await session.unlock()
        XCTAssertFalse(refused, "no passcode: nothing is asked of the key store")

        fixture.keys.devicePasscode = .set
        XCTAssertEqual(session.assessDevice(), .openable)
        XCTAssertNil(session.lastError)
        let unlocked = await session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertEqual(fixture.handles.opened.count, 2, "a new handle: the locked one is never used again")
    }

    @MainActor
    func testAResultFromBeforeThePasscodeWentIsNotDeliveredEither() async {
        // The same discard, whatever it was that locked the vault.
        let fixture = await openFixture()
        let session = fixture.session
        let handle = fixture.handles.opened[0]
        handle.holdsSlowCalls = true
        handle.heldCallEnding = .finishedFirst
        let importing = Task { @MainActor in
            try await session.importFerrumvault(bytes: Data(), passphrase: "passphrase")
        }
        await handle.waitUntilInsideSlowCall()

        fixture.keys.devicePasscode = .notSet
        session.assessDevice()
        handle.releaseSlowCalls()

        await assertEndsQuietly("an import that outlived the passcode") { _ = try await importing.value }
        XCTAssertEqual(session.lastError, .devicePasscodeNotSet)
    }
}
