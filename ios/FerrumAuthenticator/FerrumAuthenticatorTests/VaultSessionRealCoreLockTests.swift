//
//  VaultSessionRealCoreLockTests.swift
//  FerrumAuthenticatorTests
//
//  The core's explicit lock, end to end against the real core: a real
//  vault file in a temporary directory, the real `VaultHandle`, the real
//  Argon2id derivation. (The key store is stood in for, as everywhere a
//  session is unlocked in a test.) `VaultSessionCoreLockTests` pins the
//  same behaviour moment by moment with a stand-in handle; this file is
//  what shows that the real one behaves the way that stand-in assumes:
//
//  - after `VaultSession.lock()` the core's handle really is locked — a
//    reference kept from before answers `FfiVaultError.Locked` to every
//    call, which dropping the session's own reference could not have
//    brought about;
//  - every session call then ends quietly, and the vault file is the same
//    file, byte for byte;
//  - a backup being imported when the lock arrives merges nothing, writes
//    nothing and reports nothing — also when the vault has been unlocked
//    again by the time the import comes back;
//  - an encrypted export being made when the lock arrives returns no file.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultSessionRealCoreLockTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("VaultSessionRealCoreLockTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    private static let passphrase = "correct horse battery staple"
    private static let draftLink = "otpauth://totp/Example:late?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    /// Keeps a reference to every real handle the session opens.
    @MainActor
    private final class OpenedHandles {
        var all: [VaultHandle] = []
    }

    @MainActor
    private struct Fixture {
        let session: VaultSession
        let opened: OpenedHandles
        let reauth: ScriptedReauthenticationProvider
    }

    /// A session unlocked over a real vault file holding `accounts`
    /// accounts, sealed under a fixed key.
    @MainActor
    private func openFixture(accounts: Int, reauthAnswers: [Bool] = []) async throws -> Fixture {
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: accounts)
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
        )
        let opened = OpenedHandles()
        var storage = sandbox.storage
        storage.openVault = { path, vaultKey in
            let handle = try VaultHandle(path: path, vaultKey: vaultKey)
            opened.all.append(handle)
            return handle
        }
        let reauth = ScriptedReauthenticationProvider(answers: reauthAnswers)
        let session = VaultSession(
            keyStore: keys, reauthProvider: reauth, storage: storage, secrets: SecretHolderRegistry()
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        XCTAssertEqual(session.entries.count, accounts)
        return Fixture(session: session, opened: opened, reauth: reauth)
    }

    private func vaultFileBytes() throws -> Data {
        try Data(contentsOf: try sandbox.vaultFileURL())
    }

    /// A real `.ferrumvault` backup holding `accounts` accounts, made by
    /// the core from a vault of its own.
    private func makeBackup(accounts: Int) throws -> Data {
        let source = VaultSessionSandbox("VaultSessionRealCoreLockTests.source")
        let handle = try VaultHandle(path: try source.vaultFileURL().path, vaultKey: VaultSessionSandbox.key(seed: 7))
        for index in 0..<accounts {
            let draft = try validateManualEntry(
                otpType: .totp, issuer: "Imported \(index)", account: "imported\(index)@example.com",
                secretBase32: "GEZDGNBVGY3TQOJQ", algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
            )
            _ = try handle.addEntry(draft: draft)
        }
        return try handle.exportToPassphrase(passphrase: Self.passphrase)
    }

    private func assertLocked(
        _ what: String, file: StaticString = #filePath, line: UInt = #line, _ call: () throws -> Void
    ) {
        XCTAssertThrowsError(try call(), what, file: file, line: line) { error in
            guard case .Locked = error as? FfiVaultError else {
                return XCTFail("\(what): expected FfiVaultError.Locked, got \(error)", file: file, line: line)
            }
            XCTAssertNil(
                VaultFailureMessage.message(for: error, otherwise: "GENERIC FAILURE"),
                "\(what): shown as nothing", file: file, line: line
            )
        }
    }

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

    // MARK: The session's lock is the core's lock

    @MainActor
    func testAfterTheSessionLocksTheRealHandleAnswersLockedToEverythingAndTheFileIsUntouched() async throws {
        let fixture = try await openFixture(accounts: 3)
        let handle = try XCTUnwrap(fixture.opened.all.first)
        let entryID = fixture.session.entries[0].id
        let draft = try parseOtpauth(uri: Self.draftLink)
        let backup = try makeBackup(accounts: 1)
        let before = try vaultFileBytes()
        let identityBefore = VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory)
        // The control: the handle works while the vault is open.
        XCTAssertEqual(try handle.listEntries().count, 3)

        fixture.session.lock()

        // This test still holds the handle, so nothing was dropped: what
        // answers `Locked` below is a handle that was explicitly locked.
        assertLocked("listEntries") { _ = try handle.listEntries() }
        assertLocked("addEntry") { _ = try handle.addEntry(draft: draft) }
        assertLocked("currentCode") { _ = try handle.currentCode(entryId: entryID) }
        assertLocked("nextCode") { _ = try handle.nextCode(entryId: entryID) }
        assertLocked("generateHotpCode") { _ = try handle.generateHotpCode(entryId: entryID) }
        assertLocked("updateEntry") { _ = try handle.updateEntry(id: entryID, issuer: nil, account: "a", note: nil) }
        assertLocked("setFavorite") { _ = try handle.setFavorite(id: entryID, favorite: true) }
        assertLocked("reorder") { try handle.reorder(orderedIds: [entryID]) }
        assertLocked("deleteEntry") { try handle.deleteEntry(id: entryID) }
        assertLocked("entryOtpauthUri") { _ = try handle.entryOtpauthUri(id: entryID) }
        assertLocked("findDuplicate") { _ = try handle.findDuplicate(draft: draft) }
        assertLocked("hasChangedSince") { _ = try handle.hasChangedSince(unixTime: 0) }
        assertLocked("exportOtpauthList") { _ = try handle.exportOtpauthList() }
        assertLocked("exportCxf") { _ = try handle.exportCxf() }
        assertLocked("exportToPassphrase") { _ = try handle.exportToPassphrase(passphrase: Self.passphrase) }
        assertLocked("importFerrumvault") {
            _ = try handle.importFerrumvault(bytes: backup, passphrase: Self.passphrase)
        }
        assertLocked("importPlainOtpauthList") { _ = try handle.importPlainOtpauthList(text: Self.draftLink) }
        assertLocked("importEnte") { _ = try handle.importEnte(text: Self.draftLink) }
        assertLocked("importGoogleMigration") {
            _ = try handle.importGoogleMigration(migrationUri: "otpauth-migration://offline?data=")
        }
        assertLocked("importCxf") { _ = try handle.importCxf(text: "{}") }
        assertLocked("importAegis") { _ = try handle.importAegis(text: "{}") }
        assertLocked("importTwofas") { _ = try handle.importTwofas(text: "{}") }
        assertLocked("importProton") { _ = try handle.importProton(text: "{}") }
        // Locking it again does nothing, and does not fail.
        handle.lock()

        XCTAssertEqual(try vaultFileBytes(), before, "not one byte of the vault file changed")
        XCTAssertEqual(
            VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory), identityBefore,
            "and it is the same file: nothing rewrote it, even identically"
        )
    }

    @MainActor
    func testAfterALockEverySessionCallEndsQuietlyAndTheFileIsUntouched() async throws {
        let fixture = try await openFixture(accounts: 3, reauthAnswers: [true, true, true])
        let session = fixture.session
        let entryID = session.entries[0].id
        let draft = try parseOtpauth(uri: Self.draftLink)
        let backup = try makeBackup(accounts: 1)
        let before = try vaultFileBytes()
        let identityBefore = VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory)

        session.lock()

        await assertEndsQuietly("addEntry") { _ = try session.addEntry(draft: draft) }
        await assertEndsQuietly("currentCode") { _ = try session.currentCode(entryId: entryID) }
        await assertEndsQuietly("generateHotpCode") { _ = try session.generateHotpCode(entryId: entryID) }
        await assertEndsQuietly("updateEntry") {
            _ = try session.updateEntry(id: entryID, issuer: nil, account: "a", note: nil)
        }
        await assertEndsQuietly("setFavorite") { _ = try session.setFavorite(id: entryID, favorite: true) }
        await assertEndsQuietly("reorder") { try session.reorder(orderedIds: [entryID]) }
        await assertEndsQuietly("deleteEntry") { try session.deleteEntry(id: entryID) }
        await assertEndsQuietly("entryOtpauthUri") { _ = try session.entryOtpauthUri(id: entryID) }
        await assertEndsQuietly("importFerrumvault") {
            _ = try await session.importFerrumvault(bytes: backup, passphrase: Self.passphrase)
        }
        await assertEndsQuietly("importPlainOtpauthList") {
            _ = try session.importPlainOtpauthList(text: Self.draftLink)
        }
        await assertEndsQuietly("importEnte") { _ = try session.importEnte(text: Self.draftLink) }
        await assertEndsQuietly("importGoogleMigration") {
            _ = try session.importGoogleMigration(migrationUri: "otpauth-migration://offline?data=")
        }
        await assertEndsQuietly("importCxf") { _ = try session.importCxf(text: "{}") }
        await assertEndsQuietly("importAegis") { _ = try session.importAegis(text: "{}") }
        await assertEndsQuietly("importTwofas") { _ = try session.importTwofas(text: "{}") }
        await assertEndsQuietly("importProton") { _ = try session.importProton(text: "{}") }
        await assertEndsQuietly("exportToPassphrase") {
            _ = try await session.exportToPassphrase(passphrase: Self.passphrase)
        }
        await assertEndsQuietly("exportOtpauthList") { _ = try await session.exportOtpauthList() }
        await assertEndsQuietly("exportCxf") { _ = try await session.exportCxf() }
        XCTAssertThrowsError(try session.findDuplicate(draft: draft)) { XCTAssertEqual($0 as? VaultSessionError, .notUnlocked) }
        XCTAssertFalse(session.hasChangedSince(unixTime: 0))
        session.refreshEntries()

        XCTAssertTrue(session.entries.isEmpty)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertNil(session.lastError, "none of it is reported as an error either")
        XCTAssertEqual(fixture.reauth.requestCount, 0, "and no export raised a prompt over a locked vault")
        XCTAssertEqual(try vaultFileBytes(), before, "not one byte of the vault file changed")
        XCTAssertEqual(VaultPaths.vaultFileIdentity(applicationSupportDirectory: sandbox.directory), identityBefore)
    }

    @MainActor
    func testTheVaultOpensAgainAfterALockWithEverythingInIt() async throws {
        let fixture = try await openFixture(accounts: 3)
        let ids = Set(fixture.session.entries.map(\.id))

        fixture.session.lock()
        let unlocked = await fixture.session.unlock()

        XCTAssertTrue(unlocked)
        XCTAssertEqual(Set(fixture.session.entries.map(\.id)), ids)
        XCTAssertEqual(fixture.opened.all.count, 2, "through a new handle; the locked one stays locked")
        assertLocked("the first handle") { _ = try fixture.opened.all[0].listEntries() }
    }

    // MARK: A backup being imported when the lock arrives

    @MainActor
    func testABackupImportedWithNoLockInTheWayIsMergedAndReported() async throws {
        // The control for the three tests below.
        let fixture = try await openFixture(accounts: 1)
        let backup = try makeBackup(accounts: 2)

        let result = try await fixture.session.importFerrumvault(bytes: backup, passphrase: Self.passphrase)

        XCTAssertEqual(try result.outcome.report().added, 2)
        XCTAssertEqual(fixture.session.entries.count, 3)
    }

    @MainActor
    func testLockingWhileABackupIsBeingImportedMergesNothingWritesNothingAndReportsNothing() async throws {
        let fixture = try await openFixture(accounts: 1)
        let session = fixture.session
        let backup = try makeBackup(accounts: 2)
        let before = try vaultFileBytes()

        let importing = Task { @MainActor in
            try await session.importFerrumvault(bytes: backup, passphrase: Self.passphrase)
        }
        // Long enough for the call to have reached the core; far shorter
        // than deriving a key from a passphrase takes. (Had the import
        // finished first, the file below would have changed and this test
        // would say so, not pass by accident.)
        try await Task.sleep(nanoseconds: 30_000_000)
        session.lock()

        await assertEndsQuietly("the import") { _ = try await importing.value }
        XCTAssertEqual(try vaultFileBytes(), before, "nothing was merged and nothing was written")
        XCTAssertTrue(session.entries.isEmpty)

        // And nothing turns up later: the vault opens as it was.
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertEqual(session.entries.count, 1)
    }

    @MainActor
    func testABackupsReportIsNotDeliveredIntoALaterOpeningOfTheVault() async throws {
        let fixture = try await openFixture(accounts: 1)
        let session = fixture.session
        let backup = try makeBackup(accounts: 2)
        let before = try vaultFileBytes()

        let importing = Task { @MainActor in
            try await session.importFerrumvault(bytes: backup, passphrase: Self.passphrase)
        }
        try await Task.sleep(nanoseconds: 30_000_000)
        // Locked, and open again, before the import has come back.
        session.lock()
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)

        await assertEndsQuietly("the import") { _ = try await importing.value }
        XCTAssertTrue(session.isUnlocked, "a vault is open —")
        XCTAssertEqual(session.entries.count, 1, "— and it holds what it held: the import was the earlier opening's")
        XCTAssertEqual(try vaultFileBytes(), before)
    }

    @MainActor
    func testAWrongPassphraseIsStillSaidInItsOwnWordsWhenNothingLocked() async throws {
        // The discard must not swallow what the user needs to be told.
        let fixture = try await openFixture(accounts: 1)
        let backup = try makeBackup(accounts: 2)

        do {
            _ = try await fixture.session.importFerrumvault(bytes: backup, passphrase: "not the passphrase at all")
            XCTFail("expected the wrong passphrase to be refused")
        } catch {
            guard case .WrongPassphrase = error as? FfiVaultError else {
                return XCTFail("expected FfiVaultError.WrongPassphrase, got \(error)")
            }
            XCTAssertEqual(ImportFailureMessage.message(for: error), VaultFileErrorMessage.message(for: .WrongPassphrase))
        }
        XCTAssertEqual(fixture.session.entries.count, 1)
    }

    // MARK: An encrypted export being made when the lock arrives

    @MainActor
    func testLockingWhileAnEncryptedExportIsBeingMadeReturnsNoFile() async throws {
        let fixture = try await openFixture(accounts: 2, reauthAnswers: [true])
        let session = fixture.session
        let before = try vaultFileBytes()

        let exporting = Task { @MainActor in
            try await session.exportToPassphrase(passphrase: Self.passphrase)
        }
        // Past the (stood-in) prompt and into the key derivation.
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(fixture.reauth.requestCount, 1, "test set-up: the prompt has been answered")
        session.lock()

        await assertEndsQuietly("the export") { _ = try await exporting.value }
        XCTAssertEqual(try vaultFileBytes(), before)
    }

    @MainActor
    func testAnEncryptedExportWithNoLockInTheWayStillOpensWithItsPassphrase() async throws {
        // The control: moving the export off the main actor changed
        // nothing about what it produces.
        let fixture = try await openFixture(accounts: 2, reauthAnswers: [true])

        let file = try await fixture.session.exportToPassphrase(passphrase: Self.passphrase)

        let destination = VaultSessionSandbox("VaultSessionRealCoreLockTests.destination")
        let handle = try VaultHandle(
            path: try destination.vaultFileURL().path, vaultKey: VaultSessionSandbox.key(seed: 9)
        )
        let report = try handle.importFerrumvault(bytes: file, passphrase: Self.passphrase).outcome.report()
        XCTAssertEqual(report.added, 2)
    }
}
