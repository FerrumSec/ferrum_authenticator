//
//  ImportChangeRecordTests.swift
//  FerrumAuthenticatorTests
//
//  The backup reminder remembers an import (owner's decision, 2026-12-13:
//  "the apps remember the import"). The session records "an import changed
//  the vault at T"; the reminder speaks when the core's `hasChangedSince`
//  says so or that record is later than the last export
//  (`BackupReminder.changedSinceLastExport`, tested in
//  `BackupReminderTests`).
//
//  Held here, through the real `VaultSession`: what is recorded and when.
//  With the real core — an import that adds or updates is recorded; one
//  that only skips, one that asks, one that is answered with "This
//  iPhone" throughout and one the core refuses are not. With a stand-in
//  handle, for the moments the real core cannot be stopped at — a backup's
//  import that lands as the vault locks is in the vault, its answer is
//  dropped, and it is recorded all the same; an import or an answer the
//  core *breaks off* is recorded as one that may have changed the vault
//  (a reminder that was not needed is the safe mistake), while an answer
//  it refuses and a cancel it breaks off record nothing. And an erase
//  forgets the record.
//

import Security
import XCTest
@testable import FerrumAuthenticator

final class ImportChangeRecordTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!
    private static let secret = "JBSWY3DPEHPK3PXP"

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("ImportChangeRecordTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    @MainActor
    private func openSession() async throws -> VaultSession {
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: 1)
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(
                presence: .complete, unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
            ),
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage, secrets: SecretHolderRegistry()
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        return session
    }

    private func line(_ account: String, _ more: String = "") -> String {
        "otpauth://totp/Example%200:\(account)?secret=\(Self.secret)&issuer=Example%200\(more)"
    }

    private var now: Int64 { Int64(Date().timeIntervalSince1970) }

    // MARK: With the real core

    @MainActor
    func testAnImportThatAddsAnAccountIsRememberedAndOneThatOnlySkipsIsNot() async throws {
        let session = try await openSession()
        XCTAssertNil(session.lastImportChangeAt, "nothing has been imported")
        let before = now

        let added = try session.importPlainOtpauthList(text: line("new%40example.com")).outcome.report()
        XCTAssertEqual(added, FfiMergeReport(added: 1, updated: 0, skipped: 0))
        let recorded = try XCTUnwrap(session.lastImportChangeAt)
        XCTAssertGreaterThanOrEqual(recorded, before)
        XCTAssertLessThanOrEqual(recorded, now)
        // One number in the shell's own store, and nothing else.
        XCTAssertEqual(BackupReminder.lastImportChange(in: sandbox.defaults), recorded)

        // The reminder: an export made before the import no longer covers
        // the vault, whatever the core's dates say; one made after does.
        XCTAssertTrue(
            BackupReminder.changedSinceLastExport(
                coreSaysChanged: false, lastImportChangeAt: recorded, lastExportAt: recorded - 60
            )
        )
        XCTAssertFalse(
            BackupReminder.changedSinceLastExport(
                coreSaysChanged: false, lastImportChangeAt: recorded, lastExportAt: recorded + 60
            )
        )

        // The same list again: everything is skipped, nothing is changed.
        BackupReminder.forgetImportChange(in: sandbox.defaults)
        let skipped = try session.importPlainOtpauthList(text: line("new%40example.com")).outcome.report()
        XCTAssertEqual(skipped, FfiMergeReport(added: 0, updated: 0, skipped: 1))
        XCTAssertNil(session.lastImportChangeAt)
    }

    @MainActor
    func testAnImportThatAsksIsRememberedOnlyIfItsAnswerChangesTheVault() async throws {
        let session = try await openSession()
        func ask() throws -> UInt64 {
            guard case .needsChoices(let importId, _, _) =
                try session.importPlainOtpauthList(text: line("user0%40example.com", "&digits=8")).outcome
            else {
                XCTFail("the import was carried out instead of asking")
                throw ImportAskedForChoices()
            }
            return importId
        }

        // It asks: nothing has changed yet.
        let first = try ask()
        XCTAssertNil(session.lastImportChangeAt)
        // Backed out of: nothing.
        session.cancelImport(importId: first)
        XCTAssertNil(session.lastImportChangeAt)

        // Answered "This iPhone": the file's version is skipped.
        let kept = try await session.resolveImport(importId: try ask(), choices: [.keepPhone])
        XCTAssertEqual(kept, FfiMergeReport(added: 0, updated: 0, skipped: 1))
        XCTAssertNil(session.lastImportChangeAt)

        // Answered "The file": the account is changed.
        let before = now
        let used = try await session.resolveImport(importId: try ask(), choices: [.useFile])
        XCTAssertEqual(used, FfiMergeReport(added: 0, updated: 1, skipped: 0))
        XCTAssertGreaterThanOrEqual(try XCTUnwrap(session.lastImportChangeAt), before)
    }

    @MainActor
    func testAnImportTheCoreRefusesIsNotRemembered() async throws {
        let session = try await openSession()
        XCTAssertThrowsError(try session.importAegis(text: "not an Aegis export"))
        XCTAssertThrowsError(try session.importCxf(text: "not a CXF file"))
        // A list with nothing usable in it imports nothing.
        _ = try session.importPlainOtpauthList(text: "not a link")
        XCTAssertNil(session.lastImportChangeAt)
        // An account added by hand is the core's to report, by its own
        // dates: it is not an import.
        _ = try session.addEntry(draft: try Core.entryDraft(fromLink: line("by-hand%40example.com")))
        XCTAssertNil(session.lastImportChangeAt)
        XCTAssertTrue(session.hasChangedSince(unixTime: 0))
    }

    // MARK: With a stand-in handle: a result that lands as the vault locks

    @MainActor
    private func openFakeSession() async -> (VaultSession, FakeVaultHandle) {
        let handle = FakeVaultHandle()
        var storage = sandbox.storage
        storage.openVault = { _, _ in handle }
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(
                presence: .complete,
                unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 1), origin: .unwrappedExisting))
            ),
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: storage, secrets: SecretHolderRegistry()
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        return (session, handle)
    }

    @MainActor
    func testABackupThatLandsAsTheVaultLocksIsRememberedThoughItsAnswerIsDropped() async {
        for ending in [FakeVaultHandle.HeldCallEnding.finishedFirst, .stoppedByTheLock] {
            sandbox = VaultSessionSandbox("ImportChangeRecordTests.lock")
            let (session, handle) = await openFakeSession()
            handle.holdsSlowCalls = true
            handle.heldCallEnding = ending
            let importing = Task { @MainActor in
                try await session.importFerrumvault(bytes: Data("a file".utf8), passphrase: "a passphrase")
            }
            await handle.waitUntilInsideSlowCall()

            session.lock()
            handle.releaseSlowCalls()

            do {
                _ = try await importing.value
                XCTFail("\(ending): the answer of a call that outlived its opening is dropped")
            } catch {
                XCTAssertEqual(error as? VaultSessionError, .notUnlocked, "\(ending)")
            }
            if ending == .finishedFirst {
                // The core had the vault in hand and finished: the
                // accounts are in the vault. The reminder has to know.
                XCTAssertNotNil(BackupReminder.lastImportChange(in: sandbox.defaults), "recorded before it was handed back")
            } else {
                // The lock stopped it: nothing was imported.
                XCTAssertNil(BackupReminder.lastImportChange(in: sandbox.defaults))
            }
        }
    }

    @MainActor
    func testAnAnswerThatLandsAsTheVaultLocksIsRememberedToo() async throws {
        let (session, handle) = await openFakeSession()
        handle.importAsks = [FakeVaultHandle.conflict()]
        guard case .needsChoices(let importId, _, _) = try session.importPlainOtpauthList(text: "a list").outcome
        else { return XCTFail("the import was carried out instead of asking") }
        XCTAssertNil(session.lastImportChangeAt, "an import that asks has changed nothing")
        handle.holdsSlowCalls = true
        handle.heldCallEnding = .finishedFirst
        let resolving = Task { @MainActor in
            try await session.resolveImport(importId: importId, choices: [.useFile])
        }
        await handle.waitUntilInsideSlowCall()

        session.lock()
        handle.releaseSlowCalls()

        do {
            _ = try await resolving.value
            XCTFail("the report of a resolve that outlived its opening is dropped")
        } catch {
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked)
        }
        XCTAssertNotNil(BackupReminder.lastImportChange(in: sandbox.defaults))
    }

    // MARK: With a stand-in handle: a call the core breaks off, and one it refuses

    @MainActor
    func testAnImportTheCoreBreaksOffIsRememberedAsOneThatMayHaveChangedTheVault() async throws {
        let imports: [(String, @MainActor (VaultSession) async throws -> Void)] = [
            ("importPlainOtpauthList", { _ = try $0.importPlainOtpauthList(text: "a list") }),
            ("importGoogleMigration", { _ = try $0.importGoogleMigration(migrationUri: "a code") }),
            ("importCxf", { _ = try $0.importCxf(text: "a file") }),
            ("importAegis", { _ = try $0.importAegis(text: "a file") }),
            ("importTwofas", { _ = try $0.importTwofas(text: "a file") }),
            ("importEnte", { _ = try $0.importEnte(text: "a file") }),
            ("importProton", { _ = try $0.importProton(text: "a file") }),
            ("importFerrumvault", {
                _ = try await $0.importFerrumvault(bytes: Data("a file".utf8), passphrase: "a passphrase")
            }),
        ]
        for (name, call) in imports {
            sandbox = VaultSessionSandbox("ImportChangeRecordTests.\(name)")
            let (session, handle) = await openFakeSession()

            // Refused by the core — here, as a vault that is locked: one
            // of its own errors, and nothing is remembered.
            handle.answersLockedAnyway = true
            do {
                try await call(session)
                XCTFail("\(name): refused")
            } catch {
                XCTAssertFalse(error is CoreBrokeOff, name)
            }
            XCTAssertNil(BackupReminder.lastImportChange(in: sandbox.defaults), "\(name): a refusal records nothing")
            handle.answersLockedAnyway = false

            // Broken off: remembered, at the time it happened.
            handle.breaksOff = [name]
            let before = now
            do {
                try await call(session)
                XCTFail("\(name): broken off")
            } catch {
                XCTAssertTrue(error is CoreBrokeOff, "\(name): \(type(of: error))")
            }
            let recorded = try XCTUnwrap(BackupReminder.lastImportChange(in: sandbox.defaults), name)
            XCTAssertGreaterThanOrEqual(recorded, before, name)
            XCTAssertLessThanOrEqual(recorded, now, name)
            XCTAssertEqual(session.lastImportChangeAt, recorded, name)
            // So the reminder speaks though the core says nothing changed
            // by its own dates — and an export afterwards quiets it.
            XCTAssertTrue(
                BackupReminder.changedSinceLastExport(
                    coreSaysChanged: false, lastImportChangeAt: recorded, lastExportAt: recorded - 60
                ), name
            )
            XCTAssertFalse(
                BackupReminder.changedSinceLastExport(
                    coreSaysChanged: false, lastImportChangeAt: recorded, lastExportAt: recorded + 60
                ), name
            )
        }
    }

    @MainActor
    func testAnAnswerTheCoreBreaksOffIsRememberedAndOneItRefusesIsNot() async throws {
        // Refused: the save failed (the write, or the read-back), the
        // number of answers was wrong, or anything else of the core's own.
        let refusals: [FfiVaultError] = [
            .Io("x"), .Malformed(FailedSave.readBackCoreText), .Malformed("x"), .WrongNumberOfChoices(expected: 1, got: 2),
        ]
        for refusal in refusals {
            sandbox = VaultSessionSandbox("ImportChangeRecordTests.refused")
            let (session, handle) = await openFakeSession()
            handle.importAsks = [FakeVaultHandle.conflict()]
            guard case .needsChoices(let importId, _, _) = try session.importPlainOtpauthList(text: "a list").outcome
            else { return XCTFail("the import was carried out instead of asking") }
            handle.resolveFailure = refusal
            do {
                _ = try await session.resolveImport(importId: importId, choices: [.useFile])
                XCTFail("\(refusal): refused")
            } catch {
                XCTAssertEqual(error as? FfiVaultError, refusal)
            }
            XCTAssertNil(BackupReminder.lastImportChange(in: sandbox.defaults), "\(refusal): a refusal records nothing")
        }

        sandbox = VaultSessionSandbox("ImportChangeRecordTests.brokenOff")
        let (session, handle) = await openFakeSession()
        handle.importAsks = [FakeVaultHandle.conflict()]
        guard case .needsChoices(let importId, _, _) = try session.importPlainOtpauthList(text: "a list").outcome
        else { return XCTFail("the import was carried out instead of asking") }
        XCTAssertNil(session.lastImportChangeAt, "an import that asks has changed nothing")
        handle.breaksOff = ["resolveImport"]
        do {
            _ = try await session.resolveImport(importId: importId, choices: [.useFile])
            XCTFail("broken off")
        } catch {
            XCTAssertTrue(error is CoreBrokeOff, "\(type(of: error))")
        }
        XCTAssertNotNil(BackupReminder.lastImportChange(in: sandbox.defaults), "it may have changed the vault")
    }

    @MainActor
    func testACancelTheCoreBreaksOffIsNotRemembered() async throws {
        let (session, handle) = await openFakeSession()
        handle.importAsks = [FakeVaultHandle.conflict()]
        guard case .needsChoices(let importId, _, _) = try session.importPlainOtpauthList(text: "a list").outcome
        else { return XCTFail("the import was carried out instead of asking") }

        handle.breaksOff = ["cancelImport"]
        session.cancelImport(importId: importId)
        XCTAssertEqual(handle.calls.last, "cancelImport", "the call was made")
        XCTAssertNil(BackupReminder.lastImportChange(in: sandbox.defaults), "a cancel imports nothing, broken off or not")
        XCTAssertTrue(session.isUnlocked)

        // Nor one that is carried out, nor any other call the core breaks
        // off that is not an import.
        handle.breaksOff = ["setFavorite"]
        session.cancelImport(importId: importId)
        XCTAssertThrowsError(try session.setFavorite(id: "x", favorite: true))
        XCTAssertNil(BackupReminder.lastImportChange(in: sandbox.defaults))
    }

    // MARK: An erase forgets it

    @MainActor
    func testStartingOverForgetsThatAnImportChangedTheVaultThatIsGone() async {
        // No vault file, and a key the Keychain will not release: the
        // user is offered to start over. Whatever was remembered about
        // the vault that used to be here goes with the onboarding flag.
        sandbox.onboardingFlag = true
        BackupReminder.recordImportChange(at: Date(), in: sandbox.defaults)
        let keys = FakeVaultKeyProvider(
            presence: .complete, unlockResult: .failure(VaultKeyStoreError.unwrapRefused(errSecAuthFailed))
        )
        let session = VaultSession(
            keyStore: keys, reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage, secrets: SecretHolderRegistry()
        )
        await session.unlock()
        XCTAssertTrue(session.startOverOffered)
        XCTAssertNotNil(session.lastImportChangeAt, "a failed unlock forgets nothing")

        XCTAssertTrue(session.startOverWithNothingStored())

        XCTAssertNil(session.lastImportChangeAt)
        XCTAssertNil(BackupReminder.lastImportChange(in: sandbox.defaults))
        XCTAssertFalse(sandbox.onboardingFlag)
    }
}
