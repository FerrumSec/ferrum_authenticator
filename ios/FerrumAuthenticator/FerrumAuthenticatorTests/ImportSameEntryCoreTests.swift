//
//  ImportSameEntryCoreTests.swift
//  FerrumAuthenticatorTests
//
//  An import asks about an entry it finds by its internal id, too (owner's
//  decision, 2026-12-12: "full question as well"; `FORMAT.md` §6 rule 1 and
//  the §10 entry of that date). Before, a file's entry with the id of one
//  on the phone was settled without a word by which of the two had changed
//  more recently, whole. Now it is asked about exactly when it offers
//  something the phone's entry has not got, and changes the phone's entry
//  only by an answer.
//
//  This is what a person meets when a backup is imported onto the phone it
//  was made on — the real `VaultSession` over the real core and a real
//  vault file, with the backup made by the core from that same file:
//
//  - after a rename: it asks, the card is headed by the phone's entry, and
//    the two names are in rows of their own — "This iPhone" changes
//    nothing, "The file" renames;
//  - after the note was rewritten, or removed: it asks about the note;
//  - after a note was added, a counter-based account was used, a star was
//    given or taken or the list was rearranged: it asks nothing, and
//    nothing of that is undone;
//  - "Keep both" leaves two accounts, and the same file then asks nothing;
//  - a few hundred at once.
//
//  Every backup and every import here derives a real key (Argon2id, in a
//  debug build of the core), so each test takes some seconds.
//

import XCTest
@testable import FerrumAuthenticator

final class ImportSameEntryCoreTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    private static let key = VaultSessionSandbox.key(seed: 1)
    private static let passphrase = "correct horse battery staple"
    private static let secret = "JBSWY3DPEHPK3PXP"

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("ImportSameEntryCoreTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    // MARK: A real session over a real vault, and a backup of it

    /// A session over a vault of `accounts` accounts: "Example 0",
    /// user0@example.com; "Example 1", user1@example.com; …
    @MainActor
    private func openSession(accounts: Int = 1) async throws -> VaultSession {
        try sandbox.createVault(sealedUnder: Self.key, accounts: accounts)
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: Self.key, origin: .unwrappedExisting))
        )
        let session = VaultSession(
            keyStore: keys,
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage,
            secrets: SecretHolderRegistry()
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        XCTAssertEqual(session.entries.count, accounts)
        return session
    }

    /// A backup of the phone's vault as it is on disk at this moment: what
    /// Export would write. Read through a handle of its own on the same
    /// file, which changes nothing.
    private func backupOfThePhone() throws -> Data {
        let handle = try VaultHandle(path: try sandbox.vaultFileURL().path, vaultKey: Self.key)
        return try handle.exportToPassphrase(passphrase: Self.passphrase)
    }

    private func vaultFileBytes() throws -> Data {
        try Data(contentsOf: try sandbox.vaultFileURL())
    }

    @MainActor
    private func importBackup(_ backup: Data, into session: VaultSession) async throws -> FfiFerrumVaultImportResult {
        try await session.importFerrumvault(bytes: backup, passphrase: Self.passphrase)
    }

    /// The questions of an import that asked; fails the test if it did not.
    private func questions(
        of outcome: FfiImportOutcome, file: StaticString = #filePath, line: UInt = #line
    ) throws -> (importId: UInt64, conflicts: [FfiImportConflict], rest: FfiImportForecast) {
        guard case .needsChoices(let importId, let conflicts, let rest) = outcome else {
            XCTFail("the import was carried out instead of asking", file: file, line: line)
            throw ImportAskedForChoices()
        }
        return (importId, conflicts, rest)
    }

    /// The report of an import that asked nothing; if it did ask, fails the
    /// test saying about which settings (never about which account).
    private func reportWithoutAQuestion(
        of outcome: FfiImportOutcome, file: StaticString = #filePath, line: UInt = #line
    ) throws -> FfiMergeReport {
        switch outcome {
        case .imported(let report):
            return report
        case .needsChoices(_, let conflicts, _):
            XCTFail("the import asked about \(conflicts.map(\.differs))", file: file, line: line)
            throw ImportAskedForChoices()
        }
    }

    @MainActor
    private func rows(for conflict: FfiImportConflict, in session: VaultSession) -> [ImportConflictRow] {
        ImportChoicesText.rows(for: conflict, onPhone: PhoneEntries(session.entries).entry(for: conflict))
    }

    // MARK: 1. After a rename

    @MainActor
    func testABackupImportedOntoThePhoneItWasMadeOnAfterARenameAsksAndTheFileRenames() async throws {
        let session = try await openSession(accounts: 2)
        let first = session.entries[0]
        XCTAssertEqual(first.issuer, "Example 0")
        XCTAssertEqual(first.account, "user0@example.com")
        let backup = try backupOfThePhone()

        // Renamed on the phone since: both names.
        let renamed = try session.updateEntry(
            id: first.id, issuer: "Renamed Co", account: "new-name@example.com", note: nil
        )
        let before = session.entries
        let fileBefore = try vaultFileBytes()

        // It asks about that account, and about nothing else.
        let result = try await importBackup(backup, into: session)
        let asked = try questions(of: result.outcome)
        XCTAssertEqual(result.total, 2)
        XCTAssertEqual(result.skipped, [])
        XCTAssertEqual(asked.conflicts.count, 1)
        let conflict = asked.conflicts[0]
        XCTAssertEqual(conflict.entryId, first.id, "the phone's entry, by its id")
        // The conflict's names are the file's.
        XCTAssertEqual(conflict.issuer, "Example 0")
        XCTAssertEqual(conflict.account, "user0@example.com")
        XCTAssertEqual(conflict.differs, [.issuer, .account], "the names, and first")
        XCTAssertNil(conflict.fileNote)
        // The other account is on the phone as the backup has it.
        XCTAssertEqual(asked.rest, FfiImportForecast(toAdd: 0, toSkip: 1))

        // The card: headed by the phone's entry, with both names in rows.
        let onPhone = PhoneEntries(session.entries).entry(for: conflict)
        XCTAssertEqual(onPhone, renamed)
        let header = ImportChoicesText.header(for: conflict, onPhone: onPhone)
        XCTAssertEqual(header.issuer, "Renamed Co")
        XCTAssertEqual(header.account, "new-name@example.com")
        XCTAssertEqual(
            ImportChoicesText.rows(for: conflict, onPhone: onPhone),
            [
                ImportConflictRow(.issuer, onPhone: "Renamed Co", inFile: "Example 0"),
                ImportConflictRow(.account, onPhone: "new-name@example.com", inFile: "user0@example.com"),
            ]
        )
        XCTAssertEqual(
            ImportChoicesText.rows(for: conflict, onPhone: onPhone).map(\.label), ["Issuer", "Account"],
            "as Edit account labels them"
        )
        XCTAssertEqual(
            ImportChoicesText.footerLines(rest: asked.rest),
            ["1 other account in this file will be skipped.", "Nothing changes until you import."]
        )
        // Nothing has changed yet.
        XCTAssertEqual(session.entries, before)
        XCTAssertEqual(try vaultFileBytes(), fileBefore)

        // "This iPhone" — every card starts on it — changes nothing.
        let untouched = ImportChoiceSelection(questions: asked.conflicts.count)
        let kept = try await session.resolveImport(importId: asked.importId, choices: untouched.choices)
        XCTAssertEqual(kept, FfiMergeReport(added: 0, updated: 0, skipped: 2))
        XCTAssertEqual(session.entries, before, "not a field of either entry, dates included")

        // So the same file asks the same again. "The file" renames.
        let again = try questions(of: try await importBackup(backup, into: session).outcome)
        XCTAssertEqual(again.conflicts.map(\.differs), [[.issuer, .account]])
        XCTAssertEqual(again.conflicts.map(\.entryId), [first.id])
        let report = try await session.resolveImport(importId: again.importId, choices: [.useFile])
        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 1, skipped: 1), "updated counts the answer")
        XCTAssertEqual(session.entries.count, 2)
        let after = try XCTUnwrap(session.entries.first { $0.id == first.id }, "the entry is still itself")
        XCTAssertEqual(after.issuer, "Example 0")
        XCTAssertEqual(after.account, "user0@example.com")
        XCTAssertEqual(after.digits, first.digits)
        XCTAssertEqual(after.sort, first.sort)
        XCTAssertEqual(session.entries.first { $0.id != first.id }, before.first { $0.id != first.id })

        // And now the file has nothing the phone has not got.
        let third = try reportWithoutAQuestion(of: try await importBackup(backup, into: session).outcome)
        XCTAssertEqual(third, FfiMergeReport(added: 0, updated: 0, skipped: 2))
    }

    // MARK: 2. After the note was rewritten, or removed

    @MainActor
    func testABackupWhoseNoteThePhoneHasSinceRewrittenOrRemovedAsksAboutTheNote() async throws {
        let session = try await openSession()
        let first = session.entries[0]
        _ = try session.updateEntry(
            id: first.id, issuer: first.issuer, account: first.account, note: "the backup's note"
        )
        let backup = try backupOfThePhone()

        // Rewritten on the phone since.
        _ = try session.updateEntry(
            id: first.id, issuer: first.issuer, account: first.account, note: "rewritten on the phone"
        )
        let rewritten = try questions(of: try await importBackup(backup, into: session).outcome)
        XCTAssertEqual(rewritten.conflicts.map(\.differs), [[.note]])
        XCTAssertEqual(rewritten.conflicts[0].entryId, first.id)
        XCTAssertEqual(rewritten.conflicts[0].fileNote, "the backup's note")
        XCTAssertEqual(rewritten.rest, FfiImportForecast(toAdd: 0, toSkip: 0))
        XCTAssertEqual(
            rows(for: rewritten.conflicts[0], in: session),
            [ImportConflictRow(.note, onPhone: "rewritten on the phone", inFile: "the backup's note")]
        )
        XCTAssertEqual(ImportChoicesText.footerLines(rest: rewritten.rest), ["Nothing changes until you import."])
        session.cancelImport(importId: rewritten.importId)
        XCTAssertEqual(session.entries.first?.note, "rewritten on the phone", "backing out imports nothing")

        // Removed on the phone since.
        _ = try session.updateEntry(id: first.id, issuer: first.issuer, account: first.account, note: nil)
        XCTAssertNil(session.entries.first?.note)
        let removed = try questions(of: try await importBackup(backup, into: session).outcome)
        XCTAssertEqual(removed.conflicts.map(\.differs), [[.note]])
        XCTAssertEqual(
            rows(for: removed.conflicts[0], in: session),
            [ImportConflictRow(.note, onPhone: "None", inFile: "the backup's note", phoneIsEmpty: true)]
        )

        // "The file" brings the backup's note back, and nothing else.
        let report = try await session.resolveImport(importId: removed.importId, choices: [.useFile])
        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 1, skipped: 0))
        XCTAssertEqual(session.entries.count, 1)
        XCTAssertEqual(session.entries.first?.id, first.id)
        XCTAssertEqual(session.entries.first?.note, "the backup's note")
        XCTAssertEqual(session.entries.first?.account, first.account)
    }

    // MARK: 3. What a backup does not offer

    @MainActor
    func testABackupThatOffersNothingThePhoneHasNotGotAsksNothingAndUndoesNothing() async throws {
        let session = try await openSession(accounts: 2)
        let first = session.entries[0]
        let second = session.entries[1]
        let counted = try session.addEntry(draft: try validateManualEntry(
            otpType: .hotp, issuer: "Example 0", account: "counted@example.com", secretBase32: Self.secret,
            algorithm: .sha1, digits: 6, periodSecs: nil, counter: 5
        ))
        // In the backup: the second account is starred, the list is in the
        // order the accounts were added, no account has a note and the
        // counter is at 5.
        _ = try session.setFavorite(id: second.id, favorite: true)
        let backup = try backupOfThePhone()

        // On the phone since —
        // a note was added: the backup has none to offer;
        _ = try session.updateEntry(
            id: first.id, issuer: first.issuer, account: first.account, note: "added since the backup"
        )
        // the counter-based account was used three times: the backup's
        // counter is behind, and nothing offers to wind one back;
        for _ in 0..<3 {
            try session.generateHotpCode(entryId: counted.id)
        }
        // a star was given and another taken away, and the list was
        // rearranged: neither comes across to an account the phone has.
        _ = try session.setFavorite(id: first.id, favorite: true)
        _ = try session.setFavorite(id: second.id, favorite: false)
        try session.reorder(orderedIds: [counted.id, second.id, first.id])
        let before = session.entries
        XCTAssertEqual(before.sorted { $0.sort < $1.sort }.map(\.id), [counted.id, second.id, first.id])

        let result = try await importBackup(backup, into: session)

        let report = try reportWithoutAQuestion(of: result.outcome)
        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 0, skipped: 3), "an import that asked nothing updated nothing")
        XCTAssertEqual(result.total, 3)
        XCTAssertEqual(session.entries, before, "not a field of any entry")
        // Each of them, said outright.
        let entries = Dictionary(uniqueKeysWithValues: session.entries.map { ($0.id, $0) })
        XCTAssertEqual(entries[first.id]?.note, "added since the backup", "the note that was added is kept")
        XCTAssertEqual(entries[counted.id]?.counter, 8, "the counter is where the phone had it")
        XCTAssertEqual(entries[first.id]?.favorite, true, "the star given since is kept")
        XCTAssertEqual(entries[second.id]?.favorite, false, "the star taken away since does not come back")
        XCTAssertEqual(
            session.entries.sorted { $0.sort < $1.sort }.map(\.id), [counted.id, second.id, first.id],
            "the list stays as it was rearranged"
        )
    }

    // MARK: 4. Keep both

    @MainActor
    func testKeepBothOnAnEntryFoundByItsIdLeavesTwoAccountsAndTheSameFileThenAsksNothing() async throws {
        let session = try await openSession()
        let first = session.entries[0]
        let backup = try backupOfThePhone()
        // Only the account name was changed since: only it is a row.
        _ = try session.updateEntry(id: first.id, issuer: first.issuer, account: "renamed@example.com", note: nil)

        let asked = try questions(of: try await importBackup(backup, into: session).outcome)
        XCTAssertEqual(asked.conflicts.map(\.differs), [[.account]])
        XCTAssertEqual(
            rows(for: asked.conflicts[0], in: session),
            [ImportConflictRow(.account, onPhone: "renamed@example.com", inFile: "user0@example.com")]
        )

        let report = try await session.resolveImport(importId: asked.importId, choices: [.keepBoth])

        XCTAssertEqual(report, FfiMergeReport(added: 1, updated: 0, skipped: 0), "the file's copy is added")
        XCTAssertEqual(session.entries.count, 2)
        let phones = try XCTUnwrap(session.entries.first { $0.id == first.id }, "the phone's entry stays")
        XCTAssertEqual(phones.account, "renamed@example.com")
        let copy = try XCTUnwrap(session.entries.first { $0.id != first.id }, "the file's comes in beside it")
        XCTAssertEqual(copy.issuer, "Example 0")
        XCTAssertEqual(copy.account, "user0@example.com")
        XCTAssertEqual(copy.digits, first.digits)
        // On disk as well: a new handle on the same file sees both.
        let reopened = try VaultHandle(path: try sandbox.vaultFileURL().path, vaultKey: Self.key)
        XCTAssertEqual(Set(try reopened.listEntries().map(\.id)), Set([first.id, copy.id]))

        // The same file again: the phone now has that version, and is not
        // asked about it at every import.
        let afterKeepBoth = session.entries
        let again = try reportWithoutAQuestion(of: try await importBackup(backup, into: session).outcome)
        XCTAssertEqual(again, FfiMergeReport(added: 0, updated: 0, skipped: 1))
        XCTAssertEqual(session.entries, afterKeepBoth)
    }

    // MARK: 5. A few hundred

    @MainActor
    func testAFewHundredAccountsRenamedSinceTheBackupAreAllAskedAboutAndEachCardFindsItsOwnEntry() async throws {
        let many = 300
        let session = try await openSession()
        let list = (0..<many).map { index in
            "otpauth://totp/Many%20\(index):many\(index)%40example.com?secret=\(Self.secret)&issuer=Many%20\(index)"
        }.joined(separator: "\n")
        XCTAssertEqual(
            try session.importPlainOtpauthList(text: list).outcome.report(),
            FfiMergeReport(added: UInt32(many), updated: 0, skipped: 0)
        )
        let backup = try backupOfThePhone()

        // Every one of them is given another issuer on the phone. (Three
        // hundred edits, each a save of its own: nearly all of this
        // test's time.)
        for entry in session.entries where entry.account.hasPrefix("many") {
            _ = try session.updateEntry(
                id: entry.id, issuer: "Renamed " + (entry.issuer ?? ""), account: entry.account, note: nil
            )
        }
        let started = Date()

        let asked = try questions(of: try await importBackup(backup, into: session).outcome)
        XCTAssertEqual(asked.conflicts.count, many)
        XCTAssertEqual(asked.rest, FfiImportForecast(toAdd: 0, toSkip: 1), "the one account that was not renamed")
        XCTAssertEqual(
            ImportChoicesText.subtitle(questions: asked.conflicts.count),
            "300 accounts in this file are already on this iPhone, with different settings."
        )

        // What the screen needs for every card, for all of them: the
        // phone's entry by the conflict's id, its names in the header and
        // the file's in the row.
        let found = PhoneEntries(session.entries)
        for conflict in asked.conflicts {
            let entry = try XCTUnwrap(found.entry(for: conflict))
            let filesIssuer = try XCTUnwrap(conflict.issuer)
            XCTAssertTrue(filesIssuer.hasPrefix("Many "))
            XCTAssertEqual(ImportChoicesText.header(for: conflict, onPhone: entry).issuer, "Renamed " + filesIssuer)
            XCTAssertEqual(
                ImportChoicesText.rows(for: conflict, onPhone: entry),
                [ImportConflictRow(.issuer, onPhone: "Renamed " + filesIssuer, inFile: filesIssuer)]
            )
        }

        var selection = ImportChoiceSelection(questions: asked.conflicts.count)
        selection.setAll(.useFile)
        selection.choose(.keepPhone, at: 7)
        selection.choose(.keepBoth, at: 299)
        let report = try await session.resolveImport(importId: asked.importId, choices: selection.choices)

        XCTAssertEqual(report, FfiMergeReport(added: 1, updated: 298, skipped: 2))
        XCTAssertEqual(session.entries.count, many + 2)
        // The one kept as the phone had it, and the one kept beside the
        // file's copy, are the only two still renamed.
        let stillRenamed = session.entries.filter { ($0.issuer ?? "").hasPrefix("Renamed ") }
        XCTAssertEqual(
            Set(stillRenamed.map(\.id)), Set([asked.conflicts[7].entryId, asked.conflicts[299].entryId])
        )
        // Loosely: opening the backup, asking, drawing from and carrying
        // out three hundred answers is a matter of seconds, in a debug
        // build of the core.
        XCTAssertLessThan(Date().timeIntervalSince(started), 60)
    }
}
