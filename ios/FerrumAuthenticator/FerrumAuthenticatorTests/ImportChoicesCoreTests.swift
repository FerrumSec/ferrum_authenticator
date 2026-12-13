//
//  ImportChoicesCoreTests.swift
//  FerrumAuthenticatorTests
//
//  The import that asks (owner's decision, 2026-12-12), end to end: the
//  real `VaultSession` over the real core and a real vault file in a
//  temporary directory. (The key store is stood in for, as everywhere a
//  session is unlocked in a test.) What is held here:
//
//  - an import that meets an account the vault has, with other settings,
//    asks — and until it is answered nothing has changed, in the list or
//    in the file;
//  - each choice does what it says, the choices reach the core in the
//    order the accounts were asked about, and the rows the screen shows
//    are built from what the core says differs;
//  - backing out imports nothing;
//  - a resolve after something else has changed the vault — which is what
//    an `otpauth://` link opened from another app does when its account is
//    saved — is refused by the core and said as "interrupted"; reading the
//    vault does not have that effect;
//  - a lock drops the import on both sides, and it does not come back
//    with the next unlock;
//  - an import the shell lets go of is dropped in the core, whether or
//    not its screen was ever shown: released, covered by another screen,
//    its route gone from the path, or its holder gone altogether — and
//    never by a call into a later opening of the vault;
//  - every way in asks the same way: a pasted list, another app's export
//    with a note, a Ferrum backup, a scanned Google Authenticator code;
//  - a Ferrum backup's entries that were left out come back as rows.
//
//  The last part uses a stand-in handle instead of the real core, for the
//  moments the real one cannot be stopped at: a lock that lands while a
//  resolve is inside the core, a resolve that comes back into a later
//  opening of the vault, and a save that fails.
//

import SwiftUI
import XCTest
@testable import FerrumAuthenticator

final class ImportChoicesCoreTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("ImportChoicesCoreTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    // MARK: A real session over a real vault

    @MainActor
    private struct Fixture {
        let session: VaultSession
        let registry: SecretHolderRegistry
        /// The account the vault starts with: "Example 0",
        /// user0@example.com, JBSWY3DPEHPK3PXP, six digits, 30 s.
        let onPhone: FfiEntry
    }

    private static let secret = "JBSWY3DPEHPK3PXP"

    @MainActor
    private func openFixture() async throws -> Fixture {
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: 1)
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
        )
        let registry = SecretHolderRegistry()
        let session = VaultSession(
            keyStore: keys,
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage,
            secrets: registry
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        let onPhone = try XCTUnwrap(session.entries.first)
        XCTAssertEqual(session.entries.count, 1)
        return Fixture(session: session, registry: registry, onPhone: onPhone)
    }

    private func vaultFileBytes() throws -> Data {
        try Data(contentsOf: try sandbox.vaultFileURL())
    }

    /// One line of a pasted list: an account of issuer "Example 0".
    private func line(account: String = "user0@example.com", issuer: String = "Example 0", _ more: String = "") -> String {
        func escaped(_ text: String) -> String {
            text.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
        }
        return "otpauth://totp/\(escaped(issuer)):\(escaped(account))?secret=\(Self.secret)"
            + "&issuer=\(escaped(issuer))\(more)"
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

    @MainActor
    private func assertEndsQuietly(
        _ what: String, file: StaticString = #filePath, line: UInt = #line, _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("\(what): expected the call to end in .notUnlocked", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked, what, file: file, line: line)
            XCTAssertEqual(ImportChoicesText.failure(for: error), .locked, what, file: file, line: line)
        }
    }

    @MainActor
    private func assertInterrupted(
        _ what: String, file: StaticString = #filePath, line: UInt = #line, _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("\(what): expected the core to refuse", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? FfiVaultError, .NoImportWaiting, what, file: file, line: line)
            XCTAssertEqual(
                ImportChoicesText.failure(for: error),
                .leave(message: "This import was interrupted. Import the file again.", stillWaits: true),
                what, file: file, line: line
            )
        }
    }

    // MARK: 1. It asks, and nothing has changed

    @MainActor
    func testAnImportThatMeetsAnAccountWithOtherSettingsAsksAndChangesNothing() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let fileBefore = try vaultFileBytes()
        let list = [
            line("&digits=8"),                       // the phone's account, with eight digits
            line(account: "new@example.com"),        // an account the phone does not have
            "not a link",
        ].joined(separator: "\n")

        let result = try session.importPlainOtpauthList(text: list)

        let asked = try questions(of: result.outcome)
        XCTAssertEqual(asked.conflicts.count, 1)
        let conflict = asked.conflicts[0]
        XCTAssertEqual(conflict.entryId, fixture.onPhone.id)
        XCTAssertEqual(conflict.issuer, "Example 0")
        XCTAssertEqual(conflict.account, "user0@example.com")
        XCTAssertEqual(conflict.differs, [.digits])
        XCTAssertEqual(asked.rest, FfiImportForecast(toAdd: 1, toSkip: 0))
        // What the first call found that could not be used is the same
        // either way, and is kept for the result that follows.
        XCTAssertEqual(result.badLines.map(\.lineNumber), [3])

        // The screen's rows and sentences, from the real conflict.
        let onPhone = PhoneEntries(session.entries).entry(for: conflict)
        XCTAssertEqual(onPhone, fixture.onPhone, "the card is about the phone's entry, found by the conflict's entry id")
        XCTAssertEqual(
            ImportChoicesText.rows(for: conflict, onPhone: onPhone),
            [ImportConflictRow(.digits, onPhone: "6", inFile: "8")]
        )
        let header = ImportChoicesText.header(for: conflict, onPhone: onPhone)
        XCTAssertEqual(header.issuer, "Example 0")
        XCTAssertEqual(header.account, "user0@example.com")
        XCTAssertEqual(
            ImportChoicesText.footerLines(rest: asked.rest),
            ["1 other account in this file will be added.", "Nothing changes until you import."]
        )

        // "Nothing changes until you import" is true.
        XCTAssertEqual(session.entries, [fixture.onPhone])
        XCTAssertEqual(try vaultFileBytes(), fileBefore)
        session.cancelImport(importId: asked.importId)
    }

    @MainActor
    func testAnAccountTheVaultHasWithNothingNewIsSkippedWithoutAQuestion() async throws {
        // The control: the same account, the same settings. No question.
        let fixture = try await openFixture()
        let result = try fixture.session.importPlainOtpauthList(
            text: [line(), line(account: "new@example.com")].joined(separator: "\n")
        )
        XCTAssertEqual(try result.outcome.report(), FfiMergeReport(added: 1, updated: 0, skipped: 1))
        XCTAssertEqual(fixture.session.entries.count, 2, "an import that was carried out is in the list at once")
    }

    // MARK: 2. Each choice, and their order

    @MainActor
    func testEachChoiceDoesWhatItSays() async throws {
        let list = [line("&digits=8"), line(account: "new@example.com")].joined(separator: "\n")
        let expectations: [(FfiConflictChoice, FfiMergeReport, [UInt32])] = [
            // Keep the phone's: the file's is not imported.
            (.keepPhone, FfiMergeReport(added: 1, updated: 0, skipped: 1), [6]),
            // Use the file's: the phone's entry takes the eight digits.
            (.useFile, FfiMergeReport(added: 1, updated: 1, skipped: 0), [8]),
            // Keep both: the file's is added beside the phone's.
            (.keepBoth, FfiMergeReport(added: 2, updated: 0, skipped: 0), [6, 8]),
        ]
        for (choice, expectedReport, digitsOfTheAccount) in expectations {
            sandbox = VaultSessionSandbox("ImportChoicesCoreTests.choice")
            let fixture = try await openFixture()
            let session = fixture.session
            let asked = try questions(of: try session.importPlainOtpauthList(text: list).outcome)
            var selection = ImportChoiceSelection(questions: asked.conflicts.count)
            selection.choose(choice, at: 0)

            let report = try await session.resolveImport(importId: asked.importId, choices: selection.choices)

            XCTAssertEqual(report, expectedReport, "\(choice)")
            let theAccount = session.entries.filter { $0.account == "user0@example.com" }
            XCTAssertEqual(theAccount.map(\.digits).sorted(), digitsOfTheAccount, "\(choice)")
            XCTAssertTrue(theAccount.contains { $0.id == fixture.onPhone.id }, "the phone's entry keeps its id: \(choice)")
            XCTAssertEqual(session.entries.filter { $0.account == "new@example.com" }.count, 1, "\(choice)")
            // And it is on disk: a new handle on the same file sees it.
            let reopened = try VaultHandle(path: try sandbox.vaultFileURL().path, vaultKey: VaultSessionSandbox.key(seed: 1))
            XCTAssertEqual(try reopened.listEntries().count, session.entries.count, "\(choice)")
        }
    }

    @MainActor
    func testConfirmingWithoutASecondLookKeepsWhatThePhoneHad() async throws {
        // The default on every card is "This iPhone".
        let fixture = try await openFixture()
        let session = fixture.session
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)

        let untouched = ImportChoiceSelection(questions: asked.conflicts.count)
        let report = try await session.resolveImport(importId: asked.importId, choices: untouched.choices)

        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 0, skipped: 1))
        XCTAssertEqual(session.entries, [fixture.onPhone])
    }

    @MainActor
    func testTheChoicesReachTheCoreInTheOrderTheAccountsWereAskedAbout() async throws {
        // Two accounts asked about; "The file" for one and "Keep both"
        // for the other. Which got which is visible in the vault.
        for firstGetsTheFile in [true, false] {
            sandbox = VaultSessionSandbox("ImportChoicesCoreTests.order")
            let fixture = try await openFixture()
            let session = fixture.session
            let second = try session.addEntry(draft: try parseOtpauth(uri: line(account: "second@example.com")))
            let list = [line("&digits=8"), line(account: "second@example.com", "&digits=7")].joined(separator: "\n")
            let asked = try questions(of: try session.importPlainOtpauthList(text: list).outcome)
            XCTAssertEqual(asked.conflicts.map(\.entryId), [fixture.onPhone.id, second.id], "in the file's order")

            var selection = ImportChoiceSelection(questions: 2)
            selection.choose(firstGetsTheFile ? .useFile : .keepBoth, at: 0)
            selection.choose(firstGetsTheFile ? .keepBoth : .useFile, at: 1)
            let report = try await session.resolveImport(importId: asked.importId, choices: selection.choices)

            XCTAssertEqual(report, FfiMergeReport(added: 1, updated: 1, skipped: 0))
            let first = session.entries.filter { $0.account == "user0@example.com" }.map(\.digits).sorted()
            let other = session.entries.filter { $0.account == "second@example.com" }.map(\.digits).sorted()
            XCTAssertEqual(first, firstGetsTheFile ? [8] : [6, 8])
            XCTAssertEqual(other, firstGetsTheFile ? [6, 7] : [7])
        }
    }

    @MainActor
    func testAFileThatHoldsTheAccountTwiceAsksTwiceAboutTheSameEntryAndTheChoicesGoByPosition() async throws {
        // Two entries of the file against one account on the phone: both
        // conflicts carry that entry's id, so the id cannot tell them
        // apart. Their place in the list does.
        let list = [line("&digits=8"), line("&digits=7")].joined(separator: "\n")
        for useTheFirst in [true, false] {
            sandbox = VaultSessionSandbox("ImportChoicesCoreTests.twice")
            let fixture = try await openFixture()
            let session = fixture.session
            let asked = try questions(of: try session.importPlainOtpauthList(text: list).outcome)
            XCTAssertEqual(asked.conflicts.map(\.entryId), [fixture.onPhone.id, fixture.onPhone.id])
            XCTAssertEqual(asked.conflicts.map(\.inFile.digits), [8, 7])

            var selection = ImportChoiceSelection(questions: asked.conflicts.count)
            selection.choose(.useFile, at: useTheFirst ? 0 : 1)
            let report = try await session.resolveImport(importId: asked.importId, choices: selection.choices)

            XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 1, skipped: 1))
            XCTAssertEqual(session.entries.map(\.digits), [useTheFirst ? 8 : 7], "the one that was chosen, by its place")
            XCTAssertEqual(session.entries.map(\.id), [fixture.onPhone.id])
        }
    }

    @MainActor
    func testSetAllIsOneChoiceForEveryAccount() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        _ = try session.addEntry(draft: try parseOtpauth(uri: line(account: "second@example.com")))
        let list = [line("&digits=8"), line(account: "second@example.com", "&digits=7")].joined(separator: "\n")
        let asked = try questions(of: try session.importPlainOtpauthList(text: list).outcome)

        var selection = ImportChoiceSelection(questions: asked.conflicts.count)
        selection.setAll(.keepBoth)
        let report = try await session.resolveImport(importId: asked.importId, choices: selection.choices)

        XCTAssertEqual(report, FfiMergeReport(added: 2, updated: 0, skipped: 0))
        XCTAssertEqual(session.entries.count, 4)
    }

    @MainActor
    func testAFewHundredAccountsAskedAboutAreSetAtOnceAndCarriedOutInOneSave() async throws {
        // An old backup imported onto the phone it was made on asks about
        // every account that has changed since. Three hundred here.
        let fixture = try await openFixture()
        let session = fixture.session
        func list(_ more: String) -> String {
            (0..<300).map { line(account: "many\($0)@example.com", issuer: "Many \($0)", more) }.joined(separator: "\n")
        }
        XCTAssertEqual(
            try session.importPlainOtpauthList(text: list("")).outcome.report(),
            FfiMergeReport(added: 300, updated: 0, skipped: 0)
        )
        XCTAssertEqual(session.entries.count, 301)
        let started = Date()

        let asked = try questions(of: try session.importPlainOtpauthList(text: list("&digits=8")).outcome)
        XCTAssertEqual(asked.conflicts.count, 300)
        XCTAssertEqual(asked.rest, FfiImportForecast(toAdd: 0, toSkip: 0))

        // What the screen needs for every card, for all of them.
        let found = PhoneEntries(session.entries)
        for conflict in asked.conflicts {
            let entry = try XCTUnwrap(found.entry(for: conflict))
            XCTAssertEqual(entry.digits, 6)
            XCTAssertEqual(ImportChoicesText.rows(for: conflict, onPhone: entry).map(\.label), ["Digits"])
            XCTAssertEqual(ImportChoicesText.header(for: conflict, onPhone: entry).account, conflict.account)
        }

        var selection = ImportChoiceSelection(questions: asked.conflicts.count)
        selection.setAll(.useFile)
        selection.choose(.keepPhone, at: 7)
        selection.choose(.keepBoth, at: 299)
        let report = try await session.resolveImport(importId: asked.importId, choices: selection.choices)

        XCTAssertEqual(report, FfiMergeReport(added: 1, updated: 298, skipped: 1))
        XCTAssertEqual(session.entries.count, 302)
        XCTAssertEqual(session.entries.filter { $0.digits == 8 }.count, 299)
        XCTAssertEqual(session.entries.filter { $0.account == "many7@example.com" }.map(\.digits), [6])
        XCTAssertEqual(session.entries.filter { $0.account == "many299@example.com" }.map(\.digits).sorted(), [6, 8])
        // Loosely: asking, drawing from and carrying out three hundred
        // answers is a matter of seconds, in a debug build of the core.
        XCTAssertLessThan(Date().timeIntervalSince(started), 30)
    }

    /// Set, on the main actor, when something has finished.
    @MainActor
    private final class Flag {
        var isSet = false
    }

    @MainActor
    func testTheCodeListsCallWaitsForAResolveThatHasTheVault() async throws {
        // The resolve itself runs off the main actor. But the core holds
        // the vault through the resolve's merge and its save, and every
        // other call on the handle waits for that — `current_code` too,
        // which the code list makes on the main actor, once a second, for
        // every account on screen. So the main actor can be held for as
        // long as the rest of the resolve takes. This measures how long
        // that is for three hundred answers, and writes it to the test's
        // output; it holds it only to a loose bound, since the time is the
        // machine's and the build's (a debug build of the core here).
        let fixture = try await openFixture()
        let session = fixture.session
        func list(_ more: String) -> String {
            (0..<300).map { line(account: "many\($0)@example.com", issuer: "Many \($0)", more) }.joined(separator: "\n")
        }
        _ = try session.importPlainOtpauthList(text: list(""))
        let asked = try questions(of: try session.importPlainOtpauthList(text: list("&digits=8")).outcome)
        XCTAssertEqual(asked.conflicts.count, 300)
        var selection = ImportChoiceSelection(questions: asked.conflicts.count)
        selection.setAll(.useFile)
        let choices = selection.choices
        let entryId = fixture.onPhone.id

        let done = Flag()
        let started = Date()
        let resolving = Task { @MainActor () throws -> FfiMergeReport in
            defer { done.isSet = true }
            return try await session.resolveImport(importId: asked.importId, choices: choices)
        }
        // The code list's call, made whenever the main actor is free, each
        // one timed.
        var longest: TimeInterval = 0
        var calls = 0
        while !done.isSet {
            let before = Date()
            _ = try session.currentCode(entryId: entryId)
            longest = max(longest, Date().timeIntervalSince(before))
            calls += 1
            await Task.yield()
        }
        let report = try await resolving.value
        let whole = Date().timeIntervalSince(started)

        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 300, skipped: 0))
        XCTAssertGreaterThan(calls, 0)
        print(
            "ImportChoicesCoreTests: a 300-answer resolve took \(Int((whole * 1_000).rounded())) ms; "
                + "the longest currentCode call made on the main actor during it took "
                + "\(Int((longest * 1_000).rounded())) ms (of \(calls) calls)"
        )
        // Loosely: a wait that is seen as a stutter, not as a hang.
        XCTAssertLessThan(longest, 5)
    }

    // MARK: 3. Backing out

    @MainActor
    func testBackingOutImportsNothingAndTheImportIsGone() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let fileBefore = try vaultFileBytes()
        let list = [line("&digits=8"), line(account: "new@example.com")].joined(separator: "\n")
        let asked = try questions(of: try session.importPlainOtpauthList(text: list).outcome)

        session.cancelImport(importId: asked.importId)

        XCTAssertEqual(session.entries, [fixture.onPhone])
        XCTAssertEqual(try vaultFileBytes(), fileBefore)
        await assertInterrupted("a resolve after backing out") {
            _ = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
        }
        XCTAssertEqual(session.entries, [fixture.onPhone])
        // Backing out twice, or out of an import that never was, says nothing.
        session.cancelImport(importId: asked.importId)
        session.cancelImport(importId: 999_999)
    }

    // MARK: 4. Something else changes the vault while the screen is up

    @MainActor
    func testAnyOtherChangeToTheVaultEndsTheImportAndTheResolveSaysInterrupted() async throws {
        // What can happen on this screen: an `otpauth://` link opened from
        // another app is saved (`addEntry`). The rest are every other call
        // that changes the vault, for the same answer.
        let changes: [(String, @MainActor (VaultSession, FfiEntry) throws -> Void)] = [
            ("an account added from a link", { session, _ in
                _ = try session.addEntry(
                    draft: try parseOtpauth(uri: "otpauth://totp/Other:link?secret=GEZDGNBVGY3TQOJQ&issuer=Other")
                )
            }),
            ("an edit", { session, entry in
                _ = try session.updateEntry(id: entry.id, issuer: entry.issuer, account: entry.account, note: "edited")
            }),
            ("a favourite", { session, entry in _ = try session.setFavorite(id: entry.id, favorite: true) }),
            ("a reorder", { session, entry in try session.reorder(orderedIds: [entry.id]) }),
            ("a delete", { session, entry in try session.deleteEntry(id: entry.id) }),
            ("another import", { session, _ in
                _ = try session.importPlainOtpauthList(
                    text: "otpauth://totp/Other:list?secret=GEZDGNBVGY3TQOJQ&issuer=Other"
                )
            }),
            // A change the core then refuses ends the import all the same:
            // this is why "interrupted" is a path, not an assertion.
            ("a favourite for an account that is not there", { session, _ in
                XCTAssertThrowsError(try session.setFavorite(id: "00000000-0000-4000-8000-000000000000", favorite: true))
            }),
            ("an edit of an account that is not there", { session, _ in
                XCTAssertThrowsError(
                    try session.updateEntry(id: "not-an-id", issuer: nil, account: "a", note: nil)
                )
            }),
        ]
        for (what, change) in changes {
            sandbox = VaultSessionSandbox("ImportChoicesCoreTests.change")
            let fixture = try await openFixture()
            let session = fixture.session
            let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)

            try change(session, fixture.onPhone)
            let afterTheChange = session.entries

            await assertInterrupted(what) {
                _ = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
            }
            XCTAssertEqual(session.entries, afterTheChange, "\(what): the refused resolve changed nothing")
            XCTAssertFalse(session.entries.contains { $0.digits == 8 }, what)
        }
    }

    @MainActor
    func testReadingTheVaultDoesNotEndAnImportThatIsWaiting() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)

        // The code list goes on ticking behind the screen.
        _ = try session.currentCode(entryId: fixture.onPhone.id)
        session.refreshEntries()
        _ = session.hasChangedSince(unixTime: 0)
        XCTAssertEqual(try session.entriesBlockingExport(), [])
        XCTAssertNil(try session.findDuplicate(draft: try parseOtpauth(uri: line(account: "nobody@example.com"))))

        let report = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 1, skipped: 0))
        XCTAssertEqual(session.entries.map(\.digits), [8])
    }

    @MainActor
    func testTheWrongNumberOfChoicesLeavesTheImportWaitingToBeDropped() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)

        do {
            _ = try await session.resolveImport(importId: asked.importId, choices: [])
            XCTFail("expected the core to refuse")
        } catch {
            XCTAssertEqual(error as? FfiVaultError, .WrongNumberOfChoices(expected: 1, got: 0))
            // The screen leaves, says "interrupted", and drops what the
            // core is still holding.
            XCTAssertEqual(
                ImportChoicesText.failure(for: error),
                .leave(message: "This import was interrupted. Import the file again.", stillWaits: true)
            )
        }
        XCTAssertEqual(session.entries, [fixture.onPhone])

        session.cancelImport(importId: asked.importId)
        await assertInterrupted("after the drop") {
            _ = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
        }
    }

    // MARK: 5. A lock while the screen is up

    @MainActor
    func testALockDropsTheImportOnBothSidesAndItDoesNotComeBackAfterUnlock() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let fileBefore = try vaultFileBytes()
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)

        // What the choices screen is drawn from, held as the app holds it:
        // in a holder registered with the session's own registry.
        let waiting = WaitingImports(registry: fixture.registry)
        var heard: [ImportChoicesEnd] = []
        let token = waiting.hold(
            WaitingImport(importId: asked.importId, conflicts: asked.conflicts, rest: asked.rest, onEnd: { heard.append($0) }),
            dropInCore: session.dropOfImport(asked.importId)
        )
        XCTAssertEqual(waiting.value(for: token)?.conflicts.first?.account, "user0@example.com")

        session.lock()

        // The shell's half: the names, the notes, the import's id.
        XCTAssertNil(waiting.value(for: token))
        XCTAssertEqual(waiting.count, 0)
        XCTAssertFalse(waiting.coreIsStillToBeTold(token), "and nothing is owed to the core: the lock wipes it there")
        // The core's half: a resolve now reaches no vault at all.
        await assertEndsQuietly("a resolve after the lock") {
            _ = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
        }
        session.cancelImport(importId: asked.importId)
        XCTAssertEqual(try vaultFileBytes(), fileBefore)
        XCTAssertEqual(heard, [], "nobody is told anything: the Lock screen has taken over")

        // Unlocked again: the user is where they would be without an
        // import, and the old import is not there to be carried out.
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        XCTAssertEqual(session.entries, [fixture.onPhone])
        XCTAssertNil(waiting.value(for: token))
        await assertInterrupted("the old import, in the new opening") {
            _ = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
        }
        XCTAssertEqual(session.entries, [fixture.onPhone])
        XCTAssertEqual(try vaultFileBytes(), fileBefore)
    }

    // MARK: 5b. What the shell lets go of, the core has been told to drop

    /// Whether the core is holding an import under `importId` — asked
    /// without disturbing it: a resolve with the wrong number of choices
    /// is refused and leaves a waiting import waiting; with nothing
    /// waiting it is refused as `NoImportWaiting`.
    @MainActor
    private func coreIsHolding(
        _ importId: UInt64, in session: VaultSession, file: StaticString = #filePath, line: UInt = #line
    ) async -> Bool {
        do {
            _ = try await session.resolveImport(importId: importId, choices: [])
            XCTFail("a resolve with no choices was carried out", file: file, line: line)
            return false
        } catch FfiVaultError.WrongNumberOfChoices {
            return true
        } catch FfiVaultError.NoImportWaiting {
            return false
        } catch {
            XCTFail("unexpected: \(type(of: error))", file: file, line: line)
            return false
        }
    }

    /// A navigation path that can be handed out as a binding, as a
    /// screen's `@State` is.
    @MainActor
    private final class PathBox {
        var path = NavigationPath()
        var binding: Binding<NavigationPath> {
            Binding(get: { self.path }, set: { self.path = $0 })
        }
    }

    @MainActor
    func testAnImportThatWasAskedAboutAndNeverShownIsDroppedInTheCoreWhenItIsLetGo() async throws {
        // Review, 2026-12-12 (finding 1). No screen here at all: an
        // import asks, the shell holds it and pushes its route — and then
        // lets go of it without the screen ever having appeared.
        let fixture = try await openFixture()
        let session = fixture.session
        let fileBefore = try vaultFileBytes()
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)
        let waiting = WaitingImports(registry: fixture.registry)
        let box = PathBox()
        var heard: [ImportChoicesEnd] = []

        let token = waiting.ask(
            importId: asked.importId, conflicts: asked.conflicts, rest: asked.rest,
            in: session, path: box.binding, onEnd: { heard.append($0) }
        )
        XCTAssertEqual(box.path.count, 1)
        XCTAssertEqual(box.path.place(of: ImportChoicesRoute(token: token)), .onTop)
        let holding = await coreIsHolding(asked.importId, in: session)
        XCTAssertTrue(holding, "the core holds the import while it waits")
        XCTAssertTrue(waiting.coreIsStillToBeTold(token))

        waiting.release(token)

        let stillHolding = await coreIsHolding(asked.importId, in: session)
        XCTAssertFalse(stillHolding, "let go of by the shell: dropped in the core")
        XCTAssertEqual(waiting.count, 0)
        XCTAssertEqual(session.entries, [fixture.onPhone])
        XCTAssertEqual(try vaultFileBytes(), fileBefore, "nothing was imported")
        XCTAssertEqual(heard, [])
    }

    @MainActor
    func testAnImportWhoseScreenIsCoveredBeforeItAppearsIsDroppedWhenThePathIsSettled() async throws {
        // Sequence A of the review: the route is appended and, in the
        // same update, a link opened from another app puts Confirm entry
        // on top of it. Then Cancel resets the path. The choices screen
        // never appears; `ImportView` settles the holder against the path.
        let fixture = try await openFixture()
        let session = fixture.session
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)
        let waiting = WaitingImports(registry: fixture.registry)
        let box = PathBox()
        box.path.append(BackupFlowRoute.importFlow)
        box.path.append("the screen that started the import")
        var heard: [ImportChoicesEnd] = []
        let token = waiting.ask(
            importId: asked.importId, conflicts: asked.conflicts, rest: asked.rest,
            in: session, path: box.binding, onEnd: { heard.append($0) }
        )
        box.path.append("Confirm entry")

        waiting.settleAll(in: box.path)

        let holding = await coreIsHolding(asked.importId, in: session)
        XCTAssertFalse(holding, "covered: the core is told at once, with no screen having appeared")
        XCTAssertEqual(waiting.phase(of: token), .dropped)
        XCTAssertEqual(heard, [])

        // Cancel on Confirm entry.
        box.path = NavigationPath()
        waiting.settleAll(in: box.path)
        XCTAssertEqual(waiting.count, 0, "and the names and notes the shell held are gone")
        XCTAssertEqual(heard, [.cancelled])
        XCTAssertEqual(session.entries, [fixture.onPhone])
    }

    @MainActor
    func testWhenTheHolderGoesAwayWithItsScreenTheCoreIsToldToDropTheImport() async throws {
        // The route is in a path that is thrown away whole — Cancel on
        // Confirm entry, or the sheet Import is in being dismissed — and
        // `ImportView` goes with it. Its holder is the last thing that
        // knows of the import.
        let fixture = try await openFixture()
        let session = fixture.session
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)
        var waiting: WaitingImports? = WaitingImports(registry: fixture.registry)
        let box = PathBox()
        waiting?.ask(
            importId: asked.importId, conflicts: asked.conflicts, rest: asked.rest,
            in: session, path: box.binding, onEnd: { _ in XCTFail("there is nobody left to tell") }
        )
        let holdingBefore = await coreIsHolding(asked.importId, in: session)
        XCTAssertTrue(holdingBefore)

        waiting = nil

        // The drop is made on the main actor, a moment after the holder
        // is gone: asked until it has been.
        var holding = true
        for _ in 0..<50 where holding {
            await Task.yield()
            holding = await coreIsHolding(asked.importId, in: session)
        }
        XCTAssertFalse(holding)
        XCTAssertEqual(session.entries, [fixture.onPhone])
    }

    @MainActor
    func testCarriedOutThroughTheHolderTheImportIsEndedOnceAndNothingIsDroppedAfterwards() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)
        let waiting = WaitingImports(registry: fixture.registry)
        let box = PathBox()
        var heard: [ImportChoicesEnd] = []
        let token = waiting.ask(
            importId: asked.importId, conflicts: asked.conflicts, rest: asked.rest,
            in: session, path: box.binding, onEnd: { heard.append($0) }
        )
        let route = ImportChoicesRoute(token: token)
        XCTAssertEqual(waiting.appeared(token, place: box.path.place(of: route)), .nothing)

        await waiting.resolve(token, choices: [.useFile], in: session)
        // A second tap that got through.
        await waiting.resolve(token, choices: [.keepBoth], in: session)

        XCTAssertEqual(heard, [.imported(FfiMergeReport(added: 0, updated: 1, skipped: 0))])
        XCTAssertEqual(session.entries.map(\.digits), [8])
        XCTAssertFalse(waiting.coreIsStillToBeTold(token), "used up: nothing to drop")
        // The screen goes, by its own route and nothing else.
        XCTAssertEqual(waiting.settle(token, place: box.path.place(of: route)), .removeOwnRoute)
        XCTAssertTrue(box.path.removeIfOnTop(route))
        XCTAssertTrue(box.path.isEmpty)
        XCTAssertEqual(waiting.disappeared(token, place: box.path.place(of: route)), .nothing)
        XCTAssertEqual(waiting.count, 0)
        // Letting go changed nothing in the vault.
        XCTAssertEqual(session.entries.map(\.digits), [8])
    }

    @MainActor
    func testADropThatIsMadeAfterALockOrInALaterOpeningAsksNothingOfTheVault() async throws {
        // With a stand-in handle, to see exactly what each handle was
        // asked.
        let (session, handles) = await openFakeFixture()
        let first = handles.opened[0]
        let importId = try askingImport(on: session, first)
        let drop = session.dropOfImport(importId)

        session.lock()
        let callsAtTheLock = first.calls
        XCTAssertEqual(callsAtTheLock.last, "lock")
        drop()
        XCTAssertEqual(first.calls, callsAtTheLock, "locked: the handle that was let go is asked nothing more")

        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        let second = handles.opened[1]
        let secondsCallsBefore = second.calls
        drop()
        XCTAssertEqual(second.calls, secondsCallsBefore, "a later opening is not asked on the earlier one's behalf")
        XCTAssertFalse(second.calls.contains("cancelImport"))

        // In the opening it was made in, it is the one call it should be.
        let later = try askingImport(on: session, second)
        session.dropOfImport(later)()
        XCTAssertEqual(second.calls.last, "cancelImport")
        XCTAssertNil(second.waitingImportId)
    }

    @MainActor
    func testAHolderThatOutlivesALockTellsNeitherTheLockedHandleNorTheNextOne() async throws {
        let (session, handles) = await openFakeFixture()
        let first = handles.opened[0]
        let importId = try askingImport(on: session, first)
        let registry = SecretHolderRegistry()
        var waiting: WaitingImports? = WaitingImports(registry: registry)
        // The session's own drop, with a note made each time it is run: so
        // that "it ran and asked nothing of the vault" can be told from
        // "it has not run yet".
        let sessionsDrop = session.dropOfImport(importId)
        let dropsMade = Flag()
        let token = waiting!.hold(
            WaitingImport(importId: importId, conflicts: [FakeVaultHandle.conflict()], rest: first.importForecast, onEnd: { _ in }),
            dropInCore: {
                dropsMade.isSet = true
                sessionsDrop()
            }
        )
        // Not this session's registry: the lock does not wipe it, so the
        // drop is still owed when the holder goes. It must do nothing.
        session.lock()
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        let second = handles.opened[1]
        let callsAtTheLock = first.calls
        let secondsCallsBefore = second.calls

        XCTAssertTrue(waiting!.coreIsStillToBeTold(token))
        waiting = nil
        for _ in 0..<500 where !dropsMade.isSet {
            await Task.yield()
        }

        XCTAssertTrue(dropsMade.isSet, "the holder's last act was carried out")
        XCTAssertEqual(first.calls, callsAtTheLock, "and asked nothing of the handle that was locked")
        XCTAssertEqual(second.calls, secondsCallsBefore, "nor of the one opened since")
    }

    @MainActor
    func testTheSheetIsKeptFromBeingSwipedAwayForAsLongAsAResolveIsOut() async throws {
        // Review, 2026-12-12/13: inside the Settings sheet, swiping the
        // sheet down during a resolve let the import land with no result
        // screen. The resolve holds the sheet's lock while its call is
        // out, and gives it back however the call ends.
        for failure in [nil, FfiVaultError.Io("x"), FfiVaultError.NoImportWaiting] as [FfiVaultError?] {
            sandbox = VaultSessionSandbox("ImportChoicesCoreTests.sheet")
            let (session, handles) = await openFakeFixture()
            let handle = handles.opened[0]
            let importId = try askingImport(on: session, handle)
            handle.resolveFailure = failure
            let sheet = SheetDismissalLock()
            let waiting = WaitingImports(registry: SecretHolderRegistry())
            var heard: [ImportChoicesEnd] = []
            let token = waiting.hold(
                WaitingImport(
                    importId: importId, conflicts: handle.importAsks ?? [], rest: handle.importForecast,
                    onEnd: { heard.append($0) }
                ),
                dropInCore: session.dropOfImport(importId)
            )
            XCTAssertFalse(sheet.isLocked, "choosing: the sheet can be swiped away, which backs out")

            handle.holdsSlowCalls = true
            handle.heldCallEnding = .finishedFirst
            let resolving = Task { @MainActor in
                await waiting.resolve(token, choices: [.useFile, .useFile], in: session, keeping: sheet)
            }
            await handle.waitUntilInsideSlowCall()
            XCTAssertTrue(sheet.isLocked, "the call is out: \(String(describing: failure))")
            XCTAssertEqual(waiting.phase(of: token), .importing)

            handle.releaseSlowCalls()
            await resolving.value
            XCTAssertFalse(sheet.isLocked, "given back: \(String(describing: failure))")
            XCTAssertEqual(heard.count, 1, "\(String(describing: failure))")
        }

        // A tap that starts nothing holds nothing; and a lock under the
        // resolve does not leave the sheet held either.
        let (session, handles) = await openFakeFixture()
        let handle = handles.opened[0]
        let importId = try askingImport(on: session, handle)
        let sheet = SheetDismissalLock()
        let registry = SecretHolderRegistry()
        let waiting = WaitingImports(registry: registry)
        let token = waiting.hold(
            WaitingImport(importId: importId, conflicts: handle.importAsks ?? [], rest: handle.importForecast, onEnd: { _ in }),
            dropInCore: session.dropOfImport(importId)
        )
        waiting.dropInCore(token)
        await waiting.resolve(token, choices: [.useFile, .useFile], in: session, keeping: sheet)
        XCTAssertFalse(sheet.isLocked)
        XCTAssertFalse(handle.calls.contains("resolveImport"), "dropped: there was nothing to carry out")

        let later = try askingImport(on: session, handle)
        let laterToken = waiting.hold(
            WaitingImport(importId: later, conflicts: handle.importAsks ?? [], rest: handle.importForecast, onEnd: { _ in }),
            dropInCore: session.dropOfImport(later)
        )
        handle.holdsSlowCalls = true
        handle.heldCallEnding = .stoppedByTheLock
        let resolving = Task { @MainActor in
            await waiting.resolve(laterToken, choices: [.useFile, .useFile], in: session, keeping: sheet)
        }
        await handle.waitUntilInsideSlowCall()
        XCTAssertTrue(sheet.isLocked)
        registry.wipeAll()
        session.lock()
        handle.releaseSlowCalls()
        await resolving.value
        XCTAssertFalse(sheet.isLocked, "the lock takes the sheet away itself; nothing is left holding it")
    }

    @MainActor
    private final class ScanBox {
        var scan = MigrationScan()
    }

    @MainActor
    func testAStrayDoneThatTookTheChoicesRouteOffIsFoundWhenTheHolderIsSettledOnItsOwnChange() async throws {
        // Review, 2026-12-13, as it used to go: a scanned code asks; its
        // choices route is pushed; a "Done" tapped a moment earlier takes
        // "the last element" off the path before anything is drawn. The
        // path is as it was before the push; the choices screen never
        // existed. (`Done` no longer does this — `MigrationScan.mayFinish`
        // and `NavigationPath.leave`, tested where they live. This is the
        // net under them: whatever takes the route off.)
        let fixture = try await openFixture()
        let session = fixture.session
        _ = try session.addEntry(draft: try validateManualEntry(
            otpType: .totp, issuer: GoogleMigrationSample.aliceIssuer, account: GoogleMigrationSample.aliceAccount,
            secretBase32: GoogleMigrationSample.aliceSecret, algorithm: .sha1, digits: 8, periodSecs: 30, counter: nil
        ))
        let entriesBefore = session.entries
        let waiting = WaitingImports(registry: fixture.registry)
        let box = PathBox()
        box.path.append(BackupFlowRoute.importFlow)
        box.path.append(ImportRoute.googleMigration)
        let pathBeforeThePush = box.path
        let scanner = ScanBox()
        let code = 111
        let scannedAt = Date(timeIntervalSince1970: 1_800_000_000)

        // The camera's callback.
        XCTAssertTrue(scanner.scan.begin(code, at: scannedAt))
        let result = try session.importGoogleMigration(migrationUri: GoogleMigrationSample.code)
        let asked = try questions(of: result.outcome)
        scanner.scan.asked(
            code,
            MigrationScan.Findings(unsupported: result.unsupported, batchIndex: result.batchIndex, batchSize: result.batchSize)
        )
        let contentsBefore = waiting.contents
        waiting.ask(
            importId: asked.importId, conflicts: asked.conflicts, rest: asked.rest, in: session, path: box.binding
        ) { end in
            _ = scanner.scan.choicesEnded(end, at: scannedAt.addingTimeInterval(1))
        }
        // The stray "Done", as it used to be.
        box.path.removeLast()

        XCTAssertEqual(box.path, pathBeforeThePush, "nothing for a watcher of the path to notice")
        XCTAssertNotEqual(waiting.contents, contentsBefore, "but the holder has changed")
        let holding = await coreIsHolding(asked.importId, in: session)
        XCTAssertTrue(holding, "and the core is holding the batch's seeds, with no screen to answer")
        XCTAssertFalse(scanner.scan.mayFinish)

        // What `ImportView` does when the holder's contents change.
        waiting.settleAll(in: box.path)

        let stillHolding = await coreIsHolding(asked.importId, in: session)
        XCTAssertFalse(stillHolding, "dropped in the core")
        XCTAssertEqual(waiting.count, 0)
        XCTAssertEqual(session.entries, entriesBefore, "nothing was imported")
        // The scanner is open again, and the code can be scanned again by
        // the usual rule.
        XCTAssertFalse(scanner.scan.isAwaitingChoices)
        XCTAssertTrue(scanner.scan.mayFinish)
        XCTAssertFalse(scanner.scan.progress.scannedAnyCode)
        XCTAssertFalse(scanner.scan.begin(code, at: scannedAt.addingTimeInterval(1.5)), "still in view")
        XCTAssertTrue(
            scanner.scan.begin(code, at: scannedAt.addingTimeInterval(1.5 + MigrationScanLedger.outOfViewInterval))
        )
    }

    @MainActor
    func testAnAnswerThatArrivesWithNobodyLeftToShowItToIsDroppedIfItAsks() async throws {
        // The screen that started a backup's import went away while the
        // key was being derived.
        let fixture = try await openFixture()
        let session = fixture.session
        let asking = try session.importPlainOtpauthList(text: line("&digits=8")).outcome
        let asked = try questions(of: asking)
        session.dropIfWaiting(asking)
        let holding = await coreIsHolding(asked.importId, in: session)
        XCTAssertFalse(holding)
        XCTAssertEqual(session.entries, [fixture.onPhone])

        // One that was carried out is left exactly as it is.
        let (fakeSession, handles) = await openFakeFixture()
        let handle = handles.opened[0]
        let carriedOut = try fakeSession.importPlainOtpauthList(text: "a list").outcome
        let callsBefore = handle.calls
        fakeSession.dropIfWaiting(carriedOut)
        XCTAssertEqual(handle.calls, callsBefore)
    }

    @MainActor
    func testAnEmptyImportEndsTheOneThatIsWaitingWhichIsWhyAScreenAsksItsGateFirst() async throws {
        // Review, 2026-12-12 (finding 2): what a second tap on the
        // pasted-list screen's Import used to do. The first tap's list
        // asked and the field was emptied; the second imported the empty
        // field — and any import ends the one that waits.
        let fixture = try await openFixture()
        let session = fixture.session
        let asked = try questions(of: try session.importPlainOtpauthList(text: line("&digits=8")).outcome)

        let second = try session.importPlainOtpauthList(text: "")
        XCTAssertEqual(try second.outcome.report(), FfiMergeReport(added: 0, updated: 0, skipped: 0), "\"0 added\"")
        await assertInterrupted("every answer on the choices screen, after that") {
            _ = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
        }

        // The screen's one question, asked in the button's action: it is
        // refused for the empty field, and for the import that waits.
        var gate = ImportStartGate()
        XCTAssertTrue(gate.begin(with: .pastedList(line("&digits=8"))))
        gate.asked()
        XCTAssertFalse(gate.begin(with: .pastedList("")), "the second tap is refused")
        gate.choicesEnded(.cancelled)
        XCTAssertFalse(gate.begin(with: .pastedList("")), "and an empty field is nothing to import in any case")
    }

    // MARK: 6. Every way in asks the same way

    @MainActor
    func testAnotherAppsExportWithANoteAsksAboutTheNoteAndThePhonesNoteComesFromTheList() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let aegis = """
        { "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": [
          { "type": "totp", "name": "user0@example.com", "issuer": "Example 0", "note": "Work VPN",
            "info": { "secret": "\(Self.secret)", "algo": "SHA1", "digits": 6, "period": 30 } }
        ] } }
        """

        let result = try session.importAegis(text: aegis)
        let asked = try questions(of: result.outcome)
        XCTAssertEqual(result.total, 1)
        XCTAssertEqual(result.skipped, [])
        let conflict = asked.conflicts[0]
        XCTAssertEqual(conflict.differs, [.note])
        XCTAssertEqual(conflict.fileNote, "Work VPN")

        // The phone's note is not in the conflict: it is on the entry the
        // list holds. None yet.
        XCTAssertEqual(
            ImportChoicesText.rows(for: conflict, onPhone: PhoneEntries(session.entries).entry(for: conflict)).first,
            ImportConflictRow(.note, onPhone: "None", inFile: "Work VPN", phoneIsEmpty: true)
        )

        let report = try await session.resolveImport(importId: asked.importId, choices: [.useFile])
        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 1, skipped: 0))
        XCTAssertEqual(session.entries.first?.note, "Work VPN")
        XCTAssertEqual(session.entries.first?.id, fixture.onPhone.id)

        // The same file again offers nothing the phone has not got.
        XCTAssertEqual(try session.importAegis(text: aegis).outcome.report(), FfiMergeReport(added: 0, updated: 0, skipped: 1))
        // With another note on the phone, the row shows it.
        _ = try session.updateEntry(id: fixture.onPhone.id, issuer: "Example 0", account: "user0@example.com", note: "Personal")
        let again = try questions(of: try session.importAegis(text: aegis).outcome)
        XCTAssertEqual(
            ImportChoicesText.rows(
                for: again.conflicts[0], onPhone: PhoneEntries(session.entries).entry(for: again.conflicts[0])
            ).first,
            ImportConflictRow(.note, onPhone: "Personal", inFile: "Work VPN")
        )
        session.cancelImport(importId: again.importId)
    }

    @MainActor
    func testATypeChangeAndACounterThatIsBehindAsTheRealCoreReportsThem() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        let counted = try session.addEntry(draft: try validateManualEntry(
            otpType: .hotp, issuer: "Example 0", account: "counted@example.com", secretBase32: Self.secret,
            algorithm: .sha1, digits: 6, periodSecs: nil, counter: 5
        ))
        let list = [
            // The phone's TOTP account, as an HOTP one.
            "otpauth://hotp/Example%200:user0%40example.com?secret=\(Self.secret)&issuer=Example%200&counter=3",
            // The phone's HOTP account: more digits, and a counter that is behind.
            "otpauth://hotp/Example%200:counted%40example.com?secret=\(Self.secret)&issuer=Example%200&counter=2&digits=8",
        ].joined(separator: "\n")

        let asked = try questions(of: try session.importPlainOtpauthList(text: list).outcome)
        XCTAssertEqual(asked.conflicts.map(\.entryId), [fixture.onPhone.id, counted.id])

        let found = PhoneEntries(session.entries)
        let typeRows = ImportChoicesText.rows(for: asked.conflicts[0], onPhone: found.entry(for: asked.conflicts[0]))
        XCTAssertEqual(typeRows.map(\.label), ["Type", "Period", "Counter"])
        XCTAssertEqual(typeRows.map(\.onPhone), ["Time-based (TOTP)", "30 s", "\u{2014}"])
        XCTAssertEqual(typeRows.map(\.inFile), ["Counter-based (HOTP)", "\u{2014}", "3"])

        // The file's counter (2) is not the phone's (5), and is not a row.
        XCTAssertEqual(asked.conflicts[1].inFile.counter, 2)
        XCTAssertEqual(asked.conflicts[1].onPhone.counter, 5)
        XCTAssertEqual(
            ImportChoicesText.rows(for: asked.conflicts[1], onPhone: found.entry(for: asked.conflicts[1])),
            [ImportConflictRow(.digits, onPhone: "6", inFile: "8")]
        )

        // "The file" for the second changes its digits and leaves its
        // counter where the phone had it.
        let report = try await session.resolveImport(importId: asked.importId, choices: [.keepPhone, .useFile])
        XCTAssertEqual(report, FfiMergeReport(added: 0, updated: 1, skipped: 1))
        let after = try XCTUnwrap(session.entries.first { $0.id == counted.id })
        XCTAssertEqual(after.digits, 8)
        XCTAssertEqual(after.counter, 5, "the counter is where the phone had it")
    }

    @MainActor
    func testAFerrumBackupAsksAndIsCarriedOutThroughTheSession() async throws {
        // A backup of a vault in which the same account has eight digits.
        let source = VaultSessionSandbox("ImportChoicesCoreTests.source")
        let sourceHandle = try VaultHandle(path: try source.vaultFileURL().path, vaultKey: VaultSessionSandbox.key(seed: 7))
        _ = try sourceHandle.addEntry(draft: try parseOtpauth(uri: line("&digits=8")))
        _ = try sourceHandle.addEntry(draft: try parseOtpauth(uri: line(account: "new@example.com")))
        let backup = try sourceHandle.exportToPassphrase(passphrase: UnusableEntryVault.passphrase)

        let fixture = try await openFixture()
        let session = fixture.session
        let result = try await session.importFerrumvault(bytes: backup, passphrase: UnusableEntryVault.passphrase)

        let asked = try questions(of: result.outcome)
        XCTAssertEqual(result.total, 2)
        XCTAssertEqual(result.skipped, [])
        XCTAssertEqual(asked.conflicts.map(\.differs), [[.digits]])
        XCTAssertEqual(asked.rest, FfiImportForecast(toAdd: 1, toSkip: 0))
        XCTAssertEqual(session.entries, [fixture.onPhone], "nothing yet")

        let report = try await session.resolveImport(importId: asked.importId, choices: [.keepBoth])
        XCTAssertEqual(report, FfiMergeReport(added: 2, updated: 0, skipped: 0))
        XCTAssertEqual(session.entries.count, 3)
    }

    @MainActor
    func testAGoogleAuthenticatorCodeThatAsksIsCountedOnlyOnceItHasBeenResolved() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        // alice is on the phone already, with eight digits; the code has
        // her with six.
        let alice = try session.addEntry(draft: try validateManualEntry(
            otpType: .totp, issuer: GoogleMigrationSample.aliceIssuer, account: GoogleMigrationSample.aliceAccount,
            secretBase32: GoogleMigrationSample.aliceSecret, algorithm: .sha1, digits: 8, periodSecs: 30, counter: nil
        ))
        var progress = MigrationImportProgress()

        let result = try session.importGoogleMigration(migrationUri: GoogleMigrationSample.code)

        let asked = try questions(of: result.outcome)
        XCTAssertEqual(asked.conflicts.map(\.entryId), [alice.id])
        XCTAssertEqual(asked.conflicts[0].differs, [.digits])
        XCTAssertEqual(asked.rest, FfiImportForecast(toAdd: 2, toSkip: 0))
        // The scan's own findings, kept for after the choices.
        XCTAssertEqual(result.total, 4)
        XCTAssertEqual(result.unsupported, 1)
        XCTAssertEqual(result.batchIndex, 0)
        XCTAssertEqual(result.batchSize, 1)
        XCTAssertEqual(session.entries.count, 2, "nothing has been imported")
        XCTAssertFalse(progress.scannedAnyCode, "and the code is not counted")

        let report = try await session.resolveImport(importId: asked.importId, choices: [.keepPhone])
        progress.count(
            report: report, unsupported: result.unsupported, batchIndex: result.batchIndex, batchSize: result.batchSize
        )

        XCTAssertEqual(progress.totals, FfiMergeReport(added: 2, updated: 0, skipped: 1))
        XCTAssertEqual(session.entries.count, 4)
        XCTAssertEqual(
            ImportSummaryText.scanProgress(scannedCount: progress.scannedBatchIndexes.count, batchSize: progress.batchSize),
            "Scanned 1 of 1 codes"
        )
        // One of its four accounts uses MD5 and was left out. The callout
        // says that it was, not why.
        XCTAssertEqual(
            ImportSummaryText.unsupportedCallout(count: progress.unsupportedTotal),
            "1 account could not be imported."
        )
    }

    @MainActor
    func testScanningTheNextCodeEndsABatchThatWasWaiting() async throws {
        // Why the scanner takes no other code while one is asking.
        let fixture = try await openFixture()
        let session = fixture.session
        _ = try session.addEntry(draft: try validateManualEntry(
            otpType: .totp, issuer: GoogleMigrationSample.aliceIssuer, account: GoogleMigrationSample.aliceAccount,
            secretBase32: GoogleMigrationSample.aliceSecret, algorithm: .sha1, digits: 8, periodSecs: 30, counter: nil
        ))
        let first = try questions(of: try session.importGoogleMigration(migrationUri: GoogleMigrationSample.code).outcome)
        let second = try questions(of: try session.importGoogleMigration(migrationUri: GoogleMigrationSample.code).outcome)
        XCTAssertNotEqual(first.importId, second.importId)

        await assertInterrupted("the batch that was waiting") {
            _ = try await session.resolveImport(importId: first.importId, choices: [.keepPhone])
        }
        session.cancelImport(importId: second.importId)
        XCTAssertEqual(session.entries.count, 2)
    }

    // MARK: 7. A Ferrum backup: what was left out is shown

    @MainActor
    func testABackupsEntryThatWasLeftOutComesBackAsARowAndIsInNoCount() async throws {
        let fixture = try await openFixture()
        let session = fixture.session
        // Two entries, one of which no code can come from (nine digits).
        let backup = try UnusableEntryVault.backup()

        let result = try await session.importFerrumvault(bytes: backup, passphrase: UnusableEntryVault.passphrase)

        let finished = FinishedFileImport(report: try result.outcome.report(), total: result.total, skipped: result.skipped)
        XCTAssertEqual(finished.report, FfiMergeReport(added: 1, updated: 0, skipped: 0), "not in the skipped count any more")
        XCTAssertEqual(finished.total, 2)
        XCTAssertEqual(
            finished.skipped.map(ImportSummaryText.skippedItemDescription),
            ["entry 2 (\"Example: nine-digits@example.com\"): digits must be between 6 and 8, got 9"]
        )
        XCTAssertEqual(
            ImportSummaryText.skippedCallout(count: finished.skipped.count, totalSeen: finished.total, of: .accounts),
            // A backup's entries are accounts.
            "1 of 2 accounts was skipped."
        )
        // Counted once: the three numbers and the rows add up to what the
        // file held.
        XCTAssertEqual(
            Int(finished.report.added + finished.report.updated + finished.report.skipped) + finished.skipped.count,
            Int(finished.total)
        )
        XCTAssertEqual(session.entries.count, 2)
        XCTAssertFalse(session.entries.contains { $0.account == "nine-digits@example.com" })
        // What goes to the "Last import finished" card.
        let outcome = ImportOutcome(
            sourceTitle: "Ferrum vault file", report: finished.report,
            skippedCount: finished.skipped.count, totalSeen: finished.total, fileHolds: .accounts
        )
        XCTAssertEqual(outcome.callouts, ["1 of 2 accounts was skipped."])
    }

    // MARK: 8. With a stand-in handle: the moments the real core cannot be stopped at

    @MainActor
    private final class Handles {
        private(set) var opened: [FakeVaultHandle] = []

        func open() -> FakeVaultHandle {
            let handle = FakeVaultHandle(label: "handle \(opened.count + 1)")
            opened.append(handle)
            return handle
        }
    }

    @MainActor
    private func openFakeFixture() async -> (session: VaultSession, handles: Handles) {
        let handles = Handles()
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 1), origin: .unwrappedExisting))
        )
        var storage = sandbox.storage
        storage.openVault = { _, _ in handles.open() }
        let session = VaultSession(
            keyStore: keys, reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: storage, secrets: SecretHolderRegistry()
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        return (session, handles)
    }

    /// Starts an import that asks on `handle` and returns its id.
    @MainActor
    private func askingImport(on session: VaultSession, _ handle: FakeVaultHandle) throws -> UInt64 {
        handle.importAsks = [FakeVaultHandle.conflict(), FakeVaultHandle.conflict(account: "second@example.com")]
        return try questions(of: try session.importPlainOtpauthList(text: "a list").outcome).importId
    }

    @MainActor
    func testAnImportThatAsksLeavesTheListAloneAndOneThatIsCarriedOutReReadsIt() async throws {
        let (session, handles) = await openFakeFixture()
        let handle = handles.opened[0]

        let importId = try askingImport(on: session, handle)
        XCTAssertEqual(handle.calls.last, "importPlainOtpauthList", "nothing changed: the list is not read again")

        let report = try await session.resolveImport(importId: importId, choices: [.useFile, .keepBoth])
        XCTAssertEqual(report, handle.resolveReport)
        XCTAssertEqual(Array(handle.calls.suffix(2)), ["resolveImport", "listEntries"])
        XCTAssertEqual(handle.resolvedChoices, [[.useFile, .keepBoth]], "one per account, in their order")
        XCTAssertNil(handle.waitingImportId)
    }

    @MainActor
    func testTheMainActorIsNotInsideAResolveWhileItRuns() async throws {
        let (session, handles) = await openFakeFixture()
        let handle = handles.opened[0]
        let importId = try askingImport(on: session, handle)
        handle.holdsSlowCalls = true
        let resolving = Task { @MainActor in
            try await session.resolveImport(importId: importId, choices: [.keepPhone, .keepPhone])
        }
        await handle.waitUntilInsideSlowCall()

        // The main actor is not inside the resolve: this test's own code
        // runs on it here, the app goes on drawing, and a lock could
        // happen. What this does *not* show is that the vault can be used
        // meanwhile. The stand-in handle answers `currentCode` at once;
        // the real core does not — a resolve holds the vault through its
        // merge and its save, and any other call on it, `current_code`
        // included, waits for that. The code list's one-second tick asks
        // for codes on the main actor, so on the real core the main actor
        // can be held for the length of the resolve's hold all the same
        // (measured in `testTheCodeListsCallWaitsForAResolveThatHasTheVault`).
        XCTAssertEqual(try session.currentCode(entryId: "any").code, "123456")
        XCTAssertTrue(session.isUnlocked)

        handle.releaseSlowCalls()
        let report = try await resolving.value
        XCTAssertEqual(report, handle.resolveReport)
    }

    @MainActor
    func testAResolveTheLockStoppedAndOneThatFinishedAsItArrivedBothShowNothing() async throws {
        for ending in [FakeVaultHandle.HeldCallEnding.stoppedByTheLock, .finishedFirst] {
            sandbox = VaultSessionSandbox("ImportChoicesCoreTests.lock")
            let (session, handles) = await openFakeFixture()
            let handle = handles.opened[0]
            let importId = try askingImport(on: session, handle)
            handle.holdsSlowCalls = true
            handle.heldCallEnding = ending
            let resolving = Task { @MainActor in
                try await session.resolveImport(importId: importId, choices: [.useFile, .useFile])
            }
            await handle.waitUntilInsideSlowCall()

            session.lock()
            let callsAtTheLock = handle.calls
            handle.releaseSlowCalls()

            // Whether the core stopped it or had just finished it: no
            // report, no message, no result screen.
            await assertEndsQuietly("\(ending)") { _ = try await resolving.value }
            XCTAssertFalse(session.isUnlocked)
            XCTAssertTrue(session.entries.isEmpty)
            XCTAssertEqual(handle.calls, callsAtTheLock, "the stale handle is asked nothing more")
        }
    }

    @MainActor
    func testAResolveIsNotDeliveredIntoALaterOpeningOfTheVault() async throws {
        // Locked, and unlocked again, while the resolve was still running:
        // a vault is open when the report comes back — but not the opening
        // the import was confirmed in.
        let (session, handles) = await openFakeFixture()
        let first = handles.opened[0]
        let importId = try askingImport(on: session, first)
        first.holdsSlowCalls = true
        first.heldCallEnding = .finishedFirst
        let openingAtTheTap = session.opening
        let resolving = Task { @MainActor in
            try await session.resolveImport(importId: importId, choices: [.useFile, .useFile])
        }
        await first.waitUntilInsideSlowCall()

        session.lock()
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        let second = handles.opened[1]
        let secondsCallsBefore = second.calls
        first.releaseSlowCalls()

        await assertEndsQuietly("a report from an opening that is over") { _ = try await resolving.value }
        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.entries, [second.entry], "the list is the new opening's own")
        XCTAssertEqual(second.calls, secondsCallsBefore, "the new handle was asked nothing on the old call's behalf")
        XCTAssertFalse(second.calls.contains("resolveImport"))
        // The screen's own check, between the await and what it shows.
        XCTAssertThrowsError(try session.requireStill(openingAtTheTap))
    }

    @MainActor
    func testASaveThatFailsSaysThatTheVaultCouldNotBeSaved() async throws {
        for failure in [FfiVaultError.Io("RAW_CORE_TEXT"), .Malformed(FailedSave.readBackCoreText)] {
            sandbox = VaultSessionSandbox("ImportChoicesCoreTests.save")
            let (session, handles) = await openFakeFixture()
            let handle = handles.opened[0]
            let importId = try askingImport(on: session, handle)
            handle.resolveFailure = failure

            do {
                _ = try await session.resolveImport(importId: importId, choices: [.useFile, .useFile])
                XCTFail("expected the save to fail")
            } catch {
                XCTAssertEqual(error as? FfiVaultError, failure)
                guard case .leave(let message, let stillWaits) = ImportChoicesText.failure(for: error) else {
                    return XCTFail("\(failure)")
                }
                XCTAssertEqual(message, "Ferrum couldn't save your vault. Nothing was imported.", "\(failure)")
                XCTAssertFalse(stillWaits, "the import is gone: there is nothing to drop")
            }
            XCTAssertEqual(handle.calls.last, "resolveImport", "nothing was imported: the list is not read again")
            XCTAssertNil(handle.waitingImportId)
        }
    }
}
