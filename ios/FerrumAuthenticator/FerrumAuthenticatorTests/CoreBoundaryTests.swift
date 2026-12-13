//
//  CoreBoundaryTests.swift
//  FerrumAuthenticatorTests
//
//  A call the core breaks off (owner's decision, 2026-12-13: "say so, and
//  stay open") — `CoreBoundary.swift`. The real core cannot be asked to
//  panic, so the seam is a stand-in handle that breaks a call off the way
//  the generated binding does as far as the shell can tell: with an error
//  that is none of the core's own and describes itself by the panic's
//  text (`PlantedPanic`, in `VaultSessionTestDoubles.swift`).
//
//  Held here, for every call the session makes on the handle:
//
//  - the call ends as `CoreBrokeOff`, which carries nothing;
//  - the flow it belongs to says its one fixed sentence — "Something went
//    wrong. Try again." everywhere but in an import, which says its own
//    two;
//  - the vault is still unlocked, the handle was not locked, nothing was
//    reported as a failure to open, and the list is what it was;
//  - the same call works the next time;
//  - nothing of the planted text is in any sentence, error or description.
//
//  And: an open the core breaks off is not a verdict about the vault; the
//  places with no room for a sentence keep what they last had — and a
//  list that has not been read at all in this opening is never drawn as a
//  vault with no accounts; a duplicate check and an export-blocker lookup
//  the core does not answer are not taken for "none".
//
//  **What the tests that read the shell's own sources are, and are not**
//  (`testTheShellsSourcesKeepToTheOneRule` and its neighbours). They are
//  a guard against a mistake made in passing: a new screen that calls the
//  binding directly, describes an error, or presents a sheet without
//  saying so. They are not a proof, and can be written around. What they
//  look for: a free function of the binding named anywhere outside
//  `CoreBoundary.swift` — called, called through the module's name, or
//  handed on as a function; the handle's type, or the opening of a vault,
//  named outside `VaultSession.swift`; an error asked to describe itself;
//  an error put into text under `error` or under any name the same file
//  binds one to (`catch let`, `.failure(let …)`, a parameter of type
//  `Error`); a log call. What they would still miss:
//
//  - a free function reached through another name for it — a `typealias`,
//    a stored closure, a wrapper declared in the boundary file and misused
//    elsewhere;
//  - a handle used without its type being named, by code that is given
//    one — which today can only be the session's own two funnels, whose
//    closures are meant to;
//  - an error put into text under a name these patterns do not tie to an
//    error (assigned to a variable first, or held in a tuple or a struct),
//    by concatenation, or by something it is passed to as `Any`;
//  - anything in a file they do not read: the generated binding, and the
//    tests.
//
//  They read the sources the tests were built from. On the Mac, where
//  that is the tree beside this file, not finding them is a **failure**,
//  not a skip: a Mac-side run that could not look has checked nothing. On
//  a device there is no tree, and they skip.
//
//  What cannot be tested, because it cannot happen without ending the
//  process: a panic under anything the binding does with `try!` — the
//  three calls `lock()`, `passphraseStrength` and `ferrumVersion`, the
//  handle's clone and release, and the buffers every string and every
//  run of bytes crosses in (`CoreBoundary.swift` lists them).
//

import XCTest
@testable import FerrumAuthenticator

final class CoreBoundaryTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("CoreBoundaryTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    // MARK: The rule itself

    func testAnAnswerIsReturnedAndOneOfTheCoresOwnErrorsIsThrownOnAsItIs() throws {
        XCTAssertEqual(try Core.answering(FfiVaultError.self) { 7 }, 7)
        XCTAssertThrowsError(try Core.answering(FfiVaultError.self) { throw FfiVaultError.EntryNotFound }) { error in
            XCTAssertEqual(error as? FfiVaultError, .EntryNotFound)
        }
        XCTAssertThrowsError(try Core.answering(FfiParseError.self) { throw FfiParseError.MissingSecret }) { error in
            XCTAssertEqual(error as? FfiParseError, .MissingSecret)
        }
    }

    func testAnythingElseIsACallTheCoreBrokeOffAndCarriesNothingOfWhatArrived() {
        let arrivals: [Error] = [
            PlantedPanic(),
            NSError(domain: PlantedPanic.text, code: 1, userInfo: [NSLocalizedDescriptionKey: PlantedPanic.text]),
            // One of the core's errors — of a kind this call does not
            // declare: not an answer of this call's either.
            FfiParseError.MissingSecret,
        ]
        for arrival in arrivals {
            XCTAssertThrowsError(try Core.answering(FfiVaultError.self) { throw arrival }) { error in
                XCTAssertTrue(error is CoreBrokeOff, "\(type(of: error))")
                for text in [String(describing: error), String(reflecting: error), error.localizedDescription] {
                    XCTAssertFalse(text.contains(PlantedPanic.text), text)
                    XCTAssertFalse(text.contains("JBSWY"), text)
                }
            }
        }
        // Said once: a funnel inside a funnel does not turn it into
        // anything else.
        XCTAssertThrowsError(
            try Core.answering(FfiVaultError.self) { try Core.answering(FfiVaultError.self) { throw PlantedPanic() } }
        ) { error in
            XCTAssertTrue(error is CoreBrokeOff)
        }
    }

    func testTheCoresFreeFunctionsAnswerThroughTheRule() throws {
        // With the real core: an answer, and one of its own errors.
        let draft = try Core.entryDraft(fromLink: FakeVaultHandle.link)
        XCTAssertEqual(draft.account, "fake")
        XCTAssertThrowsError(try Core.entryDraft(fromLink: "not a link")) { error in
            XCTAssertTrue(error is FfiParseError)
        }
        XCTAssertThrowsError(
            try Core.entryDraft(
                otpType: .totp, issuer: nil, account: "a", secretBase32: "", algorithm: .sha1, digits: 6,
                periodSecs: 30, counter: nil
            )
        ) { error in
            XCTAssertTrue(error is FfiParseError)
        }
        let typed = try Core.entryDraft(
            otpType: .totp, issuer: "Example", account: "a", secretBase32: "JBSWY3DPEHPK3PXP", algorithm: .sha1,
            digits: 6, periodSecs: 30, counter: nil
        )
        XCTAssertEqual(typed.issuer, "Example")
        _ = Core.strength(ofPassphrase: "correct horse battery staple")
    }

    // MARK: A session over a stand-in handle

    @MainActor
    private final class Handles {
        private(set) var opened: [FakeVaultHandle] = []
        /// The next open is broken off by the core.
        var nextOpenBreaksOff = false
        /// What the next handle breaks off from its very first call — the
        /// read of the list that an unlock makes included.
        var nextHandleBreaksOff: Set<String> = []

        func open() throws -> FakeVaultHandle {
            if nextOpenBreaksOff {
                nextOpenBreaksOff = false
                throw PlantedPanic()
            }
            let handle = FakeVaultHandle(label: "handle \(opened.count + 1)")
            handle.breaksOff = nextHandleBreaksOff
            nextHandleBreaksOff = []
            opened.append(handle)
            return handle
        }
    }

    @MainActor
    private func makeSession(reauthentications: Int = 0) -> (session: VaultSession, handles: Handles) {
        let handles = Handles()
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 1), origin: .unwrappedExisting))
        )
        var storage = sandbox.storage
        storage.openVault = { _, _ in try handles.open() }
        let session = VaultSession(
            keyStore: keys,
            reauthProvider: ScriptedReauthenticationProvider(answers: Array(repeating: true, count: reauthentications)),
            storage: storage, secrets: SecretHolderRegistry()
        )
        return (session, handles)
    }

    /// Everything that is said anywhere in these tests, to be searched
    /// for the planted text at the end of each.
    private var said: [String] = []

    private func note(_ sentence: String?) -> String? {
        if let sentence { said.append(sentence) }
        return sentence
    }

    private func assertNothingOfThePanicWasSaid(file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertFalse(said.isEmpty, "nothing was looked at", file: file, line: line)
        for sentence in said {
            XCTAssertFalse(sentence.contains(PlantedPanic.text), sentence, file: file, line: line)
            XCTAssertFalse(sentence.contains("PLANTED"), sentence, file: file, line: line)
            XCTAssertFalse(sentence.contains("JBSWY"), sentence, file: file, line: line)
        }
    }

    /// `anImport`: the call was an import or an answer to one. Those are
    /// the only calls after which something is remembered as an import —
    /// one the core broke off may have changed the vault.
    @MainActor
    private func assertStillOpenAndUntouched(
        _ session: VaultSession, _ handle: FakeVaultHandle, _ what: String, anImport: Bool = false,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertTrue(session.isUnlocked, "\(what): the vault stays unlocked", file: file, line: line)
        XCTAssertNil(session.lastError, "\(what): nothing is reported as a failure to open", file: file, line: line)
        XCTAssertEqual(handle.lockCallCount, 0, "\(what): the handle was not locked", file: file, line: line)
        XCTAssertFalse(handle.isLocked, what, file: file, line: line)
        XCTAssertEqual(session.entries, [handle.entry], "\(what): the list is what it was", file: file, line: line)
        if case .unopenable = session.deviceAssessment {
            XCTFail("\(what): a call that was broken off is no verdict about the vault", file: file, line: line)
        }
        if anImport {
            XCTAssertNotNil(
                session.lastImportChangeAt, "\(what): remembered as an import that may have changed the vault",
                file: file, line: line
            )
        } else {
            XCTAssertNil(session.lastImportChangeAt, "\(what): nothing is remembered as an import", file: file, line: line)
        }
    }

    // MARK: Every call that changes or reads the vault, outside the imports

    @MainActor
    func testEveryCallOutsideTheImportsSaysTheOneSentenceAndTheVaultStaysOpen() async throws {
        let draft = try Core.entryDraft(fromLink: FakeVaultHandle.link)
        // The call's name on the handle; how the session makes it; the
        // sentence the flow falls back on for an error with no name — so
        // that it is seen *not* to be what is said.
        let calls: [(String, String, @MainActor (VaultSession) async throws -> Void)] = [
            ("addEntry", VaultFailureMessage.couldNotSaveAccount, { _ = try $0.addEntry(draft: draft) }),
            ("updateEntry", VaultFailureMessage.couldNotSaveChange, {
                _ = try $0.updateEntry(id: "x", issuer: nil, account: "a", note: nil)
            }),
            ("setFavorite", VaultFailureMessage.couldNotSaveChange, { _ = try $0.setFavorite(id: "x", favorite: true) }),
            ("reorder", VaultFailureMessage.couldNotSaveChange, { try $0.reorder(orderedIds: ["x"]) }),
            ("deleteEntry", VaultFailureMessage.couldNotDeleteAccount, { try $0.deleteEntry(id: "x") }),
            ("generateHotpCode", VaultFailureMessage.couldNotGenerateCode, { _ = try $0.generateHotpCode(entryId: "x") }),
            ("currentCode", VaultFailureMessage.couldNotGenerateCode, { _ = try $0.currentCode(entryId: "x") }),
            ("entryOtpauthUri", VaultFailureMessage.couldNotShowQrCode, { _ = try $0.entryOtpauthUri(id: "x") }),
            ("exportToPassphrase", ExportFailureMessage.unexpected, {
                _ = try await $0.exportToPassphrase(passphrase: "correct horse battery staple")
            }),
            ("exportOtpauthList", ExportFailureMessage.unexpected, { _ = try await $0.exportOtpauthList() }),
            ("exportCxf", ExportFailureMessage.unexpected, { _ = try await $0.exportCxf() }),
        ]
        for (name, fallback, call) in calls {
            sandbox = VaultSessionSandbox("CoreBoundaryTests.\(name)")
            let (session, handles) = makeSession(reauthentications: 4)
            let unlocked = await session.unlock()
            XCTAssertTrue(unlocked, name)
            let handle = handles.opened[0]
            handle.breaksOff = [name]

            do {
                try await call(session)
                XCTFail("\(name): the call was broken off and must not answer")
            } catch {
                XCTAssertTrue(error is CoreBrokeOff, "\(name): \(type(of: error))")
                let sentence = note(VaultFailureMessage.message(for: error, otherwise: fallback))
                XCTAssertEqual(sentence, "Something went wrong. Try again.", name)
                XCTAssertNotEqual(sentence, fallback, name)
                XCTAssertEqual(
                    note(ExportFailureMessage.message(for: error)), "Something went wrong. Try again.", name
                )
                _ = note(String(describing: error))
                _ = note(String(reflecting: error))
                _ = note(error.localizedDescription)
            }
            XCTAssertTrue(handle.calls.contains(name), "\(name): the call was made")
            assertStillOpenAndUntouched(session, handle, name)

            // The same call, the next time.
            handle.breaksOff = []
            do {
                try await call(session)
            } catch {
                XCTFail("\(name): the next call must be made as usual, not \(type(of: error))")
            }
            XCTAssertTrue(session.isUnlocked, name)
        }
        assertNothingOfThePanicWasSaid()
    }

    // MARK: The imports say their own two sentences

    @MainActor
    func testAnImportTheCoreBreaksOffSaysTheImportsOwnSentenceAndIsRememberedAsOneThatMayHaveChangedTheVault() async throws {
        let calls: [(String, String, @MainActor (VaultSession) async throws -> Void)] = [
            ("importPlainOtpauthList", ImportFailureMessage.couldNotImportList, {
                _ = try $0.importPlainOtpauthList(text: "a list")
            }),
            ("importGoogleMigration", ImportFailureMessage.couldNotReadScannedCode, {
                _ = try $0.importGoogleMigration(migrationUri: "a code")
            }),
            ("importCxf", ImportFailureMessage.couldNotReadFile, { _ = try $0.importCxf(text: "a file") }),
            ("importAegis", ImportFailureMessage.couldNotReadFile, { _ = try $0.importAegis(text: "a file") }),
            ("importTwofas", ImportFailureMessage.couldNotReadFile, { _ = try $0.importTwofas(text: "a file") }),
            ("importEnte", ImportFailureMessage.couldNotReadFile, { _ = try $0.importEnte(text: "a file") }),
            ("importProton", ImportFailureMessage.couldNotReadFile, { _ = try $0.importProton(text: "a file") }),
            ("importFerrumvault", ImportFailureMessage.couldNotReadFile, {
                _ = try await $0.importFerrumvault(bytes: Data("a file".utf8), passphrase: "a passphrase")
            }),
        ]
        for (name, fallback, call) in calls {
            sandbox = VaultSessionSandbox("CoreBoundaryTests.\(name)")
            let (session, handles) = makeSession()
            let unlocked = await session.unlock()
            XCTAssertTrue(unlocked, name)
            let handle = handles.opened[0]
            handle.breaksOff = [name]
            XCTAssertNil(session.lastImportChangeAt, "\(name): nothing is remembered before the import")

            do {
                try await call(session)
                XCTFail("\(name): the call was broken off and must not answer")
            } catch {
                XCTAssertTrue(error is CoreBrokeOff, "\(name): \(type(of: error))")
                XCTAssertEqual(
                    note(ImportFailureMessage.message(for: error, otherwise: fallback)),
                    "Ferrum couldn't finish this import. Nothing was imported.", name
                )
            }
            // Its numbers never arrived, and nothing is known about how
            // far it got: it is remembered as an import that may have
            // changed the vault. One number, and nothing of the panic.
            assertStillOpenAndUntouched(session, handle, name, anImport: true)
            let recorded = try XCTUnwrap(BackupReminder.lastImportChange(in: sandbox.defaults), name)
            XCTAssertLessThanOrEqual(abs(recorded - Int64(Date().timeIntervalSince1970)), 5, name)
            for (key, value) in sandbox.defaults.dictionaryRepresentation() where key.hasPrefix("com.ferrumsec.") {
                _ = note("\(key)=\(value)")
            }

            // The same import, the next time: carried out as usual.
            handle.breaksOff = []
            do {
                try await call(session)
            } catch {
                XCTFail("\(name): the next call must be made as usual, not \(type(of: error))")
            }
            XCTAssertNotNil(session.lastImportChangeAt, name)
        }
        assertNothingOfThePanicWasSaid()
    }

    @MainActor
    func testAnAnswerTheCoreBreaksOffEndsTheChoicesAsInterruptedAndTheVaultStaysOpen() async throws {
        let (session, handles) = makeSession()
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]
        handle.importAsks = [FakeVaultHandle.conflict()]
        guard case .needsChoices(let importId, let conflicts, let rest) =
            try session.importPlainOtpauthList(text: "a list").outcome
        else { return XCTFail("the import was carried out instead of asking") }
        let waiting = WaitingImports(registry: SecretHolderRegistry(), activity: ImportActivity())
        var heard: [ImportChoicesEnd] = []
        let token = waiting.hold(
            WaitingImport(importId: importId, conflicts: conflicts, rest: rest, onEnd: { heard.append($0) }),
            dropInCore: session.dropOfImport(importId)
        )
        handle.breaksOff = ["resolveImport"]

        await waiting.resolve(token, choices: [.useFile], in: session)

        XCTAssertEqual(heard, [.failed("This import was interrupted. Import the file again.")])
        if case .failed(let message)? = heard.first { _ = note(message) }
        XCTAssertEqual(waiting.phase(of: token), .ended)
        // An answer the core broke off may have changed the vault.
        assertStillOpenAndUntouched(session, handle, "resolveImport", anImport: true)
        // The holder asked the core to drop what it might still hold; that
        // call was made as usual.
        XCTAssertEqual(handle.calls.last, "cancelImport")
        assertNothingOfThePanicWasSaid()
    }

    // MARK: Opening the vault

    @MainActor
    func testAnOpenTheCoreBreaksOffIsNoVerdictAndTheNextUnlockOpensTheVault() async {
        let (session, handles) = makeSession()
        handles.nextOpenBreaksOff = true

        let opened = await session.unlock()

        XCTAssertFalse(opened)
        XCTAssertFalse(session.isUnlocked)
        XCTAssertEqual(session.lastError, .unlockFailed, "\"try again\" — the Lock screen's own, as before")
        XCTAssertEqual(note(session.lastError?.message), "Ferrum couldn't open your vault. Try again.")
        if case .unopenable = session.deviceAssessment {
            XCTFail("an open that was broken off must never read as a vault that cannot be opened")
        }
        XCTAssertFalse(session.startOverOffered, "nor as a reason to offer starting over")
        XCTAssertTrue(handles.opened.isEmpty)
        // What the unlock makes of it, asked directly.
        XCTAssertEqual(VaultSessionError.forUnlockFailure(CoreBrokeOff(), keyOrigin: .unwrappedExisting), .unlockFailed)
        XCTAssertEqual(VaultSessionError.forUnlockFailure(CoreBrokeOff(), keyOrigin: nil), .unlockFailed)
        XCTAssertFalse(VaultSessionError.unlockFailureAllowsStartingOver(CoreBrokeOff()))

        // The next attempt is made as usual.
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        XCTAssertTrue(session.isUnlocked)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(session.entries, [handles.opened[0].entry])
        assertNothingOfThePanicWasSaid()
    }

    // MARK: Where there is no room for a sentence

    @MainActor
    func testAListTheCoreWillNotReadKeepsWhatItLastReadAndIsReadAgain() async {
        let (session, handles) = makeSession()
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]
        XCTAssertEqual(session.entries, [handle.entry])

        handle.breaksOff = ["listEntries"]
        session.refreshEntries()
        XCTAssertEqual(session.entries, [handle.entry], "not an empty list, which would be a false one")
        XCTAssertTrue(session.isUnlocked)
        // The code list's next tick: still broken off, still what it was.
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(session.entries, [handle.entry])
        let readsWhileBroken = handle.calls.filter { $0 == "listEntries" }.count
        XCTAssertEqual(readsWhileBroken, 3, "the unlock's, the refresh, and the tick's")

        // And once the core answers again, the tick reads it — once.
        handle.breaksOff = []
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(handle.calls.filter { $0 == "listEntries" }.count, readsWhileBroken + 1)
        session.refreshEntriesAfterABrokenOffCall()
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(
            handle.calls.filter { $0 == "listEntries" }.count, readsWhileBroken + 1,
            "a list that was read is not read again every second"
        )
        // After any other call the core broke off — a change, here — the
        // list is read again at the next tick too: nothing is known about
        // what became of the call, and the screen shows the vault as it
        // is then read. Once.
        handle.breaksOff = ["setFavorite"]
        XCTAssertThrowsError(try session.setFavorite(id: "x", favorite: true))
        let readsBeforeTheTick = handle.calls.filter { $0 == "listEntries" }.count
        session.refreshEntriesAfterABrokenOffCall()
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(handle.calls.filter { $0 == "listEntries" }.count, readsBeforeTheTick + 1)
        // A call that failed with one of the core's own errors is an
        // answer: nothing is read again for it.
        handle.breaksOff = []
        handle.answersLockedAnyway = false
        _ = try? session.currentCode(entryId: "x")
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(handle.calls.filter { $0 == "listEntries" }.count, readsBeforeTheTick + 1)

        // A locked vault still has no list.
        session.lock()
        XCTAssertEqual(session.entries, [])
    }

    @MainActor
    func testTheReminderKeepsItsLastAnswerAndTheOtherQuietCallsAnswerAsIfNothingWereThere() async throws {
        let (session, handles) = makeSession()
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]

        // The backup reminder: whichever answer it last had.
        for lastAnswer in [true, false] {
            handle.breaksOff = []
            handle.hasChangedAnswer = lastAnswer
            XCTAssertEqual(session.hasChangedSince(unixTime: 0), lastAnswer)
            handle.breaksOff = ["hasChangedSince"]
            handle.hasChangedAnswer = !lastAnswer
            XCTAssertEqual(session.hasChangedSince(unixTime: 0), lastAnswer, "kept: \(lastAnswer)")
            XCTAssertEqual(session.hasChangedSince(unixTime: 0), lastAnswer)
        }

        handle.breaksOffEverything = true
        // A duplicate that cannot be looked for is not "none", and the
        // accounts that block an export are not "none" either: both say
        // that the core did not answer, and what is done about that has a
        // test of its own below.
        XCTAssertThrowsError(try session.findDuplicate(draft: try Core.entryDraft(fromLink: FakeVaultHandle.link))) {
            XCTAssertTrue($0 is CoreBrokeOff)
        }
        XCTAssertThrowsError(try session.entriesBlockingExport()) { XCTAssertTrue($0 is CoreBrokeOff) }
        // Dropping an import says nothing either way.
        session.cancelImport(importId: 7)
        // A code row has no code to show.
        XCTAssertThrowsError(try session.currentCode(entryId: "x")) { error in
            XCTAssertTrue(error is CoreBrokeOff)
        }
        XCTAssertNil(try? session.currentCode(entryId: "x"))

        XCTAssertTrue(session.isUnlocked)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(handle.lockCallCount, 0)
        XCTAssertEqual(session.entries, [handle.entry])
        // And everything answers again.
        handle.breaksOffEverything = false
        XCTAssertNotNil(try session.findDuplicate(draft: try Core.entryDraft(fromLink: FakeVaultHandle.link)))
        XCTAssertEqual(try session.currentCode(entryId: "x").code, "123456")
    }

    // MARK: A list that has not been read is not an empty vault

    @MainActor
    func testTheFirstReadAfterAnUnlockBeingBrokenOffIsNotDrawnAsAVaultWithNoAccounts() async throws {
        // Review, 2026-12-13. The list keeps what it last read when a read
        // is broken off — and for the first read of an opening that is the
        // nothing a lock left. Drawn as "No accounts yet", on a phone with
        // no backup, that says the only copy is gone.
        let (session, handles) = makeSession()
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: false))
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .nothing)

        // The vault opens, and the core breaks the first read off.
        handles.nextHandleBreaksOff = ["listEntries"]
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "the vault is open all the same")
        let handle = handles.opened[0]
        let reads = { handle.calls.filter { $0 == "listEntries" }.count }
        XCTAssertEqual(reads(), 1, "the unlock's own read")
        XCTAssertEqual(session.entries, [])
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: true))
        XCTAssertEqual(
            CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .notRead,
            "the one sentence — never \"No accounts yet\""
        )
        XCTAssertTrue(session.isUnlocked)
        XCTAssertNil(session.lastError)

        // The code list appears and reads for itself: broken off again.
        session.refreshEntries()
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .notRead)
        // And every tick asks again, for as long as the core does not
        // answer.
        for tick in 1...3 {
            session.refreshEntriesAfterABrokenOffCall()
            XCTAssertEqual(reads(), 2 + tick)
            XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: true))
        }

        // It answers: the accounts, and no more asking.
        handle.breaksOff = []
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(session.entries, [handle.entry])
        XCTAssertEqual(session.entriesReading, .answered)
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .accounts)
        let readsOnceAnswered = reads()
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(reads(), readsOnceAnswered)

        // A read broken off from here on keeps the list, and what is known
        // of it: the core did say, in this opening.
        handle.breaksOff = ["listEntries"]
        session.refreshEntries()
        XCTAssertEqual(session.entries, [handle.entry])
        XCTAssertEqual(session.entriesReading, .answered)

        // A lock: nothing is known again…
        session.lock()
        XCTAssertEqual(session.entries, [])
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: false))
        // …and the next opening starts from there, not from what the last
        // one knew: its first read broken off is not an empty vault either.
        handles.nextHandleBreaksOff = ["listEntries"]
        let unlockedAgain = await session.unlock()
        XCTAssertTrue(unlockedAgain)
        XCTAssertEqual(session.entries, [])
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: true))
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .notRead)
    }

    @MainActor
    func testNoAccountsYetIsDrawnOnlyOnceTheCoreHasSaidThereAreNone() async throws {
        // The whole table.
        let account = FakeVaultHandle().entry
        XCTAssertEqual(CodeListContent.decide(entries: [], reading: .answered), .noAccountsYet)
        XCTAssertEqual(CodeListContent.decide(entries: [], reading: .unanswered(brokeOff: true)), .notRead)
        XCTAssertEqual(CodeListContent.decide(entries: [], reading: .unanswered(brokeOff: false)), .nothing)
        for reading in [EntriesReading.answered, .unanswered(brokeOff: true), .unanswered(brokeOff: false)] {
            XCTAssertEqual(CodeListContent.decide(entries: [account], reading: reading), .accounts)
        }

        // And with the real core: a vault that has no accounts says so,
        // and is drawn as one.
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: 0)
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(
                presence: .complete, unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
            ),
            reauthProvider: ScriptedReauthenticationProvider(answers: [true]),
            storage: sandbox.storage, secrets: SecretHolderRegistry()
        )
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .nothing)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertEqual(session.entriesReading, .answered)
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .noAccountsYet)

        // The first account, and the vault emptied again.
        XCTAssertEqual(ConfirmEntrySave.save(try Core.entryDraft(fromLink: FakeVaultHandle.link), in: session), .added)
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .accounts)
        try session.deleteEntry(id: session.entries[0].id)
        XCTAssertEqual(session.entries, [])
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .noAccountsYet)

        // Locked, it is not "no accounts" any more: it is not known.
        session.lock()
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .nothing)
    }

    @MainActor
    func testWhatTheCoreSaidInOneOpeningIsNotItsAnswerInTheNext() async throws {
        // Review, 2026-12-13: after an erase and a new vault in the same
        // process, a `hasChangedSince` the core broke off was answered
        // with what the old vault had last said.
        let (session, handles) = makeSession()
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        handles.opened[0].hasChangedAnswer = true
        XCTAssertTrue(session.hasChangedSince(unixTime: 0), "the first vault: changed since its last export")

        // The vault stops being open.
        session.lock()

        // Another opening — of another vault, for all the session knows —
        // whose core does not answer.
        handles.nextHandleBreaksOff = ["hasChangedSince"]
        let unlockedAgain = await session.unlock()
        XCTAssertTrue(unlockedAgain)
        XCTAssertFalse(
            session.hasChangedSince(unixTime: 0),
            "nothing has been said in this opening: not the last one's answer"
        )
        // Once this opening's core has answered, that is what is kept.
        let second = handles.opened[1]
        second.breaksOff = []
        second.hasChangedAnswer = true
        XCTAssertTrue(session.hasChangedSince(unixTime: 0))
        second.breaksOff = ["hasChangedSince"]
        XCTAssertTrue(session.hasChangedSince(unixTime: 0))

        // And should a vault ever be opened over one that is open —
        // nothing in the app does — that is a new opening all the same.
        handles.nextHandleBreaksOff = ["hasChangedSince", "listEntries"]
        let openedOverIt = await session.unlock()
        XCTAssertTrue(openedOverIt)
        XCTAssertEqual(handles.opened.count, 3)
        XCTAssertTrue(second.isLocked, "the opening it replaced ended the way every opening ends")
        XCTAssertFalse(session.hasChangedSince(unixTime: 0), "not the second opening's answer")
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: true))
        XCTAssertEqual(session.entries, [], "nor its list, as this one's")
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .notRead)
    }

    // MARK: Two checks the core did not answer

    @MainActor
    func testADuplicateCheckTheCoreBreaksOffStopsTheAddAndSaysSo() async throws {
        // Parity, 2026-12-13: a check that did not answer used to read as
        // "no duplicate", and the account was added without the question.
        let (session, handles) = makeSession()
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]
        let draft = try Core.entryDraft(fromLink: FakeVaultHandle.link)

        handle.breaksOff = ["findDuplicate"]
        let step = ConfirmEntrySave.save(draft, in: session)
        XCTAssertEqual(step, .notAdded("Something went wrong. Try again."))
        if case .notAdded(let message) = step { _ = note(message) }
        XCTAssertEqual(handle.calls.filter { $0 == "findDuplicate" }.count, 1, "the check was made")
        XCTAssertFalse(handle.calls.contains("addEntry"), "and nothing was added on the strength of no answer")
        assertStillOpenAndUntouched(session, handle, "findDuplicate")

        // A vault that locked under the check: nothing added, nothing
        // said — the Lock screen is in front.
        handle.breaksOff = []
        handle.answersLockedAnyway = true
        XCTAssertEqual(ConfirmEntrySave.save(draft, in: session), .notAdded(nil))
        XCTAssertFalse(handle.calls.contains("addEntry"))
        handle.answersLockedAnyway = false

        // The same tap, the next time: the check answers. This handle
        // says the account is there already, so the user is asked — and
        // still nothing has been added.
        XCTAssertEqual(ConfirmEntrySave.save(draft, in: session), .askAboutDuplicate(handle.entry))
        XCTAssertFalse(handle.calls.contains("addEntry"))
        // "Keep both" adds it, without asking the core again.
        let checks = handle.calls.filter { $0 == "findDuplicate" }.count
        XCTAssertEqual(ConfirmEntrySave.addAnyway(draft, in: session), .added)
        XCTAssertEqual(handle.calls.filter { $0 == "addEntry" }.count, 1)
        XCTAssertEqual(handle.calls.filter { $0 == "findDuplicate" }.count, checks)

        // An add the core breaks off is said the same way.
        handle.breaksOff = ["addEntry"]
        XCTAssertEqual(ConfirmEntrySave.addAnyway(draft, in: session), .notAdded("Something went wrong. Try again."))
        assertNothingOfThePanicWasSaid()
    }

    @MainActor
    func testSaveAddsAnAccountOnlyOnceTheRealCoreHasSaidItIsNotThereAlready() async throws {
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
        XCTAssertTrue(unlocked)
        let draft = try Core.entryDraft(
            fromLink: "otpauth://totp/New:new%40example.com?secret=GEZDGNBVGY3TQOJQ&issuer=New"
        )

        // Not in the vault: the core says so, and it is added.
        XCTAssertEqual(ConfirmEntrySave.save(draft, in: session), .added)
        XCTAssertEqual(session.entries.count, 2)

        // In the vault now: asked, and nothing added until "Keep both".
        guard case .askAboutDuplicate(let duplicate) = ConfirmEntrySave.save(draft, in: session) else {
            return XCTFail("the second save of the same account must ask")
        }
        XCTAssertEqual(duplicate.account, "new@example.com")
        XCTAssertEqual(session.entries.count, 2)
        XCTAssertEqual(ConfirmEntrySave.addAnyway(draft, in: session), .added)
        XCTAssertEqual(session.entries.count, 3)

        // A locked vault: neither, and nothing said.
        session.lock()
        XCTAssertEqual(ConfirmEntrySave.save(draft, in: session), .notAdded(nil))
        XCTAssertEqual(ConfirmEntrySave.addAnyway(draft, in: session), .notAdded(nil))
    }

    @MainActor
    func testAnExportBlockerLookupTheCoreBreaksOffSaysTheOneSentence() async throws {
        // Parity, 2026-12-13: it used to read as "no account is in the
        // way", and the screen then said "Ferrum couldn't write this
        // backup." — which nobody had found out.
        let (session, handles) = makeSession()
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]
        let refused = FfiVaultError.Malformed("an entry is too long to be exported")
        let blocker = FfiExportBlocker(entryId: handle.entry.id, reasons: [.issuerTooLong])

        // The lookup answers: the accounts are named, or the backup could
        // not be written.
        handle.blockers = [blocker]
        guard case .blockedByAccounts = ExportFailureMessage.failure(
            for: refused, blockers: { try session.entriesBlockingExport() }, entries: session.entries
        ) else { return XCTFail("the account in the way is named") }
        handle.blockers = []
        XCTAssertEqual(
            ExportFailureMessage.failure(
                for: refused, blockers: { try session.entriesBlockingExport() }, entries: session.entries
            ),
            .message("Ferrum couldn't write this backup.")
        )

        // The core breaks the lookup off: the one sentence, and the vault
        // stays open.
        handle.blockers = [blocker]
        handle.breaksOff = ["entriesBlockingExport"]
        let failure = ExportFailureMessage.failure(
            for: refused, blockers: { try session.entriesBlockingExport() }, entries: session.entries
        )
        XCTAssertEqual(failure, .message("Something went wrong. Try again."))
        if case .message(let message) = failure { _ = note(message) }
        assertStillOpenAndUntouched(session, handle, "entriesBlockingExport")

        // The vault locked under the lookup: nothing is said.
        handle.breaksOff = []
        handle.answersLockedAnyway = true
        XCTAssertEqual(
            ExportFailureMessage.failure(
                for: refused, blockers: { try session.entriesBlockingExport() }, entries: session.entries
            ),
            .nothing
        )
        handle.answersLockedAnyway = false
        // Anything else the lookup is answered with leaves what was known
        // before it was asked.
        XCTAssertEqual(
            ExportFailureMessage.failure(for: refused, blockers: { throw FfiVaultError.EntryNotFound }, entries: []),
            .message("Ferrum couldn't write this backup.")
        )
        // And the lookup is not made at all for a failure that is not the
        // core refusing to write the backup.
        var asked = 0
        XCTAssertEqual(
            ExportFailureMessage.failure(
                for: CoreBrokeOff(), blockers: { asked += 1; return [] }, entries: []
            ),
            .message("Something went wrong. Try again.")
        )
        XCTAssertEqual(asked, 0)
        assertNothingOfThePanicWasSaid()
    }

    // MARK: The shell's own sources

    private struct SourcesNotRead: Error {}

    /// What to throw when the sources cannot be read. On the Mac, where
    /// these tests are built from the tree they read, that is a failure:
    /// a run that could not look has checked nothing, and must not pass
    /// for one that did. Anywhere else it is a skip.
    private func sourcesNotRead(_ why: String, file: StaticString = #filePath, line: UInt = #line) -> Error {
        #if os(macOS)
        XCTFail("\(why) — a Mac-side run must read the sources it was built from", file: file, line: line)
        return SourcesNotRead()
        #else
        return XCTSkip(why)
        #endif
    }

    /// The app's Swift sources, by path under the app's folder, with
    /// comment lines taken out — read from the source tree next to this
    /// file (so: on the machine that built the tests).
    private func appSources(file: StaticString = #filePath) throws -> [String: String] {
        #if targetEnvironment(simulator) || os(macOS)
        let root = URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("FerrumAuthenticator", isDirectory: true)
        guard let found = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else {
            throw sourcesNotRead("the source tree is not readable from here (\(root.path))")
        }
        var sources: [String: String] = [:]
        for case let url as URL in found where url.pathExtension == "swift" {
            guard let text = try? String(contentsOf: url, encoding: .utf8) else {
                throw sourcesNotRead("the source tree is not readable from here (\(url.path))")
            }
            let code = text.split(separator: "\n", omittingEmptySubsequences: false)
                .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
                .joined(separator: "\n")
            sources[String(url.path.dropFirst(root.path.count + 1))] = code
        }
        guard sources.count > 40 else {
            throw sourcesNotRead("the source tree is not readable from here (\(root.path))")
        }
        return sources
        #else
        throw XCTSkip("needs the source tree; run on the Mac or the Simulator")
        #endif
    }

    /// What the first capture group of `pattern` matched, each time.
    private func captures(of pattern: String, in code: String) throws -> [String] {
        let expression = try NSRegularExpression(pattern: pattern)
        let range = NSRange(code.startIndex..., in: code)
        return expression.matches(in: code, range: range).compactMap {
            Range($0.range(at: 1), in: code).map { String(code[$0]) }
        }
    }

    private func occurrences(of pattern: String, in code: String) throws -> [String] {
        let expression = try NSRegularExpression(pattern: pattern)
        let range = NSRange(code.startIndex..., in: code)
        return expression.matches(in: code, range: range).compactMap { Range($0.range, in: code).map { String(code[$0]) } }
    }

    func testEveryPlaceAChangeCanFailSaysAChangesSentences() throws {
        // The seven places: add (Confirm entry); star, next counter-based
        // code, delete and edit (Entry detail); a new order and the next
        // counter-based code (the code list). Each asks the mapper for a
        // change, so that a refusal reads "Ferrum couldn't make that
        // change." and not as a file whose contents don't look right.
        let sources = try appSources()
        let changeCalls = #"session\.(addEntry|updateEntry|deleteEntry|setFavorite|reorder|generateHotpCode)\("#
        let changeMapper = #"VaultFailureMessage\.message\(\s*forChange:"#
        let generalMapper = #"VaultFailureMessage\.message\(\s*for:"#
        var places = 0
        for (path, code) in sources where path != "Vault/VaultSession.swift" {
            let calls = try occurrences(of: changeCalls, in: code).count
            let mapped = try occurrences(of: changeMapper, in: code).count
            XCTAssertEqual(mapped, calls, "\(path): one change mapper for each change it makes")
            places += calls
        }
        XCTAssertEqual(places, 7)
        // The one other thing Entry detail does with the vault is Show QR,
        // which changes nothing and keeps the general mapper; the code
        // list and Confirm entry have nothing else.
        XCTAssertEqual(try occurrences(of: generalMapper, in: try XCTUnwrap(sources["EntryDetail/EntryDetailView.swift"])).count, 1)
        XCTAssertEqual(try occurrences(of: generalMapper, in: try XCTUnwrap(sources["CodeList/CodeListView.swift"])).count, 0)
        XCTAssertEqual(try occurrences(of: generalMapper, in: try XCTUnwrap(sources["ConfirmEntry/ConfirmEntryView.swift"])).count, 0)
    }

    func testEveryImportScreenChangesItsStateThroughItsDeskAndIsAttendedByIt() throws {
        // The six screens an import is started from. Each keeps its gate
        // (the scanned codes: its scan) in a desk, changes it only through
        // `desk.update` — which tells `ImportActivity` in the same step —
        // and tells the desk when it comes on and goes off the display.
        let sources = try appSources()
        let screens: [(String, Int)] = [
            ("Import/CxfImportView.swift", 1), ("Import/FerrumVaultImportView.swift", 1),
            ("Import/PlainListImportView.swift", 1), ("Import/ThirdPartyImportView.swift", 2),
            ("Import/GoogleMigrationImportView.swift", 1),
        ]
        for (path, count) in screens {
            let code = try XCTUnwrap(sources[path], path)
            XCTAssertEqual(try occurrences(of: #"@StateObject private var desk = ImportDesk\("#, in: code).count, count, path)
            XCTAssertEqual(try occurrences(of: #"\.attended\(by: desk\)"#, in: code).count, count, path)
            XCTAssertEqual(try occurrences(of: #"\.settlingImports\("#, in: code).count, count, path)
            // The state is read through a property that cannot be written…
            XCTAssertEqual(
                try occurrences(of: #"private var (gate|scan): (ImportStartGate|MigrationScan) \{ desk\.state \}"#, in: code).count,
                count, path
            )
            // …and nothing keeps one beside the desk, under any name: the
            // only gates and scans made in the file are the desks' own.
            XCTAssertEqual(
                try occurrences(of: #"ImportDesk\((ImportStartGate|MigrationScan)\(\)\)"#, in: code).count, count, path
            )
            XCTAssertEqual(try occurrences(of: #"\b(ImportStartGate|MigrationScan)\(\)"#, in: code).count, count, path)
            XCTAssertEqual(try occurrences(of: #"\$(gate|scan)\b"#, in: code), [], path)
        }
        // And no other file makes a gate or a scan of its own to start an
        // import from: the scan has one inside, and that is all.
        for (path, code) in sources where !screens.contains(where: { $0.0 == path }) {
            let made = try occurrences(of: #"\b(ImportStartGate|MigrationScan)\(\)"#, in: code)
            XCTAssertEqual(made, path == "Import/MigrationScan.swift" ? ["ImportStartGate()"] : [], path)
        }
    }

    func testEverythingTheAppPutsUpOverTheCodeListSaysSo() throws {
        // A link from another app is taken only when Confirm entry can be
        // seen (`CodeListCovers`): every sheet and every system picker on
        // the code list's stack, and on the stack inside Settings, is
        // named beside where it is put up. A new one that is not fails
        // here.
        let sources = try appSources()
        // How many things each file puts up, and how many covers say so.
        let expected: [String: (putUp: Int, covers: Int)] = [
            "CodeList/CodeListView.swift": (1, 1),          // Settings
            "EntryDetail/EntryDetailView.swift": (2, 1),    // Edit and Show QR, in one cover
            "Export/ExportView.swift": (2, 1),              // the save sheet and the plain-text export, in one
            "Import/CxfImportView.swift": (1, 1),
            "Import/ThirdPartyImportView.swift": (2, 2),
            "Import/FerrumVaultImportView.swift": (1, 1),
            // Its save sheet goes up inside the plain-text export sheet,
            // which `ExportView`'s cover is already up for.
            "Export/PlainTextExportView.swift": (1, 0),
        ]
        let putUp = #"\.(sheet|fullScreenCover|popover|fileImporter|fileExporter)\(\s*isPresented: \$(\w+)"#
        for (path, code) in sources {
            let wanted = expected[path] ?? (0, 0)
            XCTAssertEqual(
                try occurrences(of: #"\.(sheet|fullScreenCover|popover|fileImporter|fileExporter)\("#, in: code).count,
                wanted.putUp, "\(path): something is put up here that this test has not been told of"
            )
            guard path != "DeepLink/CodeListCovers.swift" else { continue }
            let covers = try captures(of: #"\.coveringTheCodeList\(while: ([^)\n]+)\)"#, in: code)
            XCTAssertEqual(covers.count, wanted.covers, path)
            guard wanted.covers > 0 else { continue }
            // Every flag something is put up by is in a cover's condition.
            let flags = try NSRegularExpression(pattern: putUp)
                .matches(in: code, range: NSRange(code.startIndex..., in: code))
                .compactMap { Range($0.range(at: 2), in: code).map { String(code[$0]) } }
            XCTAssertEqual(flags.count, wanted.putUp, "\(path): each is presented by a flag of its own")
            for flag in flags {
                XCTAssertTrue(
                    covers.contains { $0.components(separatedBy: " || ").contains(flag) },
                    "\(path): `\(flag)` puts something up, and no cover says so"
                )
            }
        }
        // And the code list does not take a link under its own sheet,
        // whatever it has been told so far.
        let codeList = try XCTUnwrap(sources["CodeList/CodeListView.swift"])
        XCTAssertEqual(try occurrences(of: #"guard !showSettings else \{ return \}\s+if let draft = deepLink\.takePendingDraft\(\)"#, in: codeList).count, 1)
        XCTAssertEqual(try occurrences(of: #"takePendingDraft\(\)|takePendingErrorMessage\(\)"#, in: codeList).count, 2)
        XCTAssertEqual(try occurrences(of: #"CodeListCovers\.shared\.codeListAppeared\(\)"#, in: codeList).count, 1)
    }

    func testTheShellsSourcesKeepToTheOneRule() throws {
        let sources = try appSources()
        let boundary = "Vault/CoreBoundary.swift"
        let session = "Vault/VaultSession.swift"
        XCTAssertNotNil(sources[boundary])
        XCTAssertNotNil(sources[session])

        for (path, code) in sources {
            // 1. The core's free functions are named in one file — called,
            //    called through the module's name, or handed on as a
            //    function (`map(parseOtpauth)`). Four of the five names
            //    mean nothing else, and may not appear at all; `generate`
            //    is also a word in a sentence, so it is looked for as a
            //    call and as an argument.
            if path != boundary {
                XCTAssertEqual(
                    try occurrences(of: #"\b(parseOtpauth|validateManualEntry|passphraseStrength|ferrumVersion)\b"#, in: code),
                    [], "\(path) names a free function of the core"
                )
                XCTAssertEqual(
                    try occurrences(of: #"(?<![\w"])generate\s*\("#, in: code), [],
                    "\(path) calls the core's `generate` directly"
                )
                XCTAssertEqual(
                    try occurrences(of: #"[(,=]\s*generate\s*[,)\n]"#, in: code), [],
                    "\(path) hands the core's `generate` on as a function"
                )
            }
            // 2. A handle is made, held, named and opened in one file.
            if path != session {
                XCTAssertEqual(
                    try occurrences(of: #"\bVaultHandle(Protocol)?\b"#, in: code), [],
                    "\(path) names the vault handle"
                )
                XCTAssertEqual(try occurrences(of: #"\bopenVault\b"#, in: code), [], "\(path) opens a vault")
            }
            // 3. Nothing asks an error — or anything else — to describe
            //    itself, and nothing writes to a log.
            XCTAssertEqual(
                try occurrences(
                    of: #"localizedDescription|errorDescription|failureReason|String\(describing:|String\(reflecting:|Mirror\(reflecting:|\bdump\(|\bprint\(|\bdebugPrint\(|NSLog\(|os_log|\bLogger\("#,
                    in: code
                ),
                [], "\(path) describes an error or writes to a log"
            )
            //    Nor is an error put into text: not under `error`, and not
            //    under any other name this file binds one to.
            var names: Set<String> = ["error"]
            names.formUnion(try captures(of: #"catch let (\w+)"#, in: code))
            names.formUnion(try captures(of: #"\.failure\(let (\w+)\)"#, in: code))
            names.formUnion(try captures(of: #"\b([a-z]\w*): (?:any )?(?:Swift\.)?Error\b"#, in: code))
            for name in names.sorted() {
                XCTAssertEqual(
                    try occurrences(of: "\\\\\\(\\s*" + NSRegularExpression.escapedPattern(for: name) + "\\b", in: code),
                    [], "\(path) puts the error it calls `\(name)` into text"
                )
            }
        }
        // The names an error goes by today, so that this list is seen to
        // find some: `error`, and the two a `catch let` binds.
        XCTAssertEqual(try captures(of: #"catch let (\w+)"#, in: try XCTUnwrap(sources[boundary])), ["known"])
        XCTAssertTrue(try captures(of: #"catch let (\w+)"#, in: try XCTUnwrap(sources[session])).contains("brokeOff"))

        // 4. In the session, a handle is called inside the two funnels and
        //    nowhere else: outside them the only thing done to one is
        //    `lock()` (which cannot fail, and so cannot be caught).
        let sessionCode = try XCTUnwrap(sources[session])
        XCTAssertEqual(
            Set(try occurrences(of: #"\bhandle\??\.\w+\("#, in: sessionCode)), ["handle?.lock("],
            "a call on the handle outside onOpenVault/offMainActor"
        )
        XCTAssertEqual(
            try occurrences(of: #"Core\.answering\(FfiVaultError\.self\) \{ try body\(handle\) \}"#, in: sessionCode).count, 2,
            "the two funnels make their call through the rule"
        )
        XCTAssertEqual(try occurrences(of: #"\bbody\(handle\)"#, in: sessionCode).count, 2, "and nowhere without it")
        XCTAssertEqual(
            try occurrences(of: #"Core\.answering\(FfiVaultError\.self\) \{ try storage\.openVault\("#, in: sessionCode).count, 1,
            "the open goes through the rule"
        )
        XCTAssertEqual(try occurrences(of: #"storage\.openVault\("#, in: sessionCode).count, 1)

        // 5. And the rule's own file does nothing with what it catches:
        //    no error is ever bound to a name there.
        let boundaryCode = try XCTUnwrap(sources[boundary])
        XCTAssertEqual(try occurrences(of: #"catch let (?!known as Declared)"#, in: boundaryCode), [])
        XCTAssertEqual(try occurrences(of: #"\berror\b"#, in: boundaryCode.replacingOccurrences(of: "Error", with: "")), [])
    }

    /// A source file of the core, read from the tree next to `ios/`.
    private func coreSource(_ relativePath: String, file: StaticString = #filePath) throws -> String {
        #if targetEnvironment(simulator) || os(macOS)
        let url = URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("core").appendingPathComponent(relativePath)
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            throw sourcesNotRead("the core's sources are not readable from here (\(url.path))")
        }
        return text
        #else
        throw XCTSkip("needs the source tree; run on the Mac or the Simulator")
        #endif
    }

    func testTheCoresFixedTextsTheShellComparesWithAreTheCoresOwn() throws {
        // The shell recognises a failed read-back and the three import
        // limits by comparing an error's text, whole, with its own copy of
        // the core's fixed text (the errors have no cases of their own).
        // A copy can drift. This reads the core's sources and finds each
        // one there, word for word.
        let ffi = try coreSource("ffi/src/vault_handle.rs")
        let vault = try coreSource("vault/src/lib.rs")
        let importer = try coreSource("import/src/lib.rs")
        XCTAssertTrue(ffi.contains("\"\(FailedSave.readBackCoreText)\""), "the read-back failure's text")
        XCTAssertTrue(vault.contains("\"\(ImportLimitRefusal.tooLarge.coreText)\""))
        XCTAssertTrue(vault.contains("\"\(ImportLimitRefusal.tooManyAccounts.coreText)\""))
        XCTAssertTrue(importer.contains("\"\(ImportLimitRefusal.tooManyUnusable.coreText)\""))
    }
}
