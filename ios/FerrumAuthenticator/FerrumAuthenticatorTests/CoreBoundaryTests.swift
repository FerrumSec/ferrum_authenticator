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
//  places with no room for a sentence keep what they last had — and an
//  empty list is drawn as a vault with no accounts only when the latest
//  read of this opening said so, and the Export screens stay on, naming no
//  number, while the list cannot be read; a duplicate check and an
//  export-blocker lookup the core does not answer are not taken for
//  "none".
//
//  **What the tests that read the shell's own sources are, and are not**
//  (`testTheShellsSourcesKeepToTheOneRule` and its neighbours). They are
//  a guard against a mistake made in passing: a new screen that calls the
//  binding directly, describes an error, or presents a sheet without
//  saying so. They are not a proof, and can be written around. What they
//  look for: a free function of the binding named anywhere outside
//  `CoreBoundary.swift` — called, called through the module's name, or
//  handed on as a function; the handle's type, or the opening of a vault,
//  named outside `VaultSession.swift`; an error asked to describe itself
//  (also `.description`, `.debugDescription`), or for what it carries
//  (`.userInfo`); an error put into text — in a raw string too
//  (`#"\#(error)"#`) — under `error` or under any name the same file
//  binds one to: `catch let`, `.failure(let …)`, `case let .failure(…)`, a
//  name declared with an error's type, `case let x as T`, and another name
//  for any of those (`let x = error`, `if let x = error as? T`, `let x =
//  error as NSError`, `let x = error ?? y`), followed as far as it goes; a
//  log call; a write to standard error or standard output (`fputs`,
//  `FileHandle.standardError`, `let h: FileHandle = .standardError`, and
//  their like); a call that stops the app (`fatalError`, `assert`,
//  `precondition` and their kin) with a message that is not one string
//  written out in the source. And the text a declared error carries
//  (`case .Malformed(let detail)`, `case let .Io(text)`, `if case let
//  FfiVaultError.Malformed(detail) = e` — the cases that carry text are
//  read from the generated binding) is held to one use: **compared**,
//  whole (`==`, `!=`, `elementsEqual`), where it is bound, or handed as it
//  is to `EntryFieldLimit.named(inCoreRefusal:)`, whose own body is held
//  to comparing only — nothing else may take that label. Any other use of
//  the name is a failure: returned, shown (`Text(detail)`), passed on,
//  given another name, asked for a property. What they would still miss:
//
//  - a free function reached through another name for it — a `typealias`,
//    a stored closure, a wrapper declared in the boundary file and misused
//    elsewhere;
//  - a handle used without its type being named, by code that is given
//    one — which today can only be the session's own two funnels, whose
//    closures are meant to — or under another name inside the session
//    (`let h = handle`, then `h.listEntries()`);
//  - an error put into text under a name these patterns do not tie to it:
//    one handed through a function first (`let x = wrap(error)`), held in
//    a tuple, a struct or a collection, or bound by a pattern they do not
//    read (a tuple pattern, a nested one, `case .some(.Malformed(let
//    x))`);
//  - an error put into text other than by interpolation — by
//    concatenation, `String(format:)`, or by something it is passed to as
//    `Any`;
//  - a declared error's text reached other than through a pattern that
//    binds it: the generated binding has no accessor for it today, and
//    one added there would not be seen;
//  - anything in a file whose code they do not check: the generated
//    binding (read only to learn which of its errors' cases carry text),
//    and the tests;
//  - a string written over several lines (`"""`), and a string inside an
//    interpolation, which they do not understand: the app has none of the
//    first, and the second can only leave a word of a string standing.
//
//  And what they would refuse wrongly, one day — none of it is in the app
//  today, and each would be met by rewording, not by loosening the rule:
//
//  - any `.description` or `.userInfo` at all, an error's or not (a
//    keyboard notification's `userInfo`, a number's `description`);
//  - `stdout`, `stderr`, `print(` and the like written inside a string, or
//    in a comment after code on the same line;
//  - a name collected as an error's anywhere in a file, which then stands
//    for that error everywhere in it — a second, unrelated `detail` in the
//    same file, interpolated, fails; and a declared error's text bound
//    under a name the file also uses for something else fails at every
//    use of the other;
//  - an argument label read as a declaration of an error-typed name
//    (`f(cause: SomeError.x)` makes `cause` an error's name);
//  - a declared error's text compared in a way other than the three
//    (`switch detail { case "…": }`, `~=`, `hasPrefix`): a use, refused.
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
        /// What the next handle's list holds from its very first read, if
        /// not its one entry: a new phone's vault, with no accounts.
        var nextHandleLists: [FfiEntry]?

        func open() throws -> FakeVaultHandle {
            if nextOpenBreaksOff {
                nextOpenBreaksOff = false
                throw PlantedPanic()
            }
            let handle = FakeVaultHandle(label: "handle \(opened.count + 1)")
            handle.breaksOff = nextHandleBreaksOff
            nextHandleBreaksOff = []
            if let lists = nextHandleLists {
                handle.listed = lists
                nextHandleLists = nil
            }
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
        // After any other call the core broke off — a read of something
        // else, here — the list is read again at the next tick too:
        // nothing is known about what became of the call, and the screen
        // shows the vault as it is then read. Once. (A change is read
        // again at once as well, and has a test of its own below.)
        handle.breaksOff = ["entryOtpauthUri"]
        XCTAssertThrowsError(try session.entryOtpauthUri(id: "x"))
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

        // A read broken off from here on keeps the list, which still
        // holds accounts and is drawn as it is — and says that the latest
        // read did not answer (second review of `dd948fb`: an earlier
        // answer is not enough for the empty state; that has a test of its
        // own below).
        handle.breaksOff = ["listEntries"]
        session.refreshEntries()
        XCTAssertEqual(session.entries, [handle.entry])
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: true))
        XCTAssertEqual(CodeListContent.decide(entries: session.entries, reading: session.entriesReading), .accounts)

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
    func testNoAccountsYetNeedsTheLatestReadToHaveAnsweredSo() async throws {
        // Second review of `dd948fb`, 2026-12-13. A new or restored phone:
        // the core answers "none". The first accounts go in — by hand, by
        // an import, by an import that asked — the save goes through, and
        // the read after it is broken off. The list still held the "none",
        // and it was drawn as "No accounts yet" under "3 added".
        let (session, handles) = makeSession()
        handles.nextHandleLists = []
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]
        let reads = { handle.calls.filter { $0 == "listEntries" }.count }
        let drawn = { CodeListContent.decide(entries: session.entries, reading: session.entriesReading) }
        XCTAssertEqual(session.entries, [])
        XCTAssertEqual(session.entriesReading, .answered)
        XCTAssertEqual(drawn(), .noAccountsYet, "the core has said there are none")

        // 1. The first account, by hand: saved, and the read after it
        //    broken off.
        let draft = try Core.entryDraft(fromLink: FakeVaultHandle.link)
        handle.listed = [handle.entry]
        handle.breaksOff = ["listEntries"]
        XCTAssertEqual(ConfirmEntrySave.addAnyway(draft, in: session), .added, "Confirm entry says it was added")
        XCTAssertEqual(session.entries, [], "the list still holds the earlier answer")
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: true))
        XCTAssertEqual(drawn(), .notRead, "the one sentence — never \"No accounts yet\" over the account just added")
        // Every tick asks again for as long as the core does not answer…
        let readsBeforeTheTicks = reads()
        for tick in 1...3 {
            session.refreshEntriesAfterABrokenOffCall()
            XCTAssertEqual(reads(), readsBeforeTheTicks + tick)
            XCTAssertEqual(drawn(), .notRead)
        }
        // …and once it answers, the rows, and no more asking.
        handle.breaksOff = []
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(session.entries, [handle.entry])
        XCTAssertEqual(session.entriesReading, .answered)
        XCTAssertEqual(drawn(), .accounts)
        let readsOnceAnswered = reads()
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(reads(), readsOnceAnswered)

        // The vault is emptied again, and the core says so: the empty
        // state, because the latest read answered it.
        handle.listed = []
        session.refreshEntries()
        XCTAssertEqual(drawn(), .noAccountsYet)

        // 2. The first accounts, by an import: "3 added" on the import
        //    screen — and not "No accounts yet" on the code list.
        handle.listed = [handle.entry]
        handle.breaksOff = ["listEntries"]
        let imported = try session.importPlainOtpauthList(text: "a list")
        XCTAssertEqual(try imported.outcome.report().added, 3)
        XCTAssertEqual(session.entries, [])
        XCTAssertEqual(drawn(), .notRead)
        handle.breaksOff = []
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(session.entries, [handle.entry])
        XCTAssertEqual(drawn(), .accounts)

        // 3. The same for an import that asked, carried out off the main
        //    actor once the user has chosen.
        handle.listed = []
        session.refreshEntries()
        XCTAssertEqual(drawn(), .noAccountsYet)
        handle.importAsks = [FakeVaultHandle.conflict()]
        guard case .needsChoices(let importId, _, _) = try session.importPlainOtpauthList(text: "a list").outcome else {
            return XCTFail("the import was carried out instead of asking")
        }
        XCTAssertEqual(drawn(), .noAccountsYet, "an import that asks has changed nothing, and nothing is read for it")
        handle.listed = [handle.entry]
        handle.breaksOff = ["listEntries"]
        let resolved = try await session.resolveImport(importId: importId, choices: [.keepBoth])
        XCTAssertEqual(resolved.added, 5)
        XCTAssertEqual(session.entries, [])
        XCTAssertEqual(drawn(), .notRead)
        handle.breaksOff = []
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(drawn(), .accounts)

        // Through all of it the vault stayed open, and nothing was
        // reported as a failure to open.
        XCTAssertTrue(session.isUnlocked)
        XCTAssertNil(session.lastError)
        XCTAssertEqual(handle.lockCallCount, 0)

        // A lock: nothing is known again.
        session.lock()
        XCTAssertEqual(session.entriesReading, .unanswered(brokeOff: false))
        XCTAssertEqual(drawn(), .nothing)
    }

    @MainActor
    func testAChangeTheCoreBreaksOffIsReadAgainAtOnceAndNeverLeftAsNoAccounts() async throws {
        // Review of this round, 2026-12-13. A change the core breaks off
        // after its save went through is in the vault, and only its answer
        // was lost. Over a list the core had said was empty, the list
        // waited for the code list's next tick — up to a second, and the
        // code list's own read on appearing does not come when a pushed
        // screen is popped — and went on being drawn as "No accounts yet"
        // over what had just been added. Every change is now read again at
        // once, before its error goes on.
        let (session, handles) = makeSession()
        handles.nextHandleLists = []
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]
        let reads = { handle.calls.filter { $0 == "listEntries" }.count }
        let drawn = { CodeListContent.decide(entries: session.entries, reading: session.entriesReading) }
        let draft = try Core.entryDraft(fromLink: FakeVaultHandle.link)
        // The core has said there are none.
        let startEmpty = { (name: String) in
            handle.breaksOff = []
            handle.listed = []
            session.refreshEntries()
            XCTAssertEqual(drawn(), .noAccountsYet, name)
        }
        let brokenOff = { (name: String, call: @MainActor () async throws -> Void) async in
            do {
                try await call()
                XCTFail("\(name): the core broke it off and it must not answer")
            } catch {
                XCTAssertTrue(error is CoreBrokeOff, "\(name): \(type(of: error))")
            }
        }

        let changes: [(name: String, call: @MainActor () async throws -> Void)] = [
            ("addEntry", { _ = try session.addEntry(draft: draft) }),
            ("generateHotpCode", { _ = try session.generateHotpCode(entryId: "x") }),
            ("updateEntry", { _ = try session.updateEntry(id: "x", issuer: nil, account: "a", note: nil) }),
            ("setFavorite", { _ = try session.setFavorite(id: "x", favorite: true) }),
            ("reorder", { try session.reorder(orderedIds: ["x"]) }),
            ("deleteEntry", { try session.deleteEntry(id: "x") }),
            ("importGoogleMigration", { _ = try session.importGoogleMigration(migrationUri: "a code") }),
            ("importPlainOtpauthList", { _ = try session.importPlainOtpauthList(text: "a list") }),
            ("importCxf", { _ = try session.importCxf(text: "a file") }),
            ("importAegis", { _ = try session.importAegis(text: "a file") }),
            ("importTwofas", { _ = try session.importTwofas(text: "a file") }),
            ("importEnte", { _ = try session.importEnte(text: "a file") }),
            ("importProton", { _ = try session.importProton(text: "a file") }),
            ("importFerrumvault", { _ = try await session.importFerrumvault(bytes: Data("a file".utf8), passphrase: "p") }),
        ]
        for (name, call) in changes {
            // The change went through in the vault; its answer is broken
            // off. The list is read at once: the account, not "No
            // accounts yet" — and nothing is left for the tick.
            startEmpty(name)
            handle.listed = [handle.entry]
            handle.breaksOff = [name]
            let before = reads()
            await brokenOff(name, call)
            XCTAssertEqual(reads(), before + 1, "\(name): read again at once")
            XCTAssertEqual(session.entries, [handle.entry], name)
            XCTAssertEqual(drawn(), .accounts, name)
            session.refreshEntriesAfterABrokenOffCall()
            XCTAssertEqual(reads(), before + 1, "\(name): and not again at the tick")

            // The read made at once is broken off too: the one sentence,
            // never "No accounts yet" — and the tick keeps asking.
            startEmpty(name)
            handle.listed = [handle.entry]
            handle.breaksOff = [name, "listEntries"]
            await brokenOff(name, call)
            XCTAssertEqual(drawn(), .notRead, name)
            handle.breaksOff = []
            session.refreshEntriesAfterABrokenOffCall()
            XCTAssertEqual(drawn(), .accounts, name)
        }

        // An answer to an import that asked, carried out off the main
        // actor: the same.
        startEmpty("resolveImport")
        handle.importAsks = [FakeVaultHandle.conflict()]
        guard case .needsChoices(let importId, _, _) = try session.importPlainOtpauthList(text: "a list").outcome else {
            return XCTFail("the import was carried out instead of asking")
        }
        handle.importAsks = nil
        handle.listed = [handle.entry]
        handle.heldCallEnding = .brokeOff
        let beforeTheAnswer = reads()
        await brokenOff("resolveImport") { _ = try await session.resolveImport(importId: importId, choices: [.keepBoth]) }
        XCTAssertEqual(reads(), beforeTheAnswer + 1, "resolveImport: read again at once")
        XCTAssertEqual(drawn(), .accounts)

        // A call that only reads changes nothing: it is read again at the
        // next tick, as before, and not at once.
        handle.heldCallEnding = .stoppedByTheLock
        let reading: [(name: String, call: @MainActor () async throws -> Void)] = [
            ("currentCode", { _ = try session.currentCode(entryId: "x") }),
            ("entryOtpauthUri", { _ = try session.entryOtpauthUri(id: "x") }),
            ("findDuplicate", { _ = try session.findDuplicate(draft: draft) }),
            ("entriesBlockingExport", { _ = try session.entriesBlockingExport() }),
        ]
        for (name, call) in reading {
            startEmpty(name)
            handle.breaksOff = [name]
            let before = reads()
            await brokenOff(name, call)
            XCTAssertEqual(reads(), before, "\(name): not read again at once")
            XCTAssertEqual(drawn(), .noAccountsYet, name)
            session.refreshEntriesAfterABrokenOffCall()
            XCTAssertEqual(reads(), before + 1, "\(name): read again at the tick")
        }
        startEmpty("hasChangedSince")
        handle.breaksOff = ["hasChangedSince", "cancelImport"]
        let beforeTheQuietOnes = reads()
        _ = session.hasChangedSince(unixTime: 0)
        session.cancelImport(importId: 1)
        XCTAssertEqual(reads(), beforeTheQuietOnes, "made while a view is drawn, or as an import is let go of")

        // Off the main actor, the list is read again only in the opening
        // the change was made in: a change broken off after the vault
        // locked and opened again reads nothing into the new opening.
        handle.breaksOff = []
        handle.holdsSlowCalls = true
        handle.heldCallEnding = .brokeOff
        let pending = Task { @MainActor in
            try await session.importFerrumvault(bytes: Data("a file".utf8), passphrase: "p")
        }
        await handle.waitUntilInsideSlowCall()
        session.lock()
        let reopened = await session.unlock()
        XCTAssertTrue(reopened)
        let second = handles.opened[1]
        let secondReads = { second.calls.filter { $0 == "listEntries" }.count }
        let readsOfTheNewOpening = secondReads()
        handle.releaseSlowCalls()
        do {
            _ = try await pending.value
            XCTFail("an import made in an opening that has ended must not answer")
        } catch {
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked)
        }
        XCTAssertEqual(secondReads(), readsOfTheNewOpening, "nothing read for the old opening's change")
        XCTAssertTrue(session.isUnlocked)
        XCTAssertNil(session.lastError)
    }

    @MainActor
    func testTheExportScreensGoByTheLatestReadAndStayOnWhileTheListCannotBeRead() async throws {
        // Second review of `dd948fb`, 2026-12-13: with the list failing to
        // read, both export buttons were switched off and the first line
        // counted "0 accounts" — closing the one way to get the accounts
        // out of the app.
        let withoutACount = "One encrypted file with all your accounts.\nOnly your passphrase can open it."
        let enUS = Locale(identifier: "en_US")
        XCTAssertEqual(ExportAccounts.summaryWithoutACount, withoutACount)
        // Android's words (`ExportValidation.summary(null)`), with the line
        // break `s8` has.
        XCTAssertEqual(
            withoutACount.replacingOccurrences(of: "\n", with: " "),
            "One encrypted file with all your accounts. Only your passphrase can open it."
        )

        // The latest read answered: its count, as before — and a vault the
        // core has said is empty keeps both buttons off, as before.
        XCTAssertEqual(
            ExportAccounts.summary(accountCount: 5, reading: .answered, locale: enUS),
            "One encrypted file with all 5 accounts.\nOnly your passphrase can open it."
        )
        XCTAssertEqual(
            ExportAccounts.summary(accountCount: 1, reading: .answered, locale: enUS),
            "One encrypted file with all 1 account.\nOnly your passphrase can open it."
        )
        XCTAssertEqual(
            ExportAccounts.summary(accountCount: 0, reading: .answered, locale: enUS),
            "One encrypted file with all 0 accounts.\nOnly your passphrase can open it."
        )
        XCTAssertTrue(ExportAccounts.isOffered(accountCount: 5, reading: .answered))
        XCTAssertFalse(ExportAccounts.isOffered(accountCount: 0, reading: .answered))
        // It did not: no number — not 0, and not a count held from before
        // a change — and both buttons on.
        for reading in [EntriesReading.unanswered(brokeOff: true), .unanswered(brokeOff: false)] {
            for count in [0, 3] {
                XCTAssertEqual(ExportAccounts.summary(accountCount: count, reading: reading, locale: enUS), withoutACount, "\(reading) \(count)")
                XCTAssertTrue(ExportAccounts.isOffered(accountCount: count, reading: reading), "\(reading) \(count)")
            }
        }

        // With a session whose list the core will not read: the screens
        // offer the export and name no number, and the export itself asks
        // the core — which answers…
        let (session, handles) = makeSession(reauthentications: 3)
        handles.nextHandleBreaksOff = ["listEntries"]
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let handle = handles.opened[0]
        let offered = { ExportAccounts.isOffered(accountCount: session.entries.count, reading: session.entriesReading) }
        let summary = { ExportAccounts.summary(accountCount: session.entries.count, reading: session.entriesReading, locale: enUS) }
        XCTAssertEqual(session.entries, [])
        XCTAssertTrue(offered())
        XCTAssertEqual(summary(), withoutACount)
        let sealed = try await session.exportToPassphrase(passphrase: "correct horse battery staple")
        XCTAssertEqual(sealed, handle.exportedFile)
        let list = try await session.exportOtpauthList()
        XCTAssertEqual(list, FakeVaultHandle.link)
        // …or says its own sentence.
        handle.breaksOff = ["listEntries", "exportCxf"]
        do {
            _ = try await session.exportCxf()
            XCTFail("the export was broken off and must not answer")
        } catch {
            XCTAssertEqual(note(ExportFailureMessage.message(for: error)), "Something went wrong. Try again.")
        }
        _ = note(summary())

        // Once the list is read: the number.
        handle.breaksOff = []
        session.refreshEntriesAfterABrokenOffCall()
        XCTAssertEqual(summary(), "One encrypted file with all 1 account.\nOnly your passphrase can open it.")
        XCTAssertTrue(offered())
        // A list held from an earlier answer, with the latest read broken
        // off: no number either.
        handle.breaksOff = ["listEntries"]
        session.refreshEntries()
        XCTAssertEqual(session.entries.count, 1)
        XCTAssertEqual(summary(), withoutACount)
        XCTAssertTrue(offered())

        // And a vault the core has said is empty: both off, as before.
        handle.breaksOff = []
        handle.listed = []
        session.refreshEntries()
        XCTAssertFalse(offered())
        XCTAssertEqual(summary(), "One encrypted file with all 0 accounts.\nOnly your passphrase can open it.")
        XCTAssertTrue(session.isUnlocked)
        assertNothingOfThePanicWasSaid()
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

    /// Writing to standard error or standard output other than by `print`
    /// (which rule 3 refuses on its own): the C library's writers, the
    /// streams and descriptors by name, `FileHandle`'s however it is
    /// reached (`FileHandle.standardError`, `let h: FileHandle =
    /// .standardError`), the system log.
    private static let standardStreamWrites =
        #"\b(fputs|fprintf|vfprintf|fwrite|puts|perror|syslog|CFShow)\s*\(|\bstderr\b|\bstdout\b|STDERR_FILENO|STDOUT_FILENO|\.\s*standard(Error|Output)\b|FileHandle\s*\(\s*fileDescriptor:|\bwrite\s*\(\s*[12]\s*,"#

    /// Where `code` binds a declared error's text to a name — the payload
    /// of one of the cases that carry text (`textCases`):
    /// `.Malformed(let detail)`, `FfiVaultError.Io(let text)`, `case let
    /// .Io(text)`, `if case let FfiVaultError.Malformed(detail) = e`. The
    /// names, and where each binding pattern is in `code`.
    private func textPayloadBindings(
        in code: String, textCases: Set<String>
    ) throws -> (names: Set<String>, patterns: [NSRange]) {
        var names: Set<String> = []
        var patterns: [NSRange] = []
        let whole = NSRange(code.startIndex..., in: code)
        let text = code as NSString
        // `.Case(let x)`, `.Case(label: let x, let y)`.
        let bound = try NSRegularExpression(pattern: #"\.([A-Z]\w*)\(([^()]*)\)"#)
        for match in bound.matches(in: code, range: whole) where textCases.contains(text.substring(with: match.range(at: 1))) {
            let here = try captures(of: #"\b(?:let|var)\s+(\w+)"#, in: text.substring(with: match.range(at: 2)))
            if !here.isEmpty {
                names.formUnion(here)
                patterns.append(match.range)
            }
        }
        // `case let .Case(x)`, `case let Type.Case(label: x, y)`.
        let caseLet = try NSRegularExpression(pattern: #"\bcase\s+(?:let|var)\s+(?:\w+\.)*\.?([A-Z]\w*)\(([^()]*)\)"#)
        for match in caseLet.matches(in: code, range: whole) where textCases.contains(text.substring(with: match.range(at: 1))) {
            for part in text.substring(with: match.range(at: 2)).split(separator: ",") {
                let name = part.split(separator: ":").last.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
                if !name.isEmpty, name != "_", name.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" }) {
                    names.insert(name)
                }
            }
            patterns.append(match.range)
        }
        return (names, patterns)
    }

    /// Every name `code` binds an error to — or a declared error's text —
    /// as far as these patterns can tell:
    ///
    /// - `error`;
    /// - `catch let x`, `.failure(let x)`, `case let .failure(x)`;
    /// - a name declared with an error's type: `_ x: Error`, `x: any
    ///   Error`, `x: NSError`, `x: FfiVaultError?` (a type whose name ends
    ///   in `Error`);
    /// - `case let x as T`;
    /// - a declared error's text (`textPayloadBindings`);
    /// - another name for any of those, followed until nothing new turns
    ///   up: `let x = error`, `let x = error as NSError`, `if let x =
    ///   error as? FfiVaultError`, `guard let x = (error as? T) else`,
    ///   `let x = error ?? fallback`.
    private func errorNames(in code: String, textCases: Set<String>) throws -> Set<String> {
        var names: Set<String> = ["error"]
        names.formUnion(try captures(of: #"\bcatch (?:let|var) (\w+)"#, in: code))
        names.formUnion(try captures(of: #"\.failure\(\s*(?:let|var)\s+(\w+)\s*\)"#, in: code))
        names.formUnion(try captures(of: #"\b(?:let|var)\s+\.failure\(\s*(\w+)\s*\)"#, in: code))
        names.formUnion(
            try captures(of: #"\b([a-z]\w*)\s*:\s*(?:any |some )?(?:Swift\.|Foundation\.)?(?:[A-Z]\w*)?Error\b"#, in: code)
        )
        names.formUnion(try captures(of: #"\bcase (?:let|var) (\w+) as\b"#, in: code))
        names.formUnion(try textPayloadBindings(in: code, textCases: textCases).names)
        let rebinding =
            #"\b(?:let|var)\s+(\w+)(?:\s*:\s*[\w.?!]+)?\s*=\s*\(*\s*(\w+)\s*(?=\)|\bas\b|\?\?|,|\{|;|\belse\b|$)"#
        while true {
            let more = try allGroups(of: rebinding, in: code, options: .anchorsMatchLines)
                .filter { names.contains($0[1]) && !names.contains($0[0]) }
                .map { $0[0] }
            if more.isEmpty { return names }
            names.formUnion(more)
        }
    }

    /// `code` with the inside of every string literal, and every comment
    /// that follows code on a line, made spaces — the same length, so that
    /// a place in it is the same place in `code`. (A string written over
    /// several lines, `"""`, is not understood; the app has none.)
    private func blankingStringsAndComments(_ code: String) throws -> String {
        let text = NSMutableString(string: code)
        for (pattern, isString) in [(#""(?:[^"\\\n]|\\.)*""#, true), (#"//[^\n]*"#, false)] {
            let expression = try NSRegularExpression(pattern: pattern)
            for match in expression.matches(in: text as String, range: NSRange(location: 0, length: text.length)).reversed() {
                let blanked = isString
                    ? NSRange(location: match.range.location + 1, length: max(0, match.range.length - 2))
                    : match.range
                text.replaceCharacters(in: blanked, with: String(repeating: " ", count: blanked.length))
            }
        }
        return text as String
    }

    /// The app's functions that take a declared error's text and only
    /// compare it, by how they are called. A text may be handed to one of
    /// these and to nothing else; `testTheShellsSourcesKeepToTheOneRule`
    /// holds each to comparing only. One today.
    private static let comparators: [(call: String, label: String, declaredIn: String)] = [
        (#"\bEntryFieldLimit\s*\.\s*named\s*\(\s*inCoreRefusal\s*:\s*"#, "inCoreRefusal", "Vault/EntryFieldLimit.swift"),
    ]

    /// Each use of one of `names` in `code` (strings and comments already
    /// blanked) that is not a comparison of it, whole: `==`, `!=`,
    /// `elementsEqual`, or handing it as it is to one of `comparators`.
    /// Uses inside `bindings` (where the name is bound) are not uses.
    private func usesOtherThanComparing(
        _ names: Set<String>, in code: String, bindings: [NSRange],
        comparators: [(call: String, label: String, declaredIn: String)] = comparators
    ) throws -> [String] {
        var found: [String] = []
        let text = code as NSString
        let whole = NSRange(location: 0, length: text.length)
        for name in names.sorted() {
            let n = NSRegularExpression.escapedPattern(for: name)
            var shapes = [
                #"(?<![\w.$])("# + n + #")\s*(?:==|!=)(?!=)"#,
                #"(?<![=!<>])(?:==|!=)\s*("# + n + #")\b(?!\s*\.)"#,
                #"(?<![\w.$])("# + n + #")(?:\.utf8)?\.elementsEqual\("#,
                #"\.elementsEqual\(\s*("# + n + #")(?:\.utf8)?\s*\)"#,
            ]
            shapes += comparators.map { $0.call + "(" + n + #")\s*\)"# }
            var allowed = bindings
            for shape in shapes {
                allowed += try NSRegularExpression(pattern: shape).matches(in: code, range: whole).map { $0.range(at: 1) }
            }
            for match in try NSRegularExpression(pattern: #"(?<![\w.$])"# + n + #"\b"#).matches(in: code, range: whole) {
                let at = match.range
                guard !allowed.contains(where: { NSIntersectionRange($0, at).length == at.length }) else { continue }
                found.append("`\(name)`: " + text.substring(with: text.lineRange(for: at)).trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }
        return found
    }

    /// What is wrong with the comparators (`comparators`): each must be
    /// declared once, in its file, as `func …(label name: String)` with a
    /// body that uses `name` only to compare it; and no other declaration
    /// in the app may take its label, so that a call by it reaches it and
    /// nothing else.
    private func comparatorFindings(in sources: [String: String]) throws -> [String] {
        var found: [String] = []
        for comparator in Self.comparators {
            let label = NSRegularExpression.escapedPattern(for: comparator.label)
            var declarations = 0
            for (path, code) in sources.sorted(by: { $0.key < $1.key }) {
                let blank = try blankingStringsAndComments(code)
                // Any parameter, case or stored value by the label.
                declarations += try occurrences(of: #"[(,]\s*"# + label + #"\s+\w+\s*:"#, in: blank).count
                declarations += try occurrences(of: #"[(,]\s*"# + label + #"\s*:\s*[A-Z\[(]"#, in: blank).count
                declarations += try occurrences(of: #"\b(?:let|var|case)\s+"# + label + #"\b"#, in: blank).count
                guard path == comparator.declaredIn else { continue }
                let text = blank as NSString
                let declaration = try NSRegularExpression(
                    pattern: #"\bfunc\s+\w+\s*\(\s*"# + label + #"\s+(\w+)\s*:\s*String\s*\)[^{\n]*\{"#
                )
                let matches = declaration.matches(in: blank, range: NSRange(location: 0, length: text.length))
                guard matches.count == 1, let match = matches.first else {
                    found.append("\(comparator.label): not declared once in \(path) as a function of one String")
                    continue
                }
                let parameter = text.substring(with: match.range(at: 1))
                var depth = 1
                var index = match.range.location + match.range.length
                let bodyStart = index
                while index < text.length, depth > 0 {
                    switch text.character(at: index) {
                    case 0x7B: depth += 1
                    case 0x7D: depth -= 1
                    default: break
                    }
                    index += 1
                }
                let body = text.substring(with: NSRange(location: bodyStart, length: max(0, index - 1 - bodyStart)))
                found += try usesOtherThanComparing([parameter], in: body, bindings: [], comparators: [])
                    .map { "\(comparator.label) does more than compare: \($0)" }
            }
            if declarations != 1 {
                found.append("\(comparator.label): \(declarations) declarations take this label, not the one comparator")
            }
        }
        return found
    }

    /// The calls that stop the app with a message — which goes to standard
    /// error, and into the crash report — where the message is not one
    /// string written out in the source, with nothing put into it:
    /// `fatalError(x)`, `assertionFailure(x)`, `preconditionFailure(x)`,
    /// `assert(c, x)`, `precondition(c, x)`.
    private func crashMessagesNotWrittenOut(in code: String) throws -> [String] {
        var found: [String] = []
        let blank = try blankingStringsAndComments(code)
        let blankText = blank as NSString
        let text = code as NSString
        let calls = try NSRegularExpression(
            pattern: #"(?<![\w.])(fatalError|assertionFailure|preconditionFailure|assert|precondition)\s*\("#
        )
        for match in calls.matches(in: blank, range: NSRange(location: 0, length: blankText.length)) {
            let name = blankText.substring(with: match.range(at: 1))
            let message = (name == "assert" || name == "precondition") ? 1 : 0
            let arguments = topLevelArguments(of: blankText, openingAt: match.range.location + match.range.length - 1)
            guard arguments.count > message else { continue }
            let written = text.substring(with: arguments[message]).trimmingCharacters(in: .whitespacesAndNewlines)
            if (try occurrences(of: #"^"(?:[^"\\\n]|\\[^(#\n])*"$"#, in: written)).isEmpty {
                found.append("\(name)(…): " + written)
            }
        }
        return found
    }

    /// Where the arguments of the call whose `(` is at `open` are, split
    /// at its own commas — not at those inside brackets or inside a string
    /// literal.
    private func topLevelArguments(of text: NSString, openingAt open: Int) -> [NSRange] {
        var arguments: [NSRange] = []
        var start = open + 1
        var depth = 0
        var inString = false
        var index = open + 1
        while index < text.length {
            let c = text.character(at: index)
            if inString {
                if c == 0x5C { index += 2; continue }   // a backslash and what it escapes
                if c == 0x22 { inString = false }
                index += 1
                continue
            }
            switch c {
            case 0x22: inString = true
            case 0x28, 0x5B, 0x7B: depth += 1
            case 0x29, 0x5D, 0x7D:
                if depth == 0 {
                    let last = NSRange(location: start, length: index - start)
                    if !arguments.isEmpty || !text.substring(with: last).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        arguments.append(last)
                    }
                    return arguments
                }
                depth -= 1
            case 0x2C where depth == 0:
                arguments.append(NSRange(location: start, length: index - start))
                start = index + 1
            default: break
            }
            index += 1
        }
        return arguments
    }

    /// Everything rule 3 of `testTheShellsSourcesKeepToTheOneRule` finds
    /// wrong in one file, said for a failure message; nothing when it
    /// keeps to the rule.
    private func errorTextFindings(in code: String, textCases: Set<String>) throws -> [String] {
        var found: [String] = []
        // Nothing asks an error — or anything else — to describe itself,
        // or hands over what an error carries (`.userInfo`), and nothing
        // writes to a log.
        found += try occurrences(of: Self.describingOrLogging, in: code).map { "describes or logs: \($0)" }
        // Nor is an error put into text — nor a declared error's text: not
        // under `error`, and not under any other name this file binds one
        // to (`errorNames`); in a raw string (`#"\#(error)"#`) either.
        for name in try errorNames(in: code, textCases: textCases).sorted() {
            found += try occurrences(
                of: ##"\\#*\(\s*\(*\s*"## + NSRegularExpression.escapedPattern(for: name) + #"\b"#, in: code
            ).map { "puts `\(name)` into text: \($0)" }
        }
        // Nothing writes to standard error or standard output — by `print`
        // (refused above) or any other way — or stops the app with a
        // message that is not written out in the source.
        found += try occurrences(of: Self.standardStreamWrites, in: code).map { "writes to a standard stream: \($0)" }
        found += try crashMessagesNotWrittenOut(in: code).map { "stops the app with a message not written out: \($0)" }
        // And a declared error's text is compared, whole, where it is
        // bound, or handed as it is to a function that only compares it
        // (`comparators`) — never shown, kept, passed on, or given
        // another name.
        let blank = try blankingStringsAndComments(code)
        let payloads = try textPayloadBindings(in: blank, textCases: textCases)
        found += try usesOtherThanComparing(payloads.names, in: blank, bindings: payloads.patterns)
            .map { "uses a declared error's text other than to compare it: \($0)" }
        return found
    }

    /// Rule 3's words that describe an error, or anything, or write to a
    /// log.
    private static let describingOrLogging =
        #"localizedDescription|errorDescription|failureReason|localizedFailureReason|recoverySuggestion|localizedRecoverySuggestion|\.description\b|\.debugDescription\b|\.userInfo\b|String\(describing:|String\(reflecting:|Mirror\(reflecting:|\bdump\(|\bprint\(|\bdebugPrint\(|NSLog\(|os_log|\bLogger\("#

    /// Every capture group of every match of `pattern`, in order.
    private func allGroups(
        of pattern: String, in code: String, options: NSRegularExpression.Options = []
    ) throws -> [[String]] {
        let expression = try NSRegularExpression(pattern: pattern, options: options)
        let range = NSRange(code.startIndex..., in: code)
        return expression.matches(in: code, range: range).map { match in
            (1..<match.numberOfRanges).map { index in
                Range(match.range(at: index), in: code).map { String(code[$0]) } ?? ""
            }
        }
    }

    /// The generated binding, read from the tree next to the app.
    private func generatedBinding(file: StaticString = #filePath) throws -> String {
        #if targetEnvironment(simulator) || os(macOS)
        let url = URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Generated").appendingPathComponent("ferrum_ffi.swift")
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            throw sourcesNotRead("the generated binding is not readable from here (\(url.path))")
        }
        return text
        #else
        throw XCTSkip("needs the source tree; run on the Mac or the Simulator")
        #endif
    }

    /// The declared errors' cases that carry text — `Malformed(String)`,
    /// `Io(String)` and the like — read from the generated binding, so
    /// that a case added there is covered here without anyone adding it.
    /// In the binding, only an error's cases are named in UpperCamelCase.
    private func textCarryingErrorCases() throws -> Set<String> {
        var cases: Set<String> = []
        for groups in try allGroups(of: #"\bcase ([A-Z]\w*)\(([^)]*)\)"#, in: try generatedBinding())
        where !(try occurrences(of: #"\bString\b"#, in: groups[1])).isEmpty {
            cases.insert(groups[0])
        }
        return cases
    }

    func testTheExportScreensCountIsWrittenForTheLocaleAsItAlwaysWas() {
        // Review of this round, 2026-12-13: the line used to be a
        // `LocalizedStringKey` literal, whose number SwiftUI writes with
        // the locale's grouping; made a plain `String`, "all 1,234
        // accounts" became "all 1234 accounts". The same output as before,
        // in two locales that group differently.
        let rest = ".\nOnly your passphrase can open it."
        for (locale, one, many) in [
            ("en_US", "all 1 account", "all 1,234 accounts"),
            ("de_DE", "all 1 account", "all 1.234 accounts"),
        ] {
            XCTAssertEqual(
                ExportAccounts.summary(accountCount: 1, reading: .answered, locale: Locale(identifier: locale)),
                "One encrypted file with " + one + rest, locale
            )
            XCTAssertEqual(
                ExportAccounts.summary(accountCount: 1234, reading: .answered, locale: Locale(identifier: locale)),
                "One encrypted file with " + many + rest, locale
            )
            // And what the old literal's interpolation produced, as
            // `String(localized:)` builds it from the same kind of key.
            XCTAssertEqual(
                ExportAccounts.summary(accountCount: 1234, reading: .answered, locale: Locale(identifier: locale)),
                String(format: "One encrypted file with all %lld accounts.\nOnly your passphrase can open it.",
                       locale: Locale(identifier: locale), 1234),
                locale
            )
        }
    }

    func testTheExportScreensAskExportAccountsAboutTheListAndNothingElse() throws {
        // The two Export screens are SwiftUI views, which these tests do
        // not draw. What they make of the list — the count, and whether
        // the buttons are on — is `ExportAccounts`, tested above; this
        // holds them to asking it, with the reading, and to reading
        // nothing else of the list (second review of `dd948fb`: they read
        // `session.entries.isEmpty` and `.count`).
        let sources = try appSources()
        let asked = #"ExportAccounts\.(summary|isOffered)\(accountCount: session\.entries\.count, reading: session\.entriesReading(?:, locale: locale)?\)"#
        for (path, summaries, offers) in [("Export/ExportView.swift", 1, 1), ("Export/PlainTextExportView.swift", 0, 1)] {
            let code = try XCTUnwrap(sources[path], path)
            let calls = try captures(of: asked, in: code)
            XCTAssertEqual(calls.filter { $0 == "summary" }.count, summaries, path)
            XCTAssertEqual(calls.filter { $0 == "isOffered" }.count, offers, path)
            XCTAssertEqual(
                try occurrences(of: #"session\.entries\b"#, in: code).count,
                calls.count + (path == "Export/ExportView.swift" ? 1 : 0),
                "\(path): the list is read only to ask `ExportAccounts` (and, on the Export screen, to name the accounts in the way of an export)"
            )
        }
        let exportView = try XCTUnwrap(sources["Export/ExportView.swift"])
        XCTAssertEqual(try occurrences(of: #"\.disabled\(isExporting \|\| !exportIsOffered\)"#, in: exportView).count, 1)
        XCTAssertEqual(try occurrences(of: #"\.disabled\(!exportIsOffered\)"#, in: exportView).count, 1)
        XCTAssertEqual(try occurrences(of: #"entries: session\.entries\b"#, in: exportView).count, 1, "the blockers' names")
        // The count is written for the screen's own locale, as `Text`
        // wrote it when the line was a localized literal.
        XCTAssertEqual(try occurrences(of: #", locale: locale\)"#, in: exportView).count, 1)
        XCTAssertEqual(try occurrences(of: #"@Environment\(\\\.locale\) private var locale\b"#, in: exportView).count, 1)
    }

    func testTheOneRuleRefusesTheSpellingsItClaimsAndPassesWhatTheAppDoes() throws {
        // The spellings the second review of this round found the rule let
        // through (the reviewer ran its patterns on samples), and the
        // rule's older ones: each, alone in a file, must be refused. The
        // controls are what the app does today, and must pass.
        let textCases = try textCarryingErrorCases()
        let refused: [String] = [
            #"switch result { case let .failure(problem): return "failed: \(problem)" }"#,
            #"switch result { case .failure(let problem): return "failed: \(problem)" }"#,
            #"if case let FfiVaultError.Malformed(detail) = e { return "x \(detail)" }"#,
            ##"let s = #"failed: \#(error)"#"##,
            ###"let s = ##"failed: \##(error)"##"###,
            "let shown = error ?? fallback\nreturn \"\\(shown)\"",
            "do { try f() } catch let problem { return \"\\(problem)\" }",
            "if let e = error as? FfiVaultError { return \"\\(e)\" }",
            "let h: FileHandle = .standardError",
            "FileHandle.standardError.write(data)",
            "fputs(text, stderr)",
            "fatalError(message)",
            "fatalError(\"x \\(y)\")",
            "precondition(ok, message)",
            "assert(ok, message)",
            "assertionFailure(message)",
            "preconditionFailure(message)",
            "_ = error.localizedDescription",
            "_ = note.userInfo",
            "switch e { case .Malformed(let refusal): return refusal\ndefault: return nil }",
            "switch e { case .Malformed(let detail): Text(detail)\ndefault: EmptyView() }",
            "if case .Malformed(let detail) = e { let shown = detail }",
            "if case .Malformed(let detail) = e { return detail.count == 3 }",
            "if case .Malformed(let detail) = e { return EntryFieldLimit.named(inCoreRefusal: detail + \"x\") }",
            "if case let .Io(text) = e { label = text }",
            "if case .Malformed(let refusal) = e, EntryFieldLimit.other(inCoreRefusal: refusal) == nil {}",
        ]
        for sample in refused {
            XCTAssertNotEqual(try errorTextFindings(in: sample, textCases: textCases), [], sample)
        }
        let passed: [String] = [
            "if case .Malformed(let refusal) = vaultError, EntryFieldLimit.named(inCoreRefusal: refusal) == nil {}",
            "switch e { case .Malformed(let text): return text == readBackCoreText\ndefault: return false }",
            "switch e { case .Malformed(let detail), .CxfMalformed(let detail):\n"
                + "guard let limit = Self.allCases.first(where: { $0.coreText == detail }) else { return nil }\n"
                + "default: return nil }",
            "case .PassphraseTooShort(let min, let got): return \"at least \\(min) — \\(got)\"",
            "fatalError(\"PrivacyCoverWindow is only ever created in code\")",
            "assert(count > 0)",
            "let nsError = error as NSError\nif nsError.domain == NSCocoaErrorDomain {}",
        ]
        for sample in passed {
            XCTAssertEqual(try errorTextFindings(in: sample, textCases: textCases), [], sample)
        }

        // The one function a declared error's text may be handed to: it
        // only compares, and nothing else takes its label.
        let comparator = "Vault/EntryFieldLimit.swift"
        let compares = "static func named(inCoreRefusal text: String) -> EntryFieldLimit? {\n"
            + "    allCases.first { $0.coreRefusal.utf8.elementsEqual(text.utf8) }\n}"
        XCTAssertEqual(try comparatorFindings(in: [comparator: compares]), [])
        let keeps = "static func named(inCoreRefusal text: String) -> EntryFieldLimit? {\n"
            + "    last = text\n    return allCases.first { $0.coreRefusal == text }\n}"
        XCTAssertNotEqual(try comparatorFindings(in: [comparator: keeps]), [])
        for elsewhere in [
            "func show(inCoreRefusal text: String) { label = text }",
            "struct Shown { let inCoreRefusal: String }",
            "enum Shown { case named(inCoreRefusal: String) }",
        ] {
            XCTAssertNotEqual(
                try comparatorFindings(in: [comparator: compares, "Other.swift": elsewhere]), [], elsewhere
            )
        }
        XCTAssertEqual(try comparatorFindings(in: [:]).count, 1, "a comparator that is not declared at all")
    }

    func testTheShellsSourcesKeepToTheOneRule() throws {
        let sources = try appSources()
        let textCases = try textCarryingErrorCases()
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
            //    itself, or hands over what an error carries, or writes to
            //    a log or a standard stream, or puts an error or a declared
            //    error's text into text, or stops the app with a message it
            //    did not write out; and a declared error's text is only
            //    ever compared (`errorTextFindings`).
            XCTAssertEqual(try errorTextFindings(in: code, textCases: textCases), [], path)
        }
        XCTAssertEqual(try comparatorFindings(in: sources), [])
        // The names an error goes by today, so that each way of finding
        // one is seen to find some: `error`; the two a `catch let` binds;
        // a cast (`if let vaultError = error as? FfiVaultError`, `let
        // nsError = error as NSError`, read for its domain and code only);
        // and a declared error's text (`case .Malformed(let refusal)`).
        // The binding's numbers are not text: `PassphraseTooShort(let min,
        // let got)` is put into a sentence, and may be.
        XCTAssertEqual(try captures(of: #"catch let (\w+)"#, in: try XCTUnwrap(sources[boundary])), ["known"])
        XCTAssertTrue(try captures(of: #"catch let (\w+)"#, in: try XCTUnwrap(sources[session])).contains("brokeOff"))
        XCTAssertTrue(textCases.isSuperset(of: ["Malformed", "Io", "InvalidSecret", "CxfMalformed"]), "\(textCases.sorted())")
        XCTAssertTrue(textCases.isDisjoint(with: ["PassphraseTooShort", "WrongNumberOfChoices", "Locked", "Tampered"]))
        let failureMessage = try errorNames(in: try XCTUnwrap(sources["Vault/VaultFailureMessage.swift"]), textCases: textCases)
        XCTAssertTrue(failureMessage.isSuperset(of: ["vaultError", "parseError", "refusal", "text"]), "\(failureMessage.sorted())")
        let exportView = try errorNames(in: try XCTUnwrap(sources["Export/ExportView.swift"]), textCases: textCases)
        XCTAssertTrue(exportView.contains("nsError"), "\(exportView.sorted())")
        let importFailure = try errorNames(in: try XCTUnwrap(sources["Import/ImportFailureMessage.swift"]), textCases: textCases)
        XCTAssertTrue(importFailure.isSuperset(of: ["vaultError", "detail"]), "\(importFailure.sorted())")
        let fileError = try errorNames(in: try XCTUnwrap(sources["Vault/VaultFileErrorMessage.swift"]), textCases: textCases)
        XCTAssertTrue(fileError.isDisjoint(with: ["min", "got"]), "\(fileError.sorted())")
        XCTAssertTrue(fileError.contains("refusal"), "\(fileError.sorted())")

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
