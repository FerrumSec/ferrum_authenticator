//
//  DeepLinkHoldTests.swift
//  FerrumAuthenticatorTests
//
//  A link that arrives while an import is asking which accounts to keep is
//  held until the questions are done (owner's decision, 2026-12-13: "hold
//  the link"; iOS changes to match Android). It used to open at once, on
//  top of the choices screen — which covered that screen and so ended the
//  import.
//
//  Held here, with the real core where an import is involved: the link is
//  not handed over while the questions are up, and the import is still
//  waiting in the core, untouched; it is handed over, once, when they are
//  done — answered, backed out of, wiped by a lock, or gone with their
//  holder; a second link takes the first one's place; and a lock leaves
//  the link held, as it does a link that arrived while the app was locked.
//
//  This is the questions' part of the rule, and the holder's alone: there
//  is no starting screen in these tests. A link waits for two more things
//  — an import call that is in the core, and what came of an import being
//  on the screen that started it — and those, with the hand-over from the
//  questions to the screen that shows their result, are held in
//  `ImportDeskTests`.
//
//  And a link is taken only when Confirm entry can be seen (review,
//  2026-12-13): while Settings, a sheet or the system's file picker covers
//  the code list's stack it stays with the coordinator — where a lock
//  keeps it — and is handed over when the last cover goes, or to the code
//  list that comes on after an unlock (`CodeListCovers`).
//
//  What is not here, because it is drawing: that the code list asks again
//  when the hold ends (one `onChange`), that each sheet reports itself as
//  it goes up and comes down (`coveringTheCodeList(while:)` — that each
//  has one is in `CoreBoundaryTests`), and where Confirm entry then lands.
//  Those are checks on a device.
//

import XCTest
@testable import FerrumAuthenticator

final class DeepLinkHoldTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!
    private static let link = URL(string: "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example")!
    private static let secondLink = URL(string: "otpauth://totp/Other:sam?secret=GEZDGNBVGY3TQOJQ&issuer=Other")!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("DeepLinkHoldTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    @MainActor
    private final class Counter {
        var value = 0
    }

    // MARK: The flag

    @MainActor
    func testTheQuestionsAreUpWhileAnyHolderHasAnImportThatHasNotEnded() {
        let activity = ImportActivity()
        XCTAssertFalse(activity.holdsLinks)
        let first = UUID()
        let second = UUID()
        activity.report(first, hasQuestions: true)
        XCTAssertTrue(activity.holdsLinks)
        activity.report(second, hasQuestions: true)
        activity.report(first, hasQuestions: false)
        XCTAssertTrue(activity.holdsLinks, "the other holder's are still up")
        activity.report(first, hasQuestions: false)
        activity.report(second, hasQuestions: false)
        XCTAssertFalse(activity.holdsLinks)
        // Saying "none" for a holder that had none changes nothing.
        activity.report(UUID(), hasQuestions: false)
        XCTAssertFalse(activity.holdsLinks)
    }

    @MainActor
    func testAHolderReportsItsQuestionsThroughEveryPhaseOfAnImport() async {
        let activity = ImportActivity()
        let registry = SecretHolderRegistry()
        let waiting = WaitingImports(registry: registry, activity: activity)
        func hold() -> SecretToken {
            let settings = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
            return waiting.hold(
                WaitingImport(
                    importId: 1,
                    conflicts: [FfiImportConflict(
                        entryId: "x", issuer: "Example", account: "alex", onPhone: settings, inFile: settings,
                        differs: [.note], fileNote: "n"
                    )],
                    rest: FfiImportForecast(toAdd: 0, toSkip: 0), onEnd: { _ in }
                ),
                dropInCore: {}
            )
        }
        XCTAssertFalse(activity.holdsLinks)

        // Choosing, being carried out, and carried out.
        let answered = hold()
        XCTAssertTrue(activity.holdsLinks, "choosing")
        XCTAssertTrue(waiting.beginResolve(answered))
        XCTAssertTrue(activity.holdsLinks, "being carried out")
        waiting.resolved(answered, .success(FfiMergeReport(added: 1, updated: 0, skipped: 0)))
        XCTAssertFalse(activity.holdsLinks, "answered: done, though its screen has yet to go")

        // Backed out of: its route gone, then the screen.
        let backedOut = hold()
        _ = waiting.appeared(backedOut, place: .onTop)
        _ = waiting.settle(backedOut, place: .absent)
        XCTAssertTrue(activity.holdsLinks, "still sliding away")
        _ = waiting.disappeared(backedOut, place: .absent)
        XCTAssertFalse(activity.holdsLinks, "backed out of: done")

        // A lock.
        _ = hold()
        XCTAssertTrue(activity.holdsLinks)
        registry.wipeAll()
        XCTAssertFalse(activity.holdsLinks, "wiped by the lock")

        // The holder itself gone, with an import still in it.
        var gone: WaitingImports? = WaitingImports(registry: registry, activity: activity)
        let settings = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
        _ = gone?.hold(
            WaitingImport(
                importId: 2,
                conflicts: [FfiImportConflict(
                    entryId: "x", issuer: nil, account: "a", onPhone: settings, inFile: settings, differs: [.note], fileNote: "n"
                )],
                rest: FfiImportForecast(toAdd: 0, toSkip: 0), onEnd: { _ in }
            ),
            dropInCore: {}
        )
        XCTAssertTrue(activity.holdsLinks)
        gone = nil
        for _ in 0..<500 where activity.holdsLinks {
            await Task.yield()
        }
        XCTAssertFalse(activity.holdsLinks, "its questions go with it")
    }

    // MARK: The link

    @MainActor
    func testALinkIsHandedOverOnceAndAtOnceWhenNoQuestionsAreUp() throws {
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
        XCTAssertFalse(coordinator.isHoldingLinks)
        XCTAssertNil(coordinator.takePendingDraft())

        coordinator.handle(url: Self.link)
        let draft = try XCTUnwrap(coordinator.takePendingDraft())
        XCTAssertEqual(draft.account, "alex")
        XCTAssertNil(coordinator.takePendingDraft(), "once")
        XCTAssertNil(coordinator.pendingDraft)
    }

    @MainActor
    func testALinkThatArrivesWhileAnImportAsksWaitsAndTheImportIsLeftAlone() async throws {
        // The real core, a real import that asks, and the holder the
        // Import screen owns.
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: 1)
        let registry = SecretHolderRegistry()
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(
                presence: .complete, unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
            ),
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage, secrets: registry
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        let activity = ImportActivity()
        let coordinator = DeepLinkCoordinator(activity: activity)
        let waiting = WaitingImports(registry: registry, activity: activity)
        let list = "otpauth://totp/Example%200:user0%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%200&digits=8"
        guard case .needsChoices(let importId, let conflicts, let rest) =
            try session.importPlainOtpauthList(text: list).outcome
        else { return XCTFail("the import was carried out instead of asking") }
        var heard: [ImportChoicesEnd] = []
        let token = waiting.hold(
            WaitingImport(importId: importId, conflicts: conflicts, rest: rest, onEnd: { heard.append($0) }),
            dropInCore: session.dropOfImport(importId)
        )
        _ = waiting.appeared(token, place: .onTop)
        XCTAssertTrue(coordinator.isHoldingLinks)

        // The link arrives.
        coordinator.handle(url: Self.link)

        XCTAssertNil(coordinator.takePendingDraft(), "held")
        XCTAssertNil(coordinator.takePendingErrorMessage())
        XCTAssertEqual(coordinator.pendingDraft?.account, "alex", "and kept")
        // The import: not ended, not covered, not replaced.
        XCTAssertEqual(waiting.phase(of: token), .choosing)
        XCTAssertEqual(waiting.settle(token, place: .onTop), .nothing)
        XCTAssertTrue(waiting.coreIsStillToBeTold(token))
        XCTAssertEqual(heard, [])
        XCTAssertEqual(session.entries.map(\.digits), [6], "nothing imported, nothing lost")

        // The questions are answered — which only works if the core is
        // still holding the import.
        await waiting.resolve(token, choices: [.useFile], in: session)
        XCTAssertEqual(heard, [.imported(FfiMergeReport(added: 0, updated: 1, skipped: 0))])
        XCTAssertEqual(session.entries.map(\.digits), [8])

        // Then, as far as the questions go — no screen is showing their
        // result here (`ImportDeskTests` has that) — the link opens, once,
        // as it would have.
        XCTAssertFalse(coordinator.isHoldingLinks)
        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "alex")
        XCTAssertNil(coordinator.takePendingDraft())
    }

    @MainActor
    func testBackingOutOfTheQuestionsReleasesTheLinkToo() throws {
        let activity = ImportActivity()
        let coordinator = DeepLinkCoordinator(activity: activity)
        let asking = UUID()
        activity.report(asking, hasQuestions: true)
        coordinator.handle(url: Self.link)
        XCTAssertNil(coordinator.takePendingDraft())

        activity.report(asking, hasQuestions: false)

        XCTAssertFalse(coordinator.isHoldingLinks)
        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "alex")
    }

    @MainActor
    func testASecondLinkTakesTheFirstOnesPlaceWhileBothWait() throws {
        let activity = ImportActivity()
        let coordinator = DeepLinkCoordinator(activity: activity)
        let asking = UUID()
        activity.report(asking, hasQuestions: true)

        coordinator.handle(url: Self.link)
        coordinator.handle(url: Self.secondLink)
        XCTAssertNil(coordinator.takePendingDraft(), "still held")
        activity.report(asking, hasQuestions: false)

        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "sam", "the latest one opens")
        XCTAssertNil(coordinator.takePendingDraft(), "and only that one")
    }

    @MainActor
    func testWhatThereIsToSayAboutALinkThatCannotBeReadIsHeldAndSaidOnceAsWell() throws {
        let activity = ImportActivity()
        let coordinator = DeepLinkCoordinator(activity: activity)
        let asking = UUID()
        activity.report(asking, hasQuestions: true)

        coordinator.handle(url: Self.link)
        coordinator.handle(url: URL(string: "otpauth://totp/Example:alex?issuer=Example")!)

        XCTAssertNil(coordinator.takePendingErrorMessage(), "nothing is put up over the questions")
        XCTAssertNil(coordinator.takePendingDraft(), "and the link it replaced is gone")
        activity.report(asking, hasQuestions: false)
        let message = try XCTUnwrap(coordinator.takePendingErrorMessage())
        XCTAssertEqual(message, AddAccountErrorMessage.message(for: FfiParseError.MissingSecret))
        XCTAssertNil(coordinator.takePendingErrorMessage(), "once")
    }

    @MainActor
    func testALockWhileBothWaitEndsTheImportAndLeavesTheLinkHeldForAfterTheUnlock() throws {
        // As for a link that arrives while the app is locked (owner's
        // decision, 2026-12-11): the coordinator is not wiped by a lock.
        let activity = ImportActivity()
        let registry = SecretHolderRegistry()
        let coordinator = DeepLinkCoordinator(activity: activity)
        let waiting = WaitingImports(registry: registry, activity: activity)
        let settings = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
        let coreDrops = Counter()
        let token = waiting.hold(
            WaitingImport(
                importId: 1,
                conflicts: [FfiImportConflict(
                    entryId: "x", issuer: nil, account: "a", onPhone: settings, inFile: settings, differs: [.note], fileNote: "n"
                )],
                rest: FfiImportForecast(toAdd: 0, toSkip: 0), onEnd: { _ in }
            ),
            dropInCore: { coreDrops.value += 1 }
        )
        coordinator.handle(url: Self.link)
        XCTAssertNil(coordinator.takePendingDraft())

        // What `VaultSession.lock()` does first of all.
        registry.wipeAll()

        XCTAssertNil(waiting.value(for: token), "the import is gone, on both sides")
        XCTAssertEqual(coreDrops.value, 0, "the lock wipes the core's half itself")
        XCTAssertEqual(coordinator.pendingDraft?.account, "alex", "the link is still there")
        // After the unlock, the code list asks for it.
        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "alex")
    }

    // MARK: Something covers the code list

    @MainActor
    func testWhatCoversTheCodeListIsUpWhileAnyOfItIs() {
        let covers = CodeListCovers()
        XCTAssertFalse(covers.anyIsUp)
        let settings = UUID(), picker = UUID()

        covers.report(settings, isUp: true)
        XCTAssertTrue(covers.anyIsUp)
        covers.report(picker, isUp: true)
        covers.report(settings, isUp: false)
        XCTAssertTrue(covers.anyIsUp, "the picker is still up")
        covers.report(picker, isUp: false)
        XCTAssertFalse(covers.anyIsUp)

        // Said twice is said once; a cover that never went up coming down
        // is nothing.
        covers.report(settings, isUp: true)
        covers.report(settings, isUp: true)
        covers.report(settings, isUp: false)
        covers.report(UUID(), isUp: false)
        XCTAssertFalse(covers.anyIsUp)

        // A code list that has just come on has nothing over it, whatever
        // the screens of the one before it last said.
        covers.report(settings, isUp: true)
        covers.report(picker, isUp: true)
        covers.codeListAppeared()
        XCTAssertFalse(covers.anyIsUp)
        covers.report(settings, isUp: false)
        XCTAssertFalse(covers.anyIsUp)
    }

    @MainActor
    func testALinkIsTakenOnlyWhenNothingCoversTheCodeList() throws {
        let covers = CodeListCovers()
        let coordinator = DeepLinkCoordinator(activity: ImportActivity(), covers: covers)
        let settings = UUID(), picker = UUID()
        XCTAssertFalse(coordinator.isHoldingLinks)

        // Settings is up, and the link arrives.
        covers.report(settings, isUp: true)
        XCTAssertTrue(coordinator.isHoldingLinks)
        coordinator.handle(url: Self.link)
        XCTAssertNil(coordinator.takePendingDraft(), "Confirm entry would be pushed underneath: not taken")
        XCTAssertEqual(coordinator.pendingDraft?.account, "alex", "and kept where a lock keeps it")

        // A file picker inside Settings goes up and comes down again.
        covers.report(picker, isUp: true)
        covers.report(picker, isUp: false)
        XCTAssertNil(coordinator.takePendingDraft(), "Settings is still up")

        // Settings goes: the link opens, once.
        covers.report(settings, isUp: false)
        XCTAssertFalse(coordinator.isHoldingLinks)
        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "alex")
        XCTAssertNil(coordinator.takePendingDraft())

        // What there is to say about a link that cannot be read is not
        // said under a sheet either.
        covers.report(settings, isUp: true)
        coordinator.handle(url: URL(string: "otpauth://totp/Broken?secret=")!)
        XCTAssertNotNil(coordinator.pendingErrorMessage)
        XCTAssertNil(coordinator.takePendingErrorMessage())
        covers.report(settings, isUp: false)
        XCTAssertNotNil(coordinator.takePendingErrorMessage())
        XCTAssertNil(coordinator.takePendingErrorMessage())
    }

    @MainActor
    func testALockWhileSettingsIsUpLeavesTheLinkWhereALockKeepsIt() throws {
        // Review, 2026-12-13: the link used to be taken under the sheet —
        // which moved it to the pending drafts, and those a lock wipes. It
        // was then gone without ever having been shown.
        let covers = CodeListCovers()
        let activity = ImportActivity()
        let registry = SecretHolderRegistry()
        let coordinator = DeepLinkCoordinator(activity: activity, covers: covers)
        let drafts = PendingEntryDrafts(registry: registry)
        let settings = UUID()
        covers.report(settings, isUp: true)
        coordinator.handle(url: Self.link)

        // What the code list does on every change it is told of.
        if let draft = coordinator.takePendingDraft() {
            _ = drafts.hold(draft)
        }
        XCTAssertEqual(drafts.count, 0, "nothing was handed over under the sheet")

        // The lock. The screens that were up go without saying so.
        registry.wipeAll()

        XCTAssertEqual(coordinator.pendingDraft?.account, "alex", "the link is still there")
        XCTAssertTrue(coordinator.isHoldingLinks, "what the old screens said is stale, and still said")
        // After the unlock a code list comes on, with nothing over it.
        covers.codeListAppeared()
        XCTAssertFalse(coordinator.isHoldingLinks)
        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "alex")
    }

    @MainActor
    func testALinkWaitsForAnImportAndForACoverUntilBothAreDone() throws {
        let covers = CodeListCovers()
        let activity = ImportActivity()
        let coordinator = DeepLinkCoordinator(activity: activity, covers: covers)
        var flag: [Bool] = []
        let watching = coordinator.$isHoldingLinks.dropFirst().sink { flag.append($0) }
        let settings = UUID(), screen = UUID()

        // An import in Settings shows its result, and the link arrives.
        covers.report(settings, isUp: true)
        activity.report(screen: screen, holdsLinks: true)
        coordinator.handle(url: Self.link)
        XCTAssertNil(coordinator.takePendingDraft())

        // Done on the result: the import no longer holds it; Settings does.
        activity.report(screen: screen, holdsLinks: false)
        XCTAssertNil(coordinator.takePendingDraft())
        XCTAssertEqual(flag, [true], "held throughout, and said once")

        // Settings is closed.
        covers.report(settings, isUp: false)
        XCTAssertEqual(flag, [true, false])
        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "alex")

        // The other way round: the cover goes first, the import after.
        covers.report(settings, isUp: true)
        activity.report(screen: screen, holdsLinks: true)
        coordinator.handle(url: Self.secondLink)
        covers.report(settings, isUp: false)
        XCTAssertNil(coordinator.takePendingDraft(), "the import still holds it")
        activity.report(screen: screen, holdsLinks: false)
        XCTAssertEqual(try XCTUnwrap(coordinator.takePendingDraft()).account, "sam")
        watching.cancel()
    }
}
