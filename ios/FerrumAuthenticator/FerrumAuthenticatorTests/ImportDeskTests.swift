//
//  ImportDeskTests.swift
//  FerrumAuthenticatorTests
//
//  What a link from another app waits for on the screens an import is
//  started from (parity with Android, 2026-12-13): an import call that is
//  in the core, and what came of an import — its result, or the core's
//  reason for none — for as long as that is on the screen that started
//  it. With the questions (`DeepLinkHoldTests`), that is the whole rule:
//  the link is handed over when the questions are backed out of, or when
//  the screen showing what came of the import is left.
//
//  Held here, without a view: the gate's own account of what is on its
//  screen (`ImportStartGate.showsOutcome`), the desk that keeps
//  `ImportActivity` told in the same step as every change
//  (`ImportDesk`), and — through the real `DeepLinkCoordinator`, the real
//  holder and a real `VaultSession` — that a link which arrives at any of
//  those points is kept, the import is left alone, and the link is handed
//  over exactly once when it should be. Every test that follows an import
//  from one state to the next also watches the coordinator's flag for a
//  moment at which it was down in between: there must be none, because
//  whoever asks first after it drops gets the link.
//
//  What a view adds — telling its desk when it comes on and goes off the
//  display (`attended(by:)`), and what the user then sees on each of the
//  two routes into Import — is a check on a device.
//

import Combine
import XCTest
@testable import FerrumAuthenticator

final class ImportDeskTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!
    private static let link = URL(string: "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example")!
    private static let report = FfiMergeReport(added: 2, updated: 0, skipped: 1)

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("ImportDeskTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    /// One app's worth of the things a link passes through, and a record
    /// of every value the coordinator's flag took.
    @MainActor
    private final class App {
        let activity = ImportActivity()
        let registry = SecretHolderRegistry()
        let coordinator: DeepLinkCoordinator
        private(set) var flag: [Bool] = []
        private var watching: AnyCancellable?

        init() {
            coordinator = DeepLinkCoordinator(activity: activity)
            watching = coordinator.$isHoldingLinks.dropFirst().sink { [weak self] in self?.flag.append($0) }
        }

        func desk() -> ImportDesk<ImportStartGate> {
            ImportDesk(ImportStartGate(), activity: activity, registry: registry)
        }

        /// The link arrives, and the code list asks for it at once — as it
        /// does on every change it is told of.
        func linkArrives() -> FfiEntryDraft? {
            coordinator.handle(url: ImportDeskTests.link)
            return coordinator.takePendingDraft()
        }

        /// Forgets the record so far.
        func watchFromHere() {
            flag = []
        }
    }

    // MARK: The gate: what is on its screen

    func testWhatCameOfAnImportIsOnItsScreenOnlyIfTheCoreAnsweredIt() {
        var gate = ImportStartGate()
        XCTAssertFalse(gate.showsOutcome)

        // A report.
        XCTAssertTrue(gate.begin(with: .pickedFile))
        XCTAssertFalse(gate.showsOutcome, "nothing yet: the call is in flight")
        gate.imported()
        XCTAssertTrue(gate.showsOutcome)
        XCTAssertFalse(gate.isBusy)

        // The next import from the same screen replaces it.
        XCTAssertTrue(gate.begin(with: .pickedFile))
        XCTAssertFalse(gate.showsOutcome)

        // The core's reason for there being none: one of its own errors,
        // or the call having been broken off.
        let theCores: [Error] = [
            FfiVaultError.AegisMalformed("x"), FfiVaultError.WrongPassphrase, FfiVaultError.Io("x"),
            FfiVaultError.Malformed(FailedSave.readBackCoreText),
            FfiVaultError.Malformed(ImportLimitRefusal.tooManyAccounts.coreText), CoreBrokeOff(),
        ]
        for error in theCores {
            var failing = gate
            failing.failed(error)
            XCTAssertTrue(failing.showsOutcome, "\(type(of: error))")
            XCTAssertFalse(failing.isBusy)
            XCTAssertTrue(ImportStartGate.isTheCoresAnswer(error))
            XCTAssertNotNil(ImportFailureMessage.message(for: error), "and there is something to say")
        }
        // Not the shell's own steps before the core is called, and not a
        // vault that locked under the call — which is said as nothing.
        let notTheCores: [Error] = [
            ImportSizeLimit.TooLarge(), CocoaError(.fileReadNoPermission), CancellationError(),
            FfiVaultError.Locked, VaultSessionError.notUnlocked,
        ]
        for error in notTheCores {
            var failing = gate
            failing.failed(error)
            XCTAssertFalse(failing.showsOutcome, "\(type(of: error))")
            XCTAssertFalse(failing.isBusy, "the screen is free again all the same")
            XCTAssertFalse(ImportStartGate.isTheCoresAnswer(error))
        }
        for locked in [FfiVaultError.Locked as Error, VaultSessionError.notUnlocked] {
            XCTAssertNil(ImportFailureMessage.message(for: locked))
        }
        // Nor an attempt that stopped short: a file that is not text, a
        // screen that had been left.
        var stopping = gate
        stopping.stopped()
        XCTAssertFalse(stopping.showsOutcome)
        XCTAssertFalse(stopping.isBusy)

        // Questions: nothing is on the screen while they are up; what they
        // end in is, unless the user backed out.
        gate.asked()
        XCTAssertFalse(gate.showsOutcome)
        for (end, shown) in [
            (ImportChoicesEnd.imported(Self.report), true), (.failed("x"), true), (.cancelled, false),
        ] {
            var ending = gate
            ending.choicesEnded(end)
            XCTAssertEqual(ending.showsOutcome, shown, "\(end)")
            XCTAssertFalse(ending.isBusy)
        }

        // Left, and locked.
        var shown = ImportStartGate()
        XCTAssertTrue(shown.begin(with: .pickedFile))
        shown.imported()
        var left = shown
        left.left()
        XCTAssertEqual(left, ImportStartGate())
        var locked = shown
        locked.vaultLocked()
        XCTAssertEqual(locked, ImportStartGate())
        var lockedWhileAsking = gate
        lockedWhileAsking.vaultLocked()
        XCTAssertFalse(lockedWhileAsking.isAwaitingChoices, "the import that waited went with the lock")
        XCTAssertFalse(lockedWhileAsking.showsOutcome)
    }

    // MARK: The registry

    @MainActor
    func testALinkWaitsForAHolderOrAScreenAndForAsLongAsEitherSaysSo() {
        let activity = ImportActivity()
        XCTAssertFalse(activity.holdsLinks)
        let holder = UUID(), screen = UUID(), other = UUID()

        activity.report(screen: screen, holdsLinks: true)
        XCTAssertTrue(activity.holdsLinks)
        activity.report(holder, hasQuestions: true)
        activity.report(screen: screen, holdsLinks: false)
        XCTAssertTrue(activity.holdsLinks, "the questions are still up")
        activity.report(screen: other, holdsLinks: true)
        activity.report(holder, hasQuestions: false)
        XCTAssertTrue(activity.holdsLinks, "another screen still shows a result")
        activity.report(screen: other, holdsLinks: false)
        XCTAssertFalse(activity.holdsLinks)

        // Said twice is said once; withdrawn twice is withdrawn.
        activity.report(screen: screen, holdsLinks: true)
        activity.report(screen: screen, holdsLinks: true)
        activity.report(screen: screen, holdsLinks: false)
        XCTAssertFalse(activity.holdsLinks)
        activity.report(screen: UUID(), holdsLinks: false)
        XCTAssertFalse(activity.holdsLinks)
        // A holder and a screen are told apart even by the same name.
        activity.report(holder, hasQuestions: true)
        activity.report(screen: holder, holdsLinks: false)
        XCTAssertTrue(activity.holdsLinks)
    }

    // MARK: A call in the core, and its result

    @MainActor
    func testALinkWaitsForACallInTheCoreAndThenForItsResultUntilTheScreenIsLeft() throws {
        let app = App()
        let desk = app.desk()
        desk.appeared()
        XCTAssertFalse(desk.holdsLinks, "a screen nothing has been started from holds nothing")
        XCTAssertFalse(app.coordinator.isHoldingLinks)

        // Import is tapped: the call goes to the core.
        XCTAssertTrue(desk.update { $0.begin(with: .passphrase("a passphrase")) })
        XCTAssertTrue(app.coordinator.isHoldingLinks, "told in the same step, not when the screen is next drawn")
        app.watchFromHere()

        // The link arrives while the key is being derived.
        XCTAssertNil(app.linkArrives(), "held")
        XCTAssertEqual(app.coordinator.pendingDraft?.account, "alex", "and kept")

        // The call comes back with a report, which the screen shows.
        desk.update { $0.imported() }
        XCTAssertNil(app.coordinator.takePendingDraft(), "still held: the result has not been read")
        XCTAssertTrue(desk.state.showsOutcome)
        XCTAssertEqual(app.flag, [], "and it was not down for a moment in between")

        // The user leaves the screen — its own Done, or Back.
        desk.disappeared()
        XCTAssertEqual(app.flag, [false])
        XCTAssertEqual(try XCTUnwrap(app.coordinator.takePendingDraft()).account, "alex")
        XCTAssertNil(app.coordinator.takePendingDraft(), "once")
        XCTAssertFalse(desk.state.showsOutcome, "nothing of an import is on a screen that has been left")

        // Coming back to it — it is still in the stack — holds nothing.
        desk.appeared()
        XCTAssertFalse(app.coordinator.isHoldingLinks)
    }

    @MainActor
    func testANewImportFromTheSameScreenKeepsTheLinkWaitingThroughout() {
        let app = App()
        let desk = app.desk()
        desk.appeared()
        XCTAssertTrue(desk.update { $0.begin(with: .passphrase("wrong")) })
        desk.update { $0.failed(FfiVaultError.WrongPassphrase) }
        XCTAssertNil(app.linkArrives(), "held: the reason is on the screen")
        app.watchFromHere()

        // The passphrase is corrected and tried again, without leaving.
        XCTAssertTrue(desk.update { $0.begin(with: .passphrase("right")) })
        XCTAssertFalse(desk.state.showsOutcome, "the old reason is replaced")
        desk.update { $0.imported() }

        XCTAssertNil(app.coordinator.takePendingDraft())
        XCTAssertEqual(app.flag, [], "held from the first failure to the result")
    }

    // MARK: A failure

    @MainActor
    func testALinkWaitsForTheCoresReasonForAFailedImportAndNotForTheShellsOwn() throws {
        // The core's: held until the screen is left.
        for error in [FfiVaultError.CxfMalformed("x") as Error, CoreBrokeOff(), FfiVaultError.Io("x")] {
            let app = App()
            let desk = app.desk()
            desk.appeared()
            XCTAssertTrue(desk.update { $0.begin(with: .pickedFile) })
            desk.update { $0.failed(error) }
            XCTAssertNil(app.linkArrives(), "\(type(of: error)): held while its reason is shown")
            desk.disappeared()
            XCTAssertNotNil(app.coordinator.takePendingDraft(), "\(type(of: error)): handed over when the screen is left")
        }

        // The shell's own, before anything reached the core — a file over
        // the limit, one it could not read, one that is not text — and a
        // vault that locked: nothing of an import is on the screen, and
        // the link opens.
        let ends: [(String, (inout ImportStartGate) -> Void)] = [
            ("too large", { $0.failed(ImportSizeLimit.TooLarge()) }),
            ("unreadable", { $0.failed(CocoaError(.fileReadNoPermission)) }),
            ("not text", { $0.stopped() }),
            ("locked", { $0.failed(VaultSessionError.notUnlocked) }),
        ]
        for (name, end) in ends {
            let app = App()
            let desk = app.desk()
            desk.appeared()
            XCTAssertTrue(desk.update { $0.begin(with: .pickedFile) })
            XCTAssertTrue(app.coordinator.isHoldingLinks, name)
            desk.update(end)
            XCTAssertFalse(app.coordinator.isHoldingLinks, name)
            XCTAssertNotNil(app.linkArrives(), "\(name): the link opens")
        }

        // And a link is not held for a screen that is only being looked
        // at: the file picker is up, or a file has been picked and
        // nothing started.
        let app = App()
        let desk = app.desk()
        desk.appeared()
        XCTAssertNotNil(app.linkArrives())
        XCTAssertEqual(app.flag, [])
    }

    // MARK: The questions

    /// A session over a stand-in handle whose imports ask.
    @MainActor
    private func askingSession(_ registry: SecretHolderRegistry) async -> (VaultSession, FakeVaultHandle) {
        let handle = FakeVaultHandle()
        handle.importAsks = [FakeVaultHandle.conflict()]
        var storage = sandbox.storage
        storage.openVault = { _, _ in handle }
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(
                presence: .complete,
                unlockResult: .success(ReleasedVaultKey(key: VaultSessionSandbox.key(seed: 1), origin: .unwrappedExisting))
            ),
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: storage, secrets: registry
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        return (session, handle)
    }

    /// What an import screen does when its import asks: its gate waits,
    /// the holder takes the import, and the choices screen is pushed over
    /// the screen that asked — which goes off the display.
    @MainActor
    private func ask(
        from desk: ImportDesk<ImportStartGate>, in session: VaultSession, holder waiting: WaitingImports,
        heard: @escaping @MainActor (ImportChoicesEnd) -> Void
    ) throws -> SecretToken {
        XCTAssertTrue(desk.update { $0.begin(with: .pastedList("a list")) })
        guard case .needsChoices(let importId, let conflicts, let rest) =
            try session.importPlainOtpauthList(text: "a list").outcome
        else {
            XCTFail("the import was carried out instead of asking")
            throw CancellationError()
        }
        desk.update { $0.asked() }
        let token = waiting.hold(
            WaitingImport(importId: importId, conflicts: conflicts, rest: rest, onEnd: { end in
                desk.update { $0.choicesEnded(end) }
                heard(end)
            }),
            dropInCore: session.dropOfImport(importId)
        )
        desk.disappeared()
        _ = waiting.appeared(token, place: .onTop)
        return token
    }

    @MainActor
    func testTheQuestionsEndingPassTheLinkToTheScreenThatShowsTheirResultWithoutAGap() async throws {
        let app = App()
        let (session, handle) = await askingSession(app.registry)
        let waiting = WaitingImports(registry: app.registry, activity: app.activity)
        let desk = app.desk()
        desk.appeared()
        var heard: [ImportChoicesEnd] = []
        let token = try ask(from: desk, in: session, holder: waiting) { heard.append($0) }
        XCTAssertTrue(app.coordinator.isHoldingLinks)
        app.watchFromHere()

        // The link arrives while the questions are up.
        XCTAssertNil(app.linkArrives(), "held")
        XCTAssertEqual(waiting.phase(of: token), .choosing, "and the import is left alone")

        // They are answered. The holder is done with the import; its
        // result is the starting screen's to show.
        await waiting.resolve(token, choices: [.useFile], in: session)
        XCTAssertEqual(heard, [.imported(handle.resolveReport)])
        XCTAssertEqual(waiting.phase(of: token), .ended)
        XCTAssertNil(app.coordinator.takePendingDraft(), "still held: the result is about to be shown")
        XCTAssertTrue(desk.state.showsOutcome)

        // The choices screen goes, and the screen that asked is back.
        XCTAssertEqual(waiting.settle(token, place: .onTop), .removeOwnRoute)
        desk.appeared()
        _ = waiting.disappeared(token, place: .absent)
        XCTAssertNil(waiting.value(for: token), "the holder has let the import go")
        XCTAssertNil(app.coordinator.takePendingDraft(), "held by the result alone now")
        XCTAssertEqual(app.flag, [], "and the flag was never down between the questions and their result")

        // Done: the screen is left, and the link opens, once.
        desk.disappeared()
        XCTAssertEqual(app.flag, [false])
        XCTAssertEqual(try XCTUnwrap(app.coordinator.takePendingDraft()).account, "alex")
        XCTAssertNil(app.coordinator.takePendingDraft())
    }

    @MainActor
    func testBackingOutOfTheQuestionsHandsTheLinkOverAtOnce() async throws {
        let app = App()
        let (session, handle) = await askingSession(app.registry)
        let waiting = WaitingImports(registry: app.registry, activity: app.activity)
        let desk = app.desk()
        desk.appeared()
        var heard: [ImportChoicesEnd] = []
        let token = try ask(from: desk, in: session, holder: waiting) { heard.append($0) }
        XCTAssertNil(app.linkArrives(), "held")

        // Back: the choices screen's route leaves the path, and then the
        // screen itself goes.
        _ = waiting.settle(token, place: .absent)
        _ = waiting.disappeared(token, place: .absent)

        XCTAssertEqual(heard, [.cancelled])
        XCTAssertEqual(handle.calls.last, "cancelImport", "the import was ended in the core")
        XCTAssertFalse(desk.state.showsOutcome, "nothing came of it: there is nothing to show")
        XCTAssertFalse(app.coordinator.isHoldingLinks)
        XCTAssertEqual(try XCTUnwrap(app.coordinator.takePendingDraft()).account, "alex")
    }

    @MainActor
    func testAnAnswerThatFailsHoldsTheLinkWhileItsReasonIsShown() async throws {
        let app = App()
        let (session, handle) = await askingSession(app.registry)
        let waiting = WaitingImports(registry: app.registry, activity: app.activity)
        let desk = app.desk()
        desk.appeared()
        var heard: [ImportChoicesEnd] = []
        let token = try ask(from: desk, in: session, holder: waiting) { heard.append($0) }
        XCTAssertNil(app.linkArrives(), "held")
        app.watchFromHere()

        handle.resolveFailure = .Io("x")
        await waiting.resolve(token, choices: [.useFile], in: session)
        XCTAssertEqual(heard, [.failed("Ferrum couldn't save your vault. Nothing was imported.")])
        XCTAssertNil(app.coordinator.takePendingDraft(), "held: the screen that asked now says why")
        desk.appeared()
        _ = waiting.disappeared(token, place: .absent)
        XCTAssertEqual(app.flag, [])

        desk.disappeared()
        XCTAssertNotNil(app.coordinator.takePendingDraft())
    }

    // MARK: A screen that has been left

    @MainActor
    func testAScreenThatWasLeftHoldsNothingForItsCallNorForWhatComesBack() {
        // The backup's screen gives its call up when it goes off the
        // display. Whatever the call still comes back with is shown to
        // nobody, and holds nothing.
        let app = App()
        let desk = app.desk()
        desk.appeared()
        XCTAssertTrue(desk.update { $0.begin(with: .passphrase("a passphrase")) })
        XCTAssertTrue(app.coordinator.isHoldingLinks)

        desk.disappeared()
        XCTAssertFalse(app.coordinator.isHoldingLinks, "left: its call is not waited for")
        XCTAssertTrue(desk.state.isImporting, "though nothing else may be started from it until the call is back")

        for comesBack: (inout ImportStartGate) -> Void in [
            { $0.imported() }, { $0.failed(FfiVaultError.WrongPassphrase) }, { $0.stopped() },
        ] {
            let app = App()
            let desk = app.desk()
            desk.appeared()
            XCTAssertTrue(desk.update { $0.begin(with: .passphrase("a passphrase")) })
            desk.disappeared()
            desk.update(comesBack)
            XCTAssertFalse(desk.state.showsOutcome)
            XCTAssertFalse(app.coordinator.isHoldingLinks)
            XCTAssertNotNil(app.linkArrives())
        }
    }

    // MARK: A lock, and a desk that goes

    /// The three things a link waits for.
    private enum Waited: String, CaseIterable {
        case aCallInTheCore = "a call in the core"
        case theQuestions = "the questions"
        case aResult = "a result"
    }

    @MainActor
    func testALockTakesEveryHoldAndLeavesTheLinkForAfterTheUnlock() async throws {
        // Each of the three, as the vault locks.
        for waited in Waited.allCases {
            let name = waited.rawValue
            sandbox = VaultSessionSandbox("ImportDeskTests.lock")
            let app = App()
            let (session, _) = await askingSession(app.registry)
            let waiting = WaitingImports(registry: app.registry, activity: app.activity)
            let desk = app.desk()
            desk.appeared()
            switch waited {
            case .aCallInTheCore:
                XCTAssertTrue(desk.update { $0.begin(with: .passphrase("a passphrase")) })
            case .theQuestions:
                _ = try ask(from: desk, in: session, holder: waiting) { _ in }
            case .aResult:
                XCTAssertTrue(desk.update { $0.begin(with: .pickedFile) })
                desk.update { $0.imported() }
            }
            XCTAssertNil(app.linkArrives(), "\(name): held")

            session.lock()

            XCTAssertFalse(desk.holdsLinks, "\(name): the screen goes with the lock, and holds nothing")
            XCTAssertFalse(app.activity.holdsLinks, name)
            XCTAssertEqual(waiting.count, 0, name)
            XCTAssertEqual(app.coordinator.pendingDraft?.account, "alex", "\(name): the link is still there")
            // After the unlock the code list asks for it, and gets it.
            XCTAssertEqual(try XCTUnwrap(app.coordinator.takePendingDraft()).account, "alex", name)
            // The screen that was torn down saying it has gone changes
            // nothing afterwards.
            desk.disappeared()
            XCTAssertFalse(app.activity.holdsLinks, name)
        }
    }

    @MainActor
    func testADeskThatGoesTakesWhatItSaidWithIt() async {
        let app = App()
        var desk: ImportDesk<ImportStartGate>? = app.desk()
        desk?.appeared()
        XCTAssertEqual(desk?.update { $0.begin(with: .pickedFile) }, true)
        desk?.update { $0.imported() }
        XCTAssertTrue(app.activity.holdsLinks)
        XCTAssertNil(app.linkArrives())

        // Its screen is gone without ever having said so.
        desk = nil
        for _ in 0..<500 where app.activity.holdsLinks {
            try? await Task.sleep(nanoseconds: 1_000_000)
        }
        XCTAssertFalse(app.activity.holdsLinks, "what it said goes with it")
        XCTAssertNotNil(app.coordinator.takePendingDraft())
    }

    // MARK: What a desk announces

    @MainActor
    func testADeskAnnouncesWhatIsDrawnDifferentlyAndNothingElse() {
        // Review, 2026-12-13. The scanner reports the code in view on
        // every camera frame, and the screen asks its desk each time. A
        // desk that announced every such call — as one keeping its state
        // in `@Published` does, whether or not anything changed — would
        // have the scanner screen redrawn thirty times a second.
        let app = App()
        let desk = ImportDesk(MigrationScan(), activity: app.activity, registry: app.registry)
        var announced = 0
        let watching = desk.objectWillChange.sink { announced += 1 }
        let found = MigrationScan.Findings(unsupported: 0, batchIndex: 0, batchSize: 2)
        let start = Date()
        let frame = { (number: Int) in start.addingTimeInterval(Double(number) / 30) }

        desk.appeared()
        XCTAssertEqual(announced, 0, "coming on the display changes nothing that is drawn")

        // The first frame with the code in it: its import starts, and is
        // carried out. Two things to draw.
        XCTAssertTrue(desk.update { $0.begin(1, at: frame(0)) })
        desk.update { $0.imported(found, report: Self.report) }
        XCTAssertEqual(announced, 2)

        // The code stays in view for ten seconds: asked three hundred
        // times, refused three hundred times, nothing redrawn.
        for number in 1...300 {
            XCTAssertFalse(desk.update { $0.begin(1, at: frame(number)) })
        }
        XCTAssertEqual(announced, 2)

        // A second code, whose import fails: it is put aside, to be tried
        // again once it has been out of view.
        XCTAssertTrue(desk.update { $0.begin(2, at: frame(301)) })
        desk.update { $0.failed(2, at: frame(301), with: FfiVaultError.MigrationMissingData) }
        XCTAssertEqual(announced, 4)
        // It stays in view too. Every frame moves on when it was last
        // seen — the scan's own bookkeeping, which changes, and which is
        // kept — and none of that is drawn.
        let before = desk.state
        for number in 302...600 {
            XCTAssertFalse(desk.update { $0.begin(2, at: frame(number)) })
        }
        XCTAssertEqual(announced, 4, "nothing the screen draws has changed")
        XCTAssertNotEqual(desk.state, before, "though the scan has kept count")
        XCTAssertFalse(desk.state.isDrawnDifferently(from: before))
        // Kept: out of view for long enough, it is imported after all.
        XCTAssertTrue(desk.update { $0.begin(2, at: frame(600 + 90)) })
        XCTAssertEqual(announced, 5)

        // The same for a gate: a tap that is refused redraws nothing, and
        // neither does leaving a screen nothing is shown on.
        let gateDesk = app.desk()
        var gateAnnounced = 0
        let watchingGate = gateDesk.objectWillChange.sink { gateAnnounced += 1 }
        gateDesk.appeared()
        XCTAssertFalse(gateDesk.update { $0.begin(with: .pastedList("  ")) })
        XCTAssertFalse(gateDesk.update { $0.begin(with: .passphrase("")) })
        gateDesk.disappeared()
        gateDesk.appeared()
        XCTAssertEqual(gateAnnounced, 0)
        XCTAssertTrue(gateDesk.update { $0.begin(with: .pickedFile) })
        XCTAssertEqual(gateAnnounced, 1)
        XCTAssertFalse(gateDesk.update { $0.begin(with: .pickedFile) })
        XCTAssertEqual(gateAnnounced, 1, "the second tap changes nothing")
        // And what it announces, it announces before the change — as the
        // views that watch it expect.
        var seenAtAnnouncement: Bool?
        let watchingOrder = gateDesk.objectWillChange.sink { seenAtAnnouncement = gateDesk.state.isImporting }
        gateDesk.update { $0.imported() }
        XCTAssertEqual(seenAtAnnouncement, true, "announced while the old state was still in place")
        XCTAssertFalse(gateDesk.state.isImporting)
        watching.cancel()
        watchingGate.cancel()
        watchingOrder.cancel()
    }

    // MARK: The scanned codes

    @MainActor
    func testTheScannedCodesScreenHoldsALinkForWhatCameOfACodeToo() throws {
        let app = App()
        let desk = ImportDesk(MigrationScan(), activity: app.activity, registry: app.registry)
        desk.appeared()
        let found = MigrationScan.Findings(unsupported: 0, batchIndex: 0, batchSize: 2)
        let now = Date()

        // A code is imported: its totals are on the screen, and stay
        // there while the next one is scanned.
        XCTAssertTrue(desk.update { $0.begin(1, at: now) })
        desk.update { $0.imported(found, report: Self.report) }
        XCTAssertTrue(desk.state.showsOutcome)
        XCTAssertNil(app.linkArrives(), "held while the totals are shown")
        app.watchFromHere()

        // The second code fails in the core: its reason is shown.
        XCTAssertTrue(desk.update { $0.begin(2, at: now.addingTimeInterval(5)) })
        desk.update { $0.failed(2, at: now.addingTimeInterval(5), with: FfiVaultError.MigrationMissingData) }
        XCTAssertTrue(desk.state.showsOutcome)
        XCTAssertEqual(app.flag, [])

        // Done.
        XCTAssertTrue(desk.state.mayFinish)
        desk.disappeared()
        XCTAssertEqual(try XCTUnwrap(app.coordinator.takePendingDraft()).account, "alex")

        // A code whose import asks, and a lock while it waits.
        let asking = ImportDesk(MigrationScan(), activity: app.activity, registry: app.registry)
        asking.appeared()
        XCTAssertTrue(asking.update { $0.begin(3, at: now) })
        asking.update { $0.asked(3, found) }
        asking.disappeared()
        XCTAssertTrue(asking.holdsLinks, "behind its own questions")
        XCTAssertNil(asking.update { $0.choicesEnded(.imported(Self.report), at: now) })
        XCTAssertTrue(asking.holdsLinks, "their result is this screen's to show")
        app.registry.wipeAll()
        XCTAssertFalse(asking.holdsLinks)
        XCTAssertFalse(app.activity.holdsLinks)
    }
}
