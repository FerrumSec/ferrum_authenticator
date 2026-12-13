//
//  ImportChoices.swift
//  FerrumAuthenticator
//
//  An import that asks (owner's decisions, 2026-12-12; `FORMAT.md` §6 rules
//  1 and 2 and §10, "an import asks which one to keep" and "an import asks
//  about an entry it finds by its `id`, too"). When a file holds an account
//  the vault already has — the same secret, issuer and account name, or
//  the very entry, by its internal id, as a backup of this vault holds it
//  — and offers something the vault's entry has not got, the core imports
//  nothing: every `import…` call then answers `needsChoices`, with the
//  accounts to ask about, and holds the import until it is given one
//  choice for each of them (`resolveImport`) or told to drop it
//  (`cancelImport`). An import changes an entry the vault has in no other
//  way: there is no "the newer copy replaces the older" any more.
//
//  This file is everything about that screen that is not drawing: what the
//  shell holds while the import waits and everything that is decided about
//  it meanwhile (`WaitingImports`), the choices themselves, and every word
//  the screen shows. No UI — it is tested without a device
//  (`ImportChoicesTests`, and against the real core in
//  `ImportChoicesCoreTests`).
//
//  The rules it keeps. The first is the shell's own; the rest are the
//  core's:
//
//  - **An import the shell has let go of is one the core has been told to
//    drop.** While an import waits, the core is holding a file's worth of
//    decrypted seeds for it. `WaitingImports` is given, with each import,
//    the way to tell the core to drop it, and uses it whenever the import
//    leaves its hands unresolved — released, replaced by another, or left
//    behind when the holder itself goes away with the screen that owns it
//    (`ImportView`). None of that waits for the choices screen to appear
//    or disappear: a screen that was pushed and never shown is covered
//    too. (A lock is the one exception, and needs none: it wipes the
//    core's half itself.)
//  - **The rows are the ones `differs` names, in that order, and no
//    others.** Nothing here compares the two sides. A counter in the file
//    that is behind the phone's is not a difference and is not shown, even
//    though the two numbers are not the same; so is a note the file does
//    not have. The rows are built by one `switch` over the core's
//    `FfiConflictField` with no `default`, so a field the core adds does
//    not compile until it has a row here.
//  - **A card is headed by the iPhone's entry** — its issuer and account
//    name as the code list shows them, looked up by the conflict's
//    `entryId` in one place (`PhoneEntries`). The names a conflict carries
//    are the file's. For two entries of one account they are the phone's
//    too, character for character; for an entry the import recognises by
//    its internal id (owner's decision, 2026-12-12: "full question as
//    well"; `FORMAT.md` §6 rule 1) they can differ — the account was
//    renamed on one of the phones — and the file's names then appear
//    where they belong: in rows of their own, "Issuer" and "Account".
//  - **One choice for every question, in the questions' order**, and
//    "This iPhone" unless the user says otherwise.
//  - **No secret is here — and what is here is still the user's own.** A
//    conflict names an account by what the code list already shows of it,
//    and carries the file's note, which is whatever the user wrote (notes
//    often hold recovery codes). So: shown, and nothing else. Never
//    logged, never put into an error's text, and never into a description
//    of a value — the two types below that hold names and notes describe
//    themselves by their size only, also to `dump` and the debugger's
//    summary. What is held is dropped the moment the vault locks
//    (`WaitingImports` is a `SecretHolder`; see `VaultSession.lock()`), and
//    is never written anywhere: not to a file, not to scene or app
//    storage, not into a navigation path — which holds a token. An import
//    id means something only to the process that was given it; if the app
//    is ended while the choices are up, the next launch has no choices
//    screen and no import.
//  - **A conflict is the one at its place in the list.** Several can name
//    the same entry on the phone — the file then holds that account more
//    than once — so nothing here, and nothing in the screen, tells two
//    conflicts apart by `entryId`. The choices are by position.
//

import Combine
import Foundation

// MARK: - What the shell holds while an import waits

/// How the choices screen ended, as the screen that started the import is
/// told.
enum ImportChoicesEnd: Equatable, Sendable {
    /// The import was carried out. The report is for the whole import.
    case imported(FfiMergeReport)
    /// The import is over without a report; this is what to say. Nothing
    /// was imported — with one exception: an answer the core broke off
    /// (`CoreBrokeOff`) also ends here, as "interrupted", and it may have
    /// been carried out in full with only its report lost. The list is
    /// read again after it and shows which (`VaultSession.resolveImport`).
    case failed(String)
    /// The user went back. Nothing was imported and there is nothing to
    /// say.
    case cancelled
}

/// An import the core is holding until the user has chosen.
struct WaitingImport {
    /// Names the import to `resolveImport` and `cancelImport`.
    let importId: UInt64
    /// The accounts to ask about, in the file's order.
    let conflicts: [FfiImportConflict]
    /// What the import will do with every other entry of the file.
    let rest: FfiImportForecast
    /// Called once, when the import has ended (`WaitingImports.end`, the
    /// only caller) — given by the screen that started the import, which
    /// also keeps in this closure whatever else its first call returned
    /// (bad lines, skipped rows, a batch's position): the result that
    /// follows a resolve needs them, and they go when this does.
    let onEnd: @MainActor (ImportChoicesEnd) -> Void
}

extension WaitingImport: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// How many accounts are asked about — and nothing of them.
    var description: String { "WaitingImport(\(conflicts.count) asked about)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }
}

/// The choices screen, as a navigation destination.
struct ImportChoicesRoute: Hashable {
    let token: SecretToken
}

// MARK: - The choices

/// One choice for each question of an import, in the questions' order.
struct ImportChoiceSelection: Equatable {
    private(set) var choices: [FfiConflictChoice]

    /// Every account starts on "This iPhone": an import that is confirmed
    /// without a second look changes nothing the phone already had.
    init(questions: Int) {
        choices = Array(repeating: .keepPhone, count: questions)
    }

    /// Sets the choice for the question at `index`. An index there is no
    /// question for is ignored.
    mutating func choose(_ choice: FfiConflictChoice, at index: Int) {
        guard choices.indices.contains(index) else { return }
        choices[index] = choice
    }

    /// "Set all": every question gets `choice`.
    mutating func setAll(_ choice: FfiConflictChoice) {
        choices = Array(repeating: choice, count: choices.count)
    }

    func choice(at index: Int) -> FfiConflictChoice {
        choices.indices.contains(index) ? choices[index] : .keepPhone
    }
}

// MARK: - Holding it, and letting go

/// Where a choices screen's route is in the navigation path it was pushed
/// onto — found by the route's own token (`NavigationPath.place(of:)`),
/// never by counting.
enum ImportRoutePlace: Equatable, Sendable {
    /// The last thing in the path: its screen is the one on top.
    case onTop
    /// In the path, with something pushed over it.
    case covered
    /// Not in the path: popped, or the path was reset.
    case absent
}

/// The imports waiting on the choices screen, and everything that is
/// decided about one while it waits. At most one waits in the core at a
/// time; this is where the shell's half of it lives, so that
/// `VaultSession.lock()` drops it with everything else (it is a
/// `SecretHolder`). The navigation path carries only a token.
///
/// **What it guarantees: an import that leaves this holder unresolved has
/// been dropped in the core.** Each import is held together with the way
/// to tell the core to drop it (`dropInCore`, made by the session for the
/// opening the import belongs to — `VaultSession.dropOfImport`). That is
/// used, once, when the import is released, when another takes its place,
/// when its screen is covered or leaves the path, and when the holder
/// itself is deallocated — the screen that owns it, `ImportView`, has
/// gone. A resolve that returned has used the import up, and there is then
/// nothing to tell. So the core is never left holding a file's seeds for
/// an import nobody can answer — whether or not its screen ever appeared.
///
/// **The lock is not one of those ways, and does not need to be.** It
/// wipes the core's half with the handle; `wipe()` only forgets.
///
/// **How an import goes through here** (`Phase`): the user is *choosing*;
/// then either a resolve is *importing* it, or it is *dropped* — the core
/// has been told, the screen that started the import has not — and in the
/// end it has *ended*: the starting screen has been told, once
/// (`WaitingImport.onEnd`). What moves it along is its screen appearing
/// and disappearing, the path changing, and the resolve coming back; what
/// each of those means is decided here (`settle`), not in the view, from
/// two facts: where the screen's route is in the path, and whether the
/// screen is on screen.
@MainActor
final class WaitingImports: ObservableObject, SecretHolder {
    /// Tells the core to drop one import. Bound to the opening of the
    /// vault the import was started in: it does nothing in a later one.
    typealias DropInCore = @MainActor @Sendable () -> Void

    enum Phase: Equatable, Sendable {
        /// The core holds the import and the user is choosing.
        case choosing
        /// A resolve is running. It uses the import up itself.
        case importing
        /// The core has been told to drop the import — another screen was
        /// pushed over this one, or its route left the path. The screen
        /// that started the import has not been told yet.
        case dropped
        /// The starting screen has been told how it ended. Nothing waits.
        case ended
    }

    /// What a choices screen is to do with its own place in the path.
    enum Settle: Equatable, Sendable {
        case nothing
        /// The import has ended and this screen is on top: it goes. (By
        /// its own route — `NavigationPath.removeIfOnTop`.)
        case removeOwnRoute
    }

    private struct Held {
        let waiting: WaitingImport
        var phase = Phase.choosing
        /// Whether its screen is on screen right now.
        var isShown = false
    }

    @Published private var held: [SecretToken: Held] = [:] {
        didSet {
            // Whoever holds links back while an import asks is told of
            // every change (`ImportActivity`): the questions are up while
            // anything held has not ended.
            activity.report(name, hasQuestions: held.values.contains { $0.phase != .ended })
        }
    }
    /// What the core is still to be told, apart from `held` so that it can
    /// be read when this object is deallocated.
    private let coreDrops = CoreDrops()
    /// Where it is said that an import's questions are up, and this
    /// holder's name for itself there.
    private let activity: ImportActivity
    private let name = UUID()

    init(registry: SecretHolderRegistry = .shared, activity: ImportActivity = .shared) {
        self.activity = activity
        registry.register(self)
    }

    deinit {
        // Gone with the screen that owned it: its questions are not up
        // any more, whatever it still held.
        let activity = activity
        let name = name
        Task { @MainActor in
            activity.report(name, hasQuestions: false)
        }
        // The screen that owned this holder has gone, and with it every
        // screen that could have answered or cancelled what is still held
        // here. The core is told on the main actor, where it is called
        // from; each drop checks for itself that the vault is still in the
        // opening the import belongs to.
        let drops = coreDrops.takeAll()
        guard !drops.isEmpty else { return }
        Task { @MainActor in
            for drop in drops {
                drop()
            }
        }
    }

    // MARK: Holding

    /// Holds an import the core is waiting on, with the way to tell the
    /// core to drop it, and returns the token its screen is pushed with.
    ///
    /// At most one import waits in the core, and the call that produced
    /// this one ended any other. So an import still held here is over: the
    /// screen that started it is told that nothing was imported, and it is
    /// let go.
    func hold(_ waiting: WaitingImport, dropInCore: @escaping DropInCore) -> SecretToken {
        for other in Array(held.keys) {
            end(other, with: .cancelled)
            release(other)
        }
        let token = SecretToken()
        coreDrops.set(dropInCore, for: token)
        held[token] = Held(waiting: waiting)
        return token
    }

    func value(for token: SecretToken) -> WaitingImport? {
        held[token]?.waiting
    }

    func phase(of token: SecretToken) -> Phase? {
        held[token]?.phase
    }

    /// Whether the core has yet to be told to drop the import `token`
    /// names: it holds it, as far as the shell knows.
    func coreIsStillToBeTold(_ token: SecretToken) -> Bool {
        coreDrops.has(token)
    }

    var count: Int { held.count }

    /// What is held and how far along each import is — and nothing of the
    /// imports themselves. A value that is different whenever anything
    /// about what is held is: an import taken in or let go of, one moved
    /// on, its screen come on screen or gone off it.
    ///
    /// `ImportView` settles the holder against the path every time this
    /// changes, as it does every time the path changes. The two together
    /// are what end an import that is held with no screen in the path,
    /// *whatever* left it so: a route that was pushed and taken off again
    /// before anything was drawn leaves the path as it was — nothing
    /// changes there to be noticed — but the holder has changed.
    struct Contents: Equatable, Sendable {
        struct Import: Equatable, Sendable {
            var phase: Phase
            var isShown: Bool
        }

        fileprivate(set) var imports: [SecretToken: Import] = [:]
        var isEmpty: Bool { imports.isEmpty }
    }

    var contents: Contents {
        Contents(imports: held.mapValues { Contents.Import(phase: $0.phase, isShown: $0.isShown) })
    }

    // MARK: Letting go

    /// Tells the core to drop the import — once; after that, and after a
    /// resolve has used the import up, this does nothing. What the shell
    /// holds of it stays: its screen may still have to say what happened.
    func dropInCore(_ token: SecretToken) {
        coreDrops.take(token)?()
        if held[token]?.phase == .choosing {
            held[token]?.phase = .dropped
        }
    }

    /// Tells the screen that started the import how it ended — **once**,
    /// whoever asks and however often — having first made sure the core is
    /// not left holding it.
    func end(_ token: SecretToken, with end: ImportChoicesEnd) {
        guard let record = held[token], record.phase != .ended else { return }
        coreDrops.take(token)?()
        held[token]?.phase = .ended
        record.waiting.onEnd(end)
    }

    /// Lets go of the import: the core is told to drop it — unless it has
    /// been told already, or has used it up — and what the shell held of
    /// it goes.
    func release(_ token: SecretToken) {
        coreDrops.take(token)?()
        if held[token] != nil {
            held[token] = nil
        }
    }

    /// The vault is locking. Everything held goes, and the core is asked
    /// nothing: the lock wipes its half itself, with the handle.
    func wipe() {
        coreDrops.forgetAll()
        if !held.isEmpty {
            held = [:]
        }
    }

    // MARK: The screen, and its place in the path

    /// The import's screen has come on screen.
    func appeared(_ token: SecretToken, place: ImportRoutePlace) -> Settle {
        if held[token]?.isShown == false {
            held[token]?.isShown = true
        }
        return settle(token, place: place)
    }

    /// The import's screen has gone off screen.
    func disappeared(_ token: SecretToken, place: ImportRoutePlace) -> Settle {
        guard let record = held[token] else { return .nothing }
        if record.isShown {
            held[token]?.isShown = false
        }
        if record.phase == .choosing, place == .onTop {
            // Off screen with its route still the last in the path: what
            // it is in — the Settings sheet — is going away, and nothing
            // was imported. (Should the screen be there after all, it
            // leaves the next time it is looked at: `settle`.)
            end(token, with: .cancelled)
        }
        return settle(token, place: place)
    }

    /// **Every decision about an import that is not being carried out**,
    /// from where its route is in the path and whether its screen is on
    /// screen. Called when the screen appears and disappears, whenever the
    /// path changes — by the screen, and by `ImportView` for every import
    /// held, which is what reaches one whose screen never appeared — and
    /// after a resolve has come back. Calling it again changes nothing
    /// more.
    func settle(_ token: SecretToken, place: ImportRoutePlace) -> Settle {
        guard let record = held[token] else { return .nothing }
        switch (record.phase, place) {
        case (.importing, _):
            // The resolve uses the import up, and ends it when it returns.
            return .nothing

        case (.choosing, .onTop):
            return .nothing

        case (.choosing, .covered):
            // Another screen has been pushed over this one — an
            // `otpauth://` link opened from another app lands on Confirm
            // entry wherever the user is. This screen may never be come
            // back to, so the core is not left holding the import. If it
            // is come back to, it says the import was interrupted.
            dropInCore(token)
            return .nothing

        case (.choosing, .absent), (.dropped, .absent):
            // Its route has left the path: Back, a pop past it, or a path
            // that was reset — with the screen never having appeared, for
            // all this knows.
            dropInCore(token)
            if record.isShown {
                // Still sliding away. It is ended when it has gone, so
                // that it does not go blank on the way.
                return .nothing
            }
            end(token, with: .cancelled)
            release(token)
            return .nothing

        case (.dropped, .covered):
            return .nothing

        case (.dropped, .onTop):
            // Come back to, with nothing left to choose. Only once it is
            // really on screen and on top: a swipe back that has only
            // begun shows it with the other screen still in the path, and
            // may yet be let go of.
            guard record.isShown else { return .nothing }
            end(token, with: .failed(ImportChoicesText.interrupted))
            return .removeOwnRoute

        case (.ended, .onTop):
            return .removeOwnRoute

        case (.ended, .covered):
            // It goes when it is come back to; what is held of it goes
            // with the lock, or with the holder.
            return .nothing

        case (.ended, .absent):
            if !record.isShown {
                release(token)
            }
            return .nothing
        }
    }

    /// `settle` for every import held, each with its route's place in the
    /// path as it is now.
    func settleAll(place: (SecretToken) -> ImportRoutePlace) {
        for token in Array(held.keys) {
            _ = settle(token, place: place(token))
        }
    }

    // MARK: Carrying it out

    /// Marks the import as being carried out. `false` — and nothing done —
    /// if it is not there to be carried out: it has ended, has been
    /// dropped, or a resolve is already running. This is what keeps a
    /// second tap on Import from being a second resolve.
    func beginResolve(_ token: SecretToken) -> Bool {
        guard held[token]?.phase == .choosing else { return false }
        held[token]?.phase = .importing
        return true
    }

    /// The resolve came back, with a report or an error.
    func resolved(_ token: SecretToken, _ result: Result<FfiMergeReport, Error>) {
        // Nothing held any more: the vault locked under the resolve, the
        // lock wiped this holder, and the Lock screen is in front. Nothing
        // is said.
        guard held[token]?.phase == .importing else { return }
        switch result {
        case .success(let report):
            // Carried out: the core has used the import up.
            _ = coreDrops.take(token)
            end(token, with: .imported(report))
        case .failure(let error):
            switch ImportChoicesText.failure(for: error) {
            case .locked:
                // Not expected with anything still held (see above). The
                // Lock screen has this screen's place either way.
                held[token]?.phase = .choosing
            case .leave(let message, let stillWaits):
                if !stillWaits {
                    // The save failed and the import went with it.
                    _ = coreDrops.take(token)
                }
                // Otherwise `end` drops it in the core on the way.
                end(token, with: .failed(message))
            }
        }
    }

    /// Carries the import out with one choice for each account it asked
    /// about, off the main actor (`VaultSession.resolveImport`), and ends
    /// it with what came back. Returns once that is done; the screen then
    /// settles its place in the path. What comes back is used only if the
    /// vault is still in the opening the import was confirmed in.
    ///
    /// For as long as the call is out, the sheet the screen may be in is
    /// kept from being swiped away (`sheet`, the Settings sheet's own
    /// lock; `nil` where Import is not in a sheet): the import is going to
    /// land, and its result should have a screen to land on.
    func resolve(
        _ token: SecretToken,
        choices: [FfiConflictChoice],
        in session: VaultSession,
        keeping sheet: SheetDismissalLock? = nil
    ) async {
        guard let importId = held[token]?.waiting.importId, beginResolve(token) else { return }
        let sheetHold = sheet?.hold()
        defer {
            if let sheetHold {
                sheet?.release(sheetHold)
            }
        }
        let opening = session.opening
        do {
            let report = try await session.resolveImport(importId: importId, choices: choices)
            try session.requireStill(opening)
            resolved(token, .success(report))
        } catch {
            resolved(token, .failure(error))
        }
    }
}

// The holder has the names and notes of every account it asks about (and,
// in the closures it keeps, whatever else an import's first call found).
// It describes itself by its name and nothing else — also to `dump` and
// the debugger's summary, which would otherwise walk into what it holds.
extension WaitingImports: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    nonisolated var description: String { "WaitingImports" }
    nonisolated var debugDescription: String { description }
    nonisolated var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }
}

/// What the core is still to be told about the imports a `WaitingImports`
/// holds: for each, the call that drops it there. A thing of its own, and
/// safe to read from any thread, so that the holder can hand what is left
/// to the main actor when it is deallocated.
private final class CoreDrops: @unchecked Sendable {
    private let lock = NSLock()
    private var drops: [SecretToken: WaitingImports.DropInCore] = [:]

    func set(_ drop: @escaping WaitingImports.DropInCore, for token: SecretToken) {
        lock.lock()
        defer { lock.unlock() }
        drops[token] = drop
    }

    func has(_ token: SecretToken) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return drops[token] != nil
    }

    /// Hands out the drop for `token` and forgets it: it is made once.
    func take(_ token: SecretToken) -> WaitingImports.DropInCore? {
        lock.lock()
        defer { lock.unlock() }
        return drops.removeValue(forKey: token)
    }

    func takeAll() -> [WaitingImports.DropInCore] {
        lock.lock()
        defer { lock.unlock() }
        let all = Array(drops.values)
        drops = [:]
        return all
    }

    func forgetAll() {
        lock.lock()
        defer { lock.unlock() }
        drops = [:]
    }
}

/// One row under an account's name: a setting, as the phone has it and as
/// the file has it.
struct ImportConflictRow: Equatable, Identifiable {
    /// Which setting a row is about: every field the core can name
    /// (`FfiConflictField`), in the order it names them.
    enum Kind: Equatable, CaseIterable, Sendable {
        case issuer
        case account
        case otpType
        case algorithm
        case digits
        case period
        case counter
        case note

        /// The names are labelled as Edit account labels them.
        var label: String {
            switch self {
            case .issuer:
                return "Issuer"
            case .account:
                return "Account"
            case .otpType:
                return "Type"
            case .algorithm:
                return "Algorithm"
            case .digits:
                return "Digits"
            case .period:
                return "Period"
            case .counter:
                return "Counter"
            case .note:
                return "Note"
            }
        }
    }

    let kind: Kind
    let onPhone: String
    let inFile: String
    /// A side has nothing here — no issuer, no note — and says "None".
    /// Drawn lighter than a value.
    let phoneIsEmpty: Bool
    let fileIsEmpty: Bool

    init(_ kind: Kind, onPhone: String, inFile: String, phoneIsEmpty: Bool = false, fileIsEmpty: Bool = false) {
        self.kind = kind
        self.onPhone = onPhone
        self.inFile = inFile
        self.phoneIsEmpty = phoneIsEmpty
        self.fileIsEmpty = fileIsEmpty
    }

    var label: String { kind.label }

    /// A setting is named at most once on a card.
    var id: String { label }

    /// A name or a note is whatever was typed and can be long: at most
    /// three lines of it are shown. Everything else is shown whole.
    var maxLines: Int? {
        switch kind {
        case .issuer, .account, .note:
            return 3
        case .otpType, .algorithm, .digits, .period, .counter:
            return nil
        }
    }
}

/// The entries the phone holds, by id: where a card finds the account it
/// is about — for its header, and for the phone's side of the rows the
/// conflict does not carry (the names, the note). The one place a conflict
/// is matched to an entry.
struct PhoneEntries {
    private let byID: [String: FfiEntry]

    init(_ entries: [FfiEntry]) {
        byID = Dictionary(entries.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
    }

    /// The phone's entry a conflict is about, or `nil` if the list does
    /// not hold it.
    func entry(for conflict: FfiImportConflict) -> FfiEntry? {
        byID[conflict.entryId]
    }
}

extension ImportConflictRow: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// Which setting — a fixed word — and neither value: they can be a
    /// name or a note.
    var description: String { "ImportConflictRow(\(label))" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }
}

// MARK: - Every word on the screen

enum ImportChoicesText {
    static let title = "Choose which to keep"
    static let setAll = "Set all"
    static let thisPhone = "This iPhone"
    static let theFile = "The file"
    static let keepBoth = "Keep both"
    static let importButton = "Import"
    static let nothingChangesYet = "Nothing changes until you import."
    /// A side that has no issuer or no note.
    static let none = "None"
    /// The side that has no period (an HOTP entry) or no counter (a TOTP
    /// one).
    static let nothing = "\u{2014}"

    /// What the screen says after an import that could not be finished and
    /// has to be started again.
    static let interrupted = "This import was interrupted. Import the file again."
    /// What is said when the vault could not be saved with the import in
    /// it. From the core this is `Io`, or `Malformed` with its one fixed
    /// text for a save that did not read back (`FailedSave`). The core
    /// never reads the picked file itself, so neither is about that file:
    /// they used to be said as "couldn't read that file" and "this file's
    /// contents don't look right".
    static let couldNotSaveVault = "Ferrum couldn't save your vault. Nothing was imported."

    static func label(for choice: FfiConflictChoice) -> String {
        switch choice {
        case .keepPhone:
            return thisPhone
        case .useFile:
            return theFile
        case .keepBoth:
            return keepBoth
        }
    }

    /// The three choices, in the order the screen offers them.
    static let choicesInOrder: [FfiConflictChoice] = [.keepPhone, .useFile, .keepBoth]

    static func subtitle(questions: Int) -> String {
        if questions == 1 {
            return "1 account in this file is already on this iPhone, with different settings."
        }
        return "\(questions) accounts in this file are already on this iPhone, with different settings."
    }

    /// The lines under the list, above the button: what the import will do
    /// with the accounts it has no question about, then that nothing has
    /// happened yet.
    static func footerLines(rest: FfiImportForecast) -> [String] {
        var lines: [String] = []
        if let others = otherAccountsLine(rest: rest) {
            lines.append(others)
        }
        lines.append(nothingChangesYet)
        return lines
    }

    static func otherAccountsLine(rest: FfiImportForecast) -> String? {
        otherAccountsLine(toAdd: rest.toAdd, toSkip: rest.toSkip)
    }

    /// What the import will do with the accounts it has no question
    /// about: they are added, or skipped because the phone has them.
    /// (Nothing is updated without an answer, so there is no third part.)
    static func otherAccountsLine(toAdd: UInt32, toSkip: UInt32) -> String? {
        switch (toAdd, toSkip) {
        case (0, 0):
            return nil
        case (1, 0):
            return "1 other account in this file will be added."
        case (_, 0):
            return "\(toAdd) other accounts in this file will be added."
        case (0, 1):
            return "1 other account in this file will be skipped."
        case (0, _):
            return "\(toSkip) other accounts in this file will be skipped."
        default:
            return "Other accounts in this file: \(toAdd) will be added, \(toSkip) skipped."
        }
    }

    // MARK: The rows

    /// The rows for one account: one for each field `differs` names, in
    /// that order, and none for anything else. `entry` is the phone's
    /// entry the conflict is about (`PhoneEntries`): the conflict does not
    /// repeat what the phone has that is not a code setting.
    static func rows(for conflict: FfiImportConflict, onPhone entry: FfiEntry?) -> [ImportConflictRow] {
        conflict.differs.map { row(for: $0, of: conflict, onPhone: entry) }
    }

    /// **The one switch over what the core can name, with no `default`.**
    /// A field the core adds does not compile until it has a row here.
    private static func row(
        for field: FfiConflictField, of conflict: FfiImportConflict, onPhone entry: FfiEntry?
    ) -> ImportConflictRow {
        switch field {
        case .issuer:
            // The phone's name is on the phone's entry; the conflict's is
            // the file's.
            return textRow(.issuer, phone: entry?.issuer, file: conflict.issuer)
        case .account:
            return textRow(.account, phone: entry?.account, file: conflict.account)
        case .otpType:
            return ImportConflictRow(
                .otpType, onPhone: typeName(conflict.onPhone.otpType), inFile: typeName(conflict.inFile.otpType)
            )
        case .algorithm:
            return ImportConflictRow(
                .algorithm,
                onPhone: algorithmName(conflict.onPhone.algorithm),
                inFile: algorithmName(conflict.inFile.algorithm)
            )
        case .digits:
            return ImportConflictRow(
                .digits, onPhone: String(conflict.onPhone.digits), inFile: String(conflict.inFile.digits)
            )
        case .period:
            return ImportConflictRow(
                .period, onPhone: period(conflict.onPhone.periodSecs), inFile: period(conflict.inFile.periodSecs)
            )
        case .counter:
            return ImportConflictRow(
                .counter, onPhone: counter(conflict.onPhone.counter), inFile: counter(conflict.inFile.counter)
            )
        case .note:
            // The file's note is in the conflict exactly when `differs`
            // names the note; the phone's is on the phone's entry.
            return textRow(.note, phone: entry?.note, file: conflict.fileNote)
        }
    }

    /// A row whose two values are text the user wrote — a name, a note.
    /// A side that has none (absent, or empty) says "None".
    static func textRow(_ kind: ImportConflictRow.Kind, phone: String?, file: String?) -> ImportConflictRow {
        let phone = phone ?? ""
        let file = file ?? ""
        return ImportConflictRow(
            kind,
            onPhone: phone.isEmpty ? none : phone,
            inFile: file.isEmpty ? none : file,
            phoneIsEmpty: phone.isEmpty,
            fileIsEmpty: file.isEmpty
        )
    }

    /// The words Enter setup key uses for the two kinds of code.
    static func typeName(_ type: FfiOtpType) -> String {
        switch type {
        case .totp:
            return "Time-based (TOTP)"
        case .hotp:
            return "Counter-based (HOTP)"
        }
    }

    static func algorithmName(_ algorithm: FfiAlgorithm) -> String {
        switch algorithm {
        case .sha1:
            return "SHA-1"
        case .sha256:
            return "SHA-256"
        case .sha512:
            return "SHA-512"
        }
    }

    private static func period(_ seconds: UInt64?) -> String {
        seconds.map { "\($0) s" } ?? nothing
    }

    private static func counter(_ counter: UInt64?) -> String {
        counter.map { String($0) } ?? nothing
    }

    // MARK: The account a card is about

    /// The issuer and account name a card is headed by: **the iPhone's
    /// entry**, as the code list shows it. The names a conflict carries
    /// are the file's — they are used only if the list does not hold the
    /// entry. The one place a card's name comes from: the header, what
    /// VoiceOver is told and the choices' group label all go through here.
    static func header(for conflict: FfiImportConflict, onPhone entry: FfiEntry?) -> (issuer: String?, account: String) {
        if let entry {
            return (entry.issuer, entry.account)
        }
        return (conflict.issuer, conflict.account)
    }

    /// An account's name as the code list shows it: the issuer, or the
    /// account name where there is no issuer.
    static func accountTitle(issuer: String?, account: String) -> String {
        if let issuer, !issuer.isEmpty {
            return issuer
        }
        return account
    }

    // MARK: What VoiceOver is told

    /// One account and its rows, as one thing to hear: "Demo Cloud,
    /// alex-dev. Digits: this iPhone 6, the file 8."
    static func spokenSummary(
        for conflict: FfiImportConflict, onPhone entry: FfiEntry?, rows: [ImportConflictRow]
    ) -> String {
        let header = header(for: conflict, onPhone: entry)
        var name = accountTitle(issuer: header.issuer, account: header.account)
        if let issuer = header.issuer, !issuer.isEmpty {
            name += ", " + header.account
        }
        let spokenRows = rows.map { row in
            // What the row shows three lines of at most is read out in
            // about that measure too.
            let capped = row.maxLines != nil
            return "\(row.label): this iPhone \(spoken(row.onPhone, capped: capped)), "
                + "the file \(spoken(row.inFile, capped: capped))."
        }
        return ([name + "."] + spokenRows).joined(separator: " ")
    }

    /// The most of a name or a note that is read out as one side of a row:
    /// about what three lines show of it at the widest. A note can be
    /// 4,096 characters, and a card is heard as one thing — two whole
    /// notes would be minutes of speech with no way past them.
    static let mostCharactersSpoken = 120
    /// What follows a side that was cut short, so that it is heard to be.
    static let andMore = ", and more"

    /// One side of a row, as it is read out. The dash is not something to
    /// read out.
    static func spoken(_ value: String, capped: Bool) -> String {
        if value == nothing {
            return "none"
        }
        guard capped, value.count > mostCharactersSpoken else { return value }
        let start = value.prefix(mostCharactersSpoken).trimmingCharacters(in: .whitespacesAndNewlines)
        return start + andMore
    }

    /// The name of an account's group of three choices.
    static func choiceGroupLabel(for conflict: FfiImportConflict, onPhone entry: FfiEntry?) -> String {
        let header = header(for: conflict, onPhone: entry)
        return "Which to keep for \(accountTitle(issuer: header.issuer, account: header.account))"
    }

    // MARK: How a resolve that failed ends

    /// What to do when `resolveImport` did not return a report.
    enum Failure: Equatable {
        /// The vault locked. The Lock screen is taking over; nothing is
        /// said and nothing is done here.
        case locked
        /// The import is over. Leave the screen and say this. `stillWaits`
        /// is true in the one case in which the core is still holding the
        /// import (the wrong number of choices), so that it is dropped on
        /// the way out.
        case leave(message: String, stillWaits: Bool)
    }

    static func failure(for error: Error) -> Failure {
        if VaultFailureMessage.isLocked(error) {
            return .locked
        }
        if let vaultError = error as? FfiVaultError {
            if FailedSave.isOne(vaultError) {
                // The save failed — the write, or the read-back of what
                // was sealed (the core's one fixed text for it) — and the
                // import is gone. Nothing else the core can answer here is
                // a failed save, and nothing else is said as one.
                return .leave(message: couldNotSaveVault, stillWaits: false)
            }
            if case .WrongNumberOfChoices = vaultError {
                return .leave(message: interrupted, stillWaits: true)
            }
        }
        // `NoImportWaiting` — something else changed the vault, or started
        // another import, while the screen was up — and anything this
        // screen has no name for. Asking the core to drop an import it no
        // longer holds does nothing, so it is asked either way.
        return .leave(message: interrupted, stillWaits: true)
    }
}
