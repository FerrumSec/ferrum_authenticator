//
//  VaultSessionTestDoubles.swift
//  FerrumAuthenticatorTests
//
//  What lets the real `VaultSession` be driven end to end in a test — the
//  real core, a real vault file in a temporary directory — without the
//  device authentication the real key store needs:
//
//  - `FakeVaultKeyProvider` stands in for `VaultKeyStore` behind the
//    `VaultKeyProviding` seam. It hands back whatever key (or error) the
//    test set — a fresh copy on every unlock, as the real store does, and
//    it remembers the last copy it handed out so a test can see what the
//    session did with it — reports whatever key material the test says
//    the Keychain holds and whether the device has a passcode, and records
//    what the session asked of it.
//  - `ScriptedReauthenticationProvider` answers each re-authentication in
//    turn from a list, and counts how often it was asked.
//  - `VaultSessionSandbox` owns the temporary directory and the defaults
//    suite a session under test is pointed at, so nothing here reads or
//    changes the test host app's own vault, Keychain items or preferences.
//
//  - `DuringUnlock` lets a test do something to a session at the moment
//    its unlock prompt would be on screen.
//  - `FakeVaultHandle` stands in for the core's `VaultHandle` behind
//    `VaultStorage.openVault`: it records what the session asked of it,
//    answers `Locked` to everything once it has been locked, and can hold
//    one of the two slow calls "inside the core" until a test lets it go —
//    which is how "the lock arrived while an import was running" is made
//    to happen at an exact moment instead of by luck.
//  - `InterposingReauthentication` runs an `async` closure where the
//    re-authentication prompt would be on screen, so a test can lock the
//    vault *and unlock it again* under a prompt.
//
//  Shared by every test file that drives a real `VaultSession`.
//
//  2026-12-12: every import now answers with an outcome — carried out, or
//  waiting for the user's choices. `FakeVaultHandle` can be told to answer
//  either (`importAsks`), holds a waiting import the way the core does —
//  one at a time, ended by anything that changes the vault — and can hold
//  a resolve "inside the core" like the other slow calls.
//  `FfiImportOutcome.report()` is for the many tests that import something
//  no question can arise about.
//

import Foundation
import XCTest
@testable import FerrumAuthenticator

final class FakeVaultKeyProvider: VaultKeyProviding, @unchecked Sendable {
    private let lock = NSLock()

    private var _presence: KeyMaterialPresence
    private var _devicePasscode = DevicePasscodePresence.set
    private var _unlockResult: Result<ReleasedVaultKey, Error>
    private let whileUnlocking: (@MainActor @Sendable () -> Void)?
    private var _removalError: Error?
    private var _lastReleased: ReleasedVaultKey?
    private var _unlockCallCount = 0
    private var _removeCallCount = 0
    private var _baselineClearCount = 0

    /// `whileUnlocking` runs on the main actor at the point where the real
    /// key store would have its Face ID / passcode prompt on screen.
    init(
        presence: KeyMaterialPresence,
        unlockResult: Result<ReleasedVaultKey, Error> = .failure(VaultKeyStoreError.authenticationFailed(-128)),
        whileUnlocking: (@MainActor @Sendable () -> Void)? = nil
    ) {
        _presence = presence
        _unlockResult = unlockResult
        self.whileUnlocking = whileUnlocking
    }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    var presence: KeyMaterialPresence {
        get { locked { _presence } }
        set { locked { _presence = newValue } }
    }

    /// Whether the device has a passcode. Set, unless a test says not.
    var devicePasscode: DevicePasscodePresence {
        get { locked { _devicePasscode } }
        set { locked { _devicePasscode = newValue } }
    }

    var unlockResult: Result<ReleasedVaultKey, Error> {
        get { locked { _unlockResult } }
        set { locked { _unlockResult = newValue } }
    }

    /// When set, `removeKeyMaterial()` throws it and removes nothing.
    var removalError: Error? {
        get { locked { _removalError } }
        set { locked { _removalError = newValue } }
    }

    /// The key most recently handed to the session — the very object, so
    /// its bytes show whether the session overwrote them.
    var lastReleased: ReleasedVaultKey? { locked { _lastReleased } }

    var unlockCallCount: Int { locked { _unlockCallCount } }
    var removeCallCount: Int { locked { _removeCallCount } }
    var baselineClearCount: Int { locked { _baselineClearCount } }

    func devicePasscodePresence() -> DevicePasscodePresence {
        devicePasscode
    }

    func unlockVaultKey(reason: String, acknowledgingEnrollmentChange: Bool) async throws -> ReleasedVaultKey {
        let result = locked { () -> Result<ReleasedVaultKey, Error> in
            _unlockCallCount += 1
            return _unlockResult
        }
        if let whileUnlocking {
            await whileUnlocking()
        }
        // A copy in a buffer of its own for each unlock: the session
        // overwrites what it is handed, and the key this fake was set up
        // with must still be there for the next one.
        let configured = try result.get()
        let released = ReleasedVaultKey(
            bytes: WipeableBytes(copying: [UInt8](configured.key)),
            origin: configured.origin
        )
        locked { _lastReleased = released }
        return released
    }

    func keyMaterialPresence() -> KeyMaterialPresence {
        presence
    }

    func removeKeyMaterial() throws {
        let error = locked { () -> Error? in
            _removeCallCount += 1
            if _removalError == nil { _presence = .none }
            return _removalError
        }
        if let error { throw error }
    }

    func clearBiometryEnrollmentBaseline() {
        locked { _baselineClearCount += 1 }
    }
}

/// What a test wants done while an unlock is in progress — at the point
/// where the Face ID / passcode prompt would be up. Handed to
/// `FakeVaultKeyProvider(whileUnlocking:)` as `{ during.run() }` before the
/// session exists, and given the session and the body afterwards.
@MainActor
final class DuringUnlock {
    var session: VaultSession?
    var body: (VaultSession) -> Void = { _ in }

    func run() {
        if let session {
            body(session)
        }
    }
}

/// Answers each re-authentication from `answers`, in order; once they run
/// out, every further request fails. `whilePromptIsUp` runs at the point
/// where the system prompt would be on screen.
final class ScriptedReauthenticationProvider: ReauthenticationProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var answers: [Bool]
    private var _requestCount = 0
    private var _reasons: [String] = []
    private let whilePromptIsUp: @MainActor @Sendable () -> Void

    init(answers: [Bool], whilePromptIsUp: @escaping @MainActor @Sendable () -> Void = {}) {
        self.answers = answers
        self.whilePromptIsUp = whilePromptIsUp
    }

    var requestCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _requestCount
    }

    var reasons: [String] {
        lock.lock()
        defer { lock.unlock() }
        return _reasons
    }

    private func nextAnswer(for reason: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        _requestCount += 1
        _reasons.append(reason)
        return answers.isEmpty ? false : answers.removeFirst()
    }

    func reauthenticate(reason: String) async throws {
        let succeeded = nextAnswer(for: reason)
        await whilePromptIsUp()
        if !succeeded {
            // What LocalAuthentication reports for a cancelled prompt, with
            // text of its own that must never reach the screen.
            throw NSError(
                domain: "com.apple.LocalAuthentication",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: "RAW_LOCALAUTHENTICATION_TEXT"]
            )
        }
    }
}

/// A temporary Application Support directory and a private defaults suite.
final class VaultSessionSandbox {
    let directory: URL
    let defaults: UserDefaults
    private let suiteName: String

    init(_ name: String) {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(name)-\(UUID().uuidString)", isDirectory: true)
        suiteName = "\(name).\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)!
    }

    deinit {
        try? FileManager.default.removeItem(at: directory)
        UserDefaults.standard.removePersistentDomain(forName: suiteName)
    }

    var storage: VaultStorage {
        .system(defaults: defaults, applicationSupportDirectory: directory)
    }

    var vaultFilePresence: VaultFilePresence {
        VaultPaths.vaultFilePresence(applicationSupportDirectory: directory)
    }

    func vaultFileURL() throws -> URL {
        try VaultPaths.vaultFileURL(applicationSupportDirectory: directory)
    }

    var onboardingFlag: Bool {
        get { defaults.bool(forKey: OnboardingFlag.defaultsKey) }
        set { defaults.set(newValue, forKey: OnboardingFlag.defaultsKey) }
    }

    /// A 32-byte key that differs for each `seed`.
    static func key(seed: UInt8) -> Data {
        Data((0..<32).map { seed &+ UInt8($0) })
    }

    /// Writes a real vault file sealed under `key`, holding `accounts`
    /// accounts, exactly as the app would: through the core.
    @discardableResult
    func createVault(sealedUnder key: Data, accounts: Int = 1) throws -> [FfiEntry] {
        let handle = try VaultHandle(path: try vaultFileURL().path, vaultKey: key)
        return try (0..<accounts).map { index in
            let draft = try validateManualEntry(
                otpType: .totp, issuer: "Example \(index)", account: "user\(index)@example.com",
                secretBase32: "JBSWY3DPEHPK3PXP", algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
            )
            return try handle.addEntry(draft: draft)
        }
    }
}

// MARK: - A handle that records, locks, and can be held mid-call

final class FakeVaultHandle: VaultHandleProtocol, @unchecked Sendable {
    /// How a slow call that was held, and released after the handle was
    /// locked, ends — the two ways the core documents.
    enum HeldCallEnding {
        /// It had not reached the vault: `Locked`, nothing written.
        case stoppedByTheLock
        /// It was already in the vault and finished first; its result
        /// stands, and reaches the shell after the lock.
        case finishedFirst
        /// The core broke it off on the way out, lock or no lock — a
        /// panic after the hold (`PlantedPanic`).
        case brokeOff
    }

    private let condition = NSCondition()
    private var _calls: [String] = []
    private var _lockCallCount = 0
    private var _isLocked = false
    private var _answersLockedAnyway = false
    private var _holdsSlowCalls = false
    private var _heldCallEnding = HeldCallEnding.stoppedByTheLock
    private var _insideSlowCall = 0
    private var _importAsks: [FfiImportConflict]?
    private var _waitingImportId: UInt64?
    private var _importsStarted: UInt64 = 0
    private var _resolveFailure: FfiVaultError?
    private var _resolvedChoices: [[FfiConflictChoice]] = []
    private var _blockers: [FfiExportBlocker] = []
    private var _breaksOff: Set<String> = []
    private var _breaksOffEverything = false
    private var _hasChangedAnswer = true
    private var _listed: [FfiEntry]?

    let label: String
    let entry: FfiEntry
    let importReport = FfiMergeReport(added: 3, updated: 1, skipped: 0)
    /// What a resolve reports: not the same numbers as `importReport`, so
    /// that a test can tell which of the two it was handed.
    let resolveReport = FfiMergeReport(added: 5, updated: 2, skipped: 1)
    let importForecast = FfiImportForecast(toAdd: 4, toSkip: 0)
    let exportedFile = Data("FAKE-FERRUMVAULT-FILE".utf8)
    static let link = "otpauth://totp/Example:fake?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    init(label: String = "handle") {
        self.label = label
        entry = FfiEntry(
            id: "entry-of-\(label)", otpType: .totp, issuer: "Example", account: label, algorithm: .sha1,
            digits: 6, periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0, createdAt: 1, updatedAt: 1
        )
    }

    private func synchronized<T>(_ body: () throws -> T) rethrows -> T {
        condition.lock()
        defer { condition.unlock() }
        return try body()
    }

    // MARK: What a test sets and reads

    /// The calls that the "core" breaks off (panics under), by name.
    var breaksOff: Set<String> {
        get { synchronized { _breaksOff } }
        set { synchronized { _breaksOff = newValue } }
    }

    /// Every call is broken off.
    var breaksOffEverything: Bool {
        get { synchronized { _breaksOffEverything } }
        set { synchronized { _breaksOffEverything = newValue } }
    }

    /// What `hasChangedSince` answers.
    var hasChangedAnswer: Bool {
        get { synchronized { _hasChangedAnswer } }
        set { synchronized { _hasChangedAnswer = newValue } }
    }

    /// What `listEntries` answers: `[entry]`, unless a test says otherwise
    /// (no accounts at all, for a new phone).
    var listed: [FfiEntry] {
        get { synchronized { _listed ?? [entry] } }
        set { synchronized { _listed = newValue } }
    }

    /// Every method called, in order, by name.
    var calls: [String] { synchronized { _calls } }
    var lockCallCount: Int { synchronized { _lockCallCount } }
    var isLocked: Bool { synchronized { _isLocked } }

    /// The core answering `Locked` on a handle the session still believes
    /// is open. Nothing in the shell produces this; it is how the mapping
    /// of that answer is tested at every call.
    var answersLockedAnyway: Bool {
        get { synchronized { _answersLockedAnyway } }
        set { synchronized { _answersLockedAnyway = newValue } }
    }

    /// While set, `importFerrumvault` and `exportToPassphrase` stop inside
    /// the call until `releaseSlowCalls()`.
    var holdsSlowCalls: Bool {
        get { synchronized { _holdsSlowCalls } }
        set { synchronized { _holdsSlowCalls = newValue } }
    }

    var heldCallEnding: HeldCallEnding {
        get { synchronized { _heldCallEnding } }
        set { synchronized { _heldCallEnding = newValue } }
    }

    /// When set, every import answers that it needs choices about these
    /// accounts and leaves an import waiting, instead of importing.
    var importAsks: [FfiImportConflict]? {
        get { synchronized { _importAsks } }
        set { synchronized { _importAsks = newValue } }
    }

    /// The id of the import that is waiting, if one is.
    var waitingImportId: UInt64? { synchronized { _waitingImportId } }

    /// When set, a resolve of the waiting import fails with this — and,
    /// as in the core, uses the import up (except for the wrong number of
    /// choices, which leaves it waiting).
    var resolveFailure: FfiVaultError? {
        get { synchronized { _resolveFailure } }
        set { synchronized { _resolveFailure = newValue } }
    }

    /// The choices each resolve that reached the vault was given.
    var resolvedChoices: [[FfiConflictChoice]] { synchronized { _resolvedChoices } }

    /// What `entriesBlockingExport` answers.
    var blockers: [FfiExportBlocker] {
        get { synchronized { _blockers } }
        set { synchronized { _blockers = newValue } }
    }

    /// A conflict to ask about: enough of one for a screen to draw.
    static func conflict(account: String = "asked@example.com") -> FfiImportConflict {
        let phone = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
        let file = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 8, periodSecs: 30, counter: nil)
        return FfiImportConflict(
            entryId: "entry-asked-about", issuer: "Example", account: account,
            onPhone: phone, inFile: file, differs: [.digits], fileNote: nil
        )
    }

    /// Whether a slow call is, right now, stopped inside the handle.
    var isInsideSlowCall: Bool { synchronized { _insideSlowCall > 0 } }

    func releaseSlowCalls() {
        condition.lock()
        _holdsSlowCalls = false
        condition.broadcast()
        condition.unlock()
    }

    /// Suspends until a slow call has stopped inside the handle.
    func waitUntilInsideSlowCall(file: StaticString = #filePath, line: UInt = #line) async {
        for _ in 0..<5_000 {
            if isInsideSlowCall { return }
            try? await Task.sleep(nanoseconds: 1_000_000)
        }
        XCTFail("no slow call reached the handle", file: file, line: line)
    }

    // MARK: How every call begins

    private func begin(_ name: String) throws {
        try synchronized {
            _calls.append(name)
            if _isLocked || _answersLockedAnyway { throw FfiVaultError.Locked }
            // A panic in the core, as it reaches the shell: an error that
            // is none of the core's own, describing itself by the panic's
            // text (`PlantedPanic`).
            if _breaksOffEverything || _breaksOff.contains(name) { throw PlantedPanic() }
        }
    }

    /// The two calls the core does its slow work in without holding the
    /// vault: refused at once on a locked handle; otherwise (if a test
    /// asked) held, and on release ended as `heldCallEnding` says when the
    /// handle was locked meanwhile.
    private func slow<T>(_ name: String, _ result: T) throws -> T {
        try begin(name)
        condition.lock()
        _insideSlowCall += 1
        while _holdsSlowCalls {
            condition.wait()
        }
        _insideSlowCall -= 1
        let stopped = _isLocked && _heldCallEnding == .stoppedByTheLock
        let brokeOff = _heldCallEnding == .brokeOff
        condition.unlock()
        if brokeOff { throw PlantedPanic() }
        if stopped { throw FfiVaultError.Locked }
        return result
    }

    /// A call that changes the vault ends an import that was waiting, as
    /// in the core.
    private func change(_ name: String) throws {
        try begin(name)
        synchronized { _waitingImportId = nil }
    }

    /// How every import ends: carried out, or — if a test said so — left
    /// waiting for choices, in the place of whichever was waiting before.
    private func importOutcome() -> FfiImportOutcome {
        synchronized {
            _waitingImportId = nil
            guard let conflicts = _importAsks else {
                return .imported(report: importReport)
            }
            _importsStarted += 1
            _waitingImportId = _importsStarted
            return .needsChoices(importId: _importsStarted, conflicts: conflicts, rest: importForecast)
        }
    }

    // MARK: VaultHandleProtocol

    func lock() {
        synchronized {
            _calls.append("lock")
            _lockCallCount += 1
            _isLocked = true
        }
    }

    func listEntries() throws -> [FfiEntry] {
        try begin("listEntries")
        return listed
    }

    func addEntry(draft: FfiEntryDraft) throws -> FfiEntry {
        try change("addEntry")
        return entry
    }

    func currentCode(entryId: String) throws -> FfiCode {
        try begin("currentCode")
        return FfiCode(code: "123456", validUntil: 30)
    }

    func nextCode(entryId: String) throws -> FfiCode {
        try begin("nextCode")
        return FfiCode(code: "654321", validUntil: 60)
    }

    func generateHotpCode(entryId: String) throws -> FfiCode {
        try change("generateHotpCode")
        return FfiCode(code: "123456", validUntil: UInt64.max)
    }

    func deleteEntry(id: String) throws {
        try change("deleteEntry")
    }

    func entryOtpauthUri(id: String) throws -> String {
        try begin("entryOtpauthUri")
        return Self.link
    }

    func exportCxf() throws -> FfiCxfExportResult {
        try begin("exportCxf")
        return FfiCxfExportResult(data: Data(Self.link.utf8), exported: 1, skippedHotp: 0)
    }

    func exportOtpauthList() throws -> String {
        try begin("exportOtpauthList")
        return Self.link
    }

    func exportToPassphrase(passphrase: String) throws -> Data {
        try slow("exportToPassphrase", exportedFile)
    }

    func findDuplicate(draft: FfiEntryDraft) throws -> FfiEntry? {
        try begin("findDuplicate")
        return entry
    }

    func hasChangedSince(unixTime: Int64) throws -> Bool {
        try begin("hasChangedSince")
        return hasChangedAnswer
    }

    func importFerrumvault(bytes: Data, passphrase: String) throws -> FfiFerrumVaultImportResult {
        _ = try slow("importFerrumvault", ())
        return FfiFerrumVaultImportResult(outcome: importOutcome(), total: 4, skipped: [])
    }

    func importGoogleMigration(migrationUri: String) throws -> FfiGoogleMigrationImportResult {
        try begin("importGoogleMigration")
        return FfiGoogleMigrationImportResult(
            outcome: importOutcome(), total: 4, unsupported: 0, batchSize: nil, batchIndex: nil
        )
    }

    func importPlainOtpauthList(text: String) throws -> FfiPlainListImportResult {
        try begin("importPlainOtpauthList")
        return FfiPlainListImportResult(outcome: importOutcome(), badLines: [])
    }

    func importEnte(text: String) throws -> FfiPlainListImportResult {
        try begin("importEnte")
        return FfiPlainListImportResult(outcome: importOutcome(), badLines: [])
    }

    func importAegis(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importAegis")
        return FfiThirdPartyImportResult(outcome: importOutcome(), total: 4, skipped: [])
    }

    func importCxf(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importCxf")
        return FfiThirdPartyImportResult(outcome: importOutcome(), total: 4, skipped: [])
    }

    func importProton(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importProton")
        return FfiThirdPartyImportResult(outcome: importOutcome(), total: 4, skipped: [])
    }

    func importTwofas(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importTwofas")
        return FfiThirdPartyImportResult(outcome: importOutcome(), total: 4, skipped: [])
    }

    /// As the core's: slow (it saves), refused on a locked handle, and —
    /// once it reaches the vault — it uses the waiting import up whether
    /// or not it then succeeds, except when the number of choices is wrong.
    func resolveImport(importId: UInt64, choices: [FfiConflictChoice]) throws -> FfiMergeReport {
        _ = try slow("resolveImport", ())
        return try synchronized {
            guard _waitingImportId == importId else { throw FfiVaultError.NoImportWaiting }
            if case .WrongNumberOfChoices? = _resolveFailure {
                throw _resolveFailure!
            }
            _waitingImportId = nil
            _resolvedChoices.append(choices)
            if let failure = _resolveFailure { throw failure }
            return resolveReport
        }
    }

    func cancelImport(importId: UInt64) throws {
        try begin("cancelImport")
        synchronized {
            if _waitingImportId == importId { _waitingImportId = nil }
        }
    }

    func entriesBlockingExport() throws -> [FfiExportBlocker] {
        try begin("entriesBlockingExport")
        return blockers
    }

    func reorder(orderedIds: [String]) throws {
        try change("reorder")
    }

    func setFavorite(id: String, favorite: Bool) throws -> FfiEntry {
        try change("setFavorite")
        return entry
    }

    func updateEntry(id: String, issuer: String?, account: String, note: String?) throws -> FfiEntry {
        try change("updateEntry")
        return entry
    }
}

struct ImportAskedForChoices: Error {}

extension FfiImportOutcome {
    /// The report of an import that was carried out. For a test that
    /// imports something no question can arise about: an import that asks
    /// instead fails it.
    func report(file: StaticString = #filePath, line: UInt = #line) throws -> FfiMergeReport {
        guard case .imported(let report) = self else {
            XCTFail("the import asked for choices instead of being carried out", file: file, line: line)
            throw ImportAskedForChoices()
        }
        return report
    }
}

/// Runs `whilePromptIsUp` — which may itself suspend — at the point where
/// the re-authentication prompt would be on screen, then succeeds or fails
/// as told.
struct InterposingReauthentication: ReauthenticationProvider {
    let succeeds: Bool
    let whilePromptIsUp: @MainActor @Sendable () async -> Void

    func reauthenticate(reason: String) async throws {
        await whilePromptIsUp()
        if !succeeds {
            throw NSError(
                domain: "com.apple.LocalAuthentication",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: "RAW_LOCALAUTHENTICATION_TEXT"]
            )
        }
    }
}

/// What the generated binding raises when the core panics, as far as
/// anything outside the generated file can tell: an error of a type that
/// is none of the core's own, which describes itself by the panic's text.
/// (The real one is private to `ferrum_ffi.swift`; the real core cannot
/// be asked to panic.) The text is planted so that a test can look for
/// it everywhere it must not be.
struct PlantedPanic: LocalizedError, CustomStringConvertible, CustomDebugStringConvertible {
    static let text = "PLANTED_PANIC_TEXT with a seed in it: JBSWY3DPEHPK3PXP"

    var errorDescription: String? { Self.text }
    var failureReason: String? { Self.text }
    var description: String { Self.text }
    var debugDescription: String { Self.text }
}
