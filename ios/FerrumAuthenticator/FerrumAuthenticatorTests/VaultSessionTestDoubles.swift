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
    }

    private let condition = NSCondition()
    private var _calls: [String] = []
    private var _lockCallCount = 0
    private var _isLocked = false
    private var _answersLockedAnyway = false
    private var _holdsSlowCalls = false
    private var _heldCallEnding = HeldCallEnding.stoppedByTheLock
    private var _insideSlowCall = 0

    let label: String
    let entry: FfiEntry
    let importReport = FfiMergeReport(added: 3, updated: 1, skipped: 0)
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
        condition.unlock()
        if stopped { throw FfiVaultError.Locked }
        return result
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
        return [entry]
    }

    func addEntry(draft: FfiEntryDraft) throws -> FfiEntry {
        try begin("addEntry")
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
        try begin("generateHotpCode")
        return FfiCode(code: "123456", validUntil: UInt64.max)
    }

    func deleteEntry(id: String) throws {
        try begin("deleteEntry")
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
        return true
    }

    func importFerrumvault(bytes: Data, passphrase: String) throws -> FfiMergeReport {
        try slow("importFerrumvault", importReport)
    }

    func importGoogleMigration(migrationUri: String) throws -> FfiGoogleMigrationImportResult {
        try begin("importGoogleMigration")
        return FfiGoogleMigrationImportResult(
            report: importReport, total: 4, unsupported: 0, batchSize: nil, batchIndex: nil
        )
    }

    func importPlainOtpauthList(text: String) throws -> FfiPlainListImportResult {
        try begin("importPlainOtpauthList")
        return FfiPlainListImportResult(report: importReport, badLines: [])
    }

    func importEnte(text: String) throws -> FfiPlainListImportResult {
        try begin("importEnte")
        return FfiPlainListImportResult(report: importReport, badLines: [])
    }

    func importAegis(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importAegis")
        return FfiThirdPartyImportResult(report: importReport, total: 4, skipped: [])
    }

    func importCxf(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importCxf")
        return FfiThirdPartyImportResult(report: importReport, total: 4, skipped: [])
    }

    func importProton(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importProton")
        return FfiThirdPartyImportResult(report: importReport, total: 4, skipped: [])
    }

    func importTwofas(text: String) throws -> FfiThirdPartyImportResult {
        try begin("importTwofas")
        return FfiThirdPartyImportResult(report: importReport, total: 4, skipped: [])
    }

    func reorder(orderedIds: [String]) throws {
        try begin("reorder")
    }

    func setFavorite(id: String, favorite: Bool) throws -> FfiEntry {
        try begin("setFavorite")
        return entry
    }

    func updateEntry(id: String, issuer: String?, account: String, note: String?) throws -> FfiEntry {
        try begin("updateEntry")
        return entry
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
