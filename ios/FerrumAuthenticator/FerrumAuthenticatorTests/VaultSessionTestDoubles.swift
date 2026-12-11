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
//    test set, reports whatever key material the test says the Keychain
//    holds, and records what the session asked of it.
//  - `ScriptedReauthenticationProvider` answers each re-authentication in
//    turn from a list, and counts how often it was asked.
//  - `VaultSessionSandbox` owns the temporary directory and the defaults
//    suite a session under test is pointed at, so nothing here reads or
//    changes the test host app's own vault, Keychain items or preferences.
//
//  Shared by `VaultSessionUnopenableTests` and `ExportReauthenticationTests`.
//

import Foundation
import XCTest
@testable import FerrumAuthenticator

final class FakeVaultKeyProvider: VaultKeyProviding, @unchecked Sendable {
    private let lock = NSLock()

    private var _presence: KeyMaterialPresence
    private var _unlockResult: Result<ReleasedVaultKey, Error>
    private var _removalError: Error?
    private var _unlockCallCount = 0
    private var _wipeCallCount = 0
    private var _removeCallCount = 0
    private var _baselineClearCount = 0

    init(
        presence: KeyMaterialPresence,
        unlockResult: Result<ReleasedVaultKey, Error> = .failure(VaultKeyStoreError.authenticationFailed(-128))
    ) {
        _presence = presence
        _unlockResult = unlockResult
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

    var unlockResult: Result<ReleasedVaultKey, Error> {
        get { locked { _unlockResult } }
        set { locked { _unlockResult = newValue } }
    }

    /// When set, `removeKeyMaterial()` throws it and removes nothing.
    var removalError: Error? {
        get { locked { _removalError } }
        set { locked { _removalError = newValue } }
    }

    var unlockCallCount: Int { locked { _unlockCallCount } }
    var wipeCallCount: Int { locked { _wipeCallCount } }
    var removeCallCount: Int { locked { _removeCallCount } }
    var baselineClearCount: Int { locked { _baselineClearCount } }

    func unlockVaultKey(reason: String, acknowledgingEnrollmentChange: Bool) async throws -> ReleasedVaultKey {
        let result = locked { () -> Result<ReleasedVaultKey, Error> in
            _unlockCallCount += 1
            return _unlockResult
        }
        return try result.get()
    }

    func wipeVaultKey() {
        locked { _wipeCallCount += 1 }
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
