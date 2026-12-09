//
//  VaultSession.swift
//  FerrumAuthenticator
//
//  Sprint S3: the app's one piece of shared state — the unlocked vault
//  handle and the entry list the Code list screen renders. Owns the only
//  path that turns `VaultKeyStore`'s 32 raw key bytes into an open
//  `VaultHandle` and back into nothing (on `lock()`), so there is exactly
//  one place in the shell holding the vault key for longer than a single
//  call, matching `ios-platform-security`'s "SwiftUI state hygiene" note.
//
//  This is *not* the full lock/auto-lock mechanism (FR-LK-1/2/5) — that is
//  S4's job. For S3, `unlock()` is the de facto lock gate: nothing reaches
//  the Code list without a successful `VaultKeyStore.unlockVaultKey()` call
//  first, whether that happens during onboarding's app-lock step or on a
//  later launch via `UnlockGateView`. There is no auto-lock timer, no
//  switcher-privacy overlay, and no per-action re-authentication yet.
//

import Foundation

/// User-facing errors this session can report, distinct from the raw
/// `VaultKeyStoreError`/`FfiVaultError` cases underneath so views don't have
/// to know those types' shapes.
enum VaultSessionError: Error, Equatable {
    case devicePasscodeNotSet
    case authenticationFailed
    case vaultUnavailable(String)
    case notUnlocked

    var message: String {
        switch self {
        case .devicePasscodeNotSet:
            return "Ferrum needs a device passcode to protect your vault. "
                + "Go to Settings \u{2192} Face ID & Passcode, set one, then come back and try again."
        case .authenticationFailed:
            return "Authentication was cancelled or didn't succeed. Try again."
        case .vaultUnavailable(let detail):
            return "Ferrum couldn't open your vault (\(detail))."
        case .notUnlocked:
            return "Unlock Ferrum before doing that."
        }
    }

    static func from(_ error: Error) -> VaultSessionError {
        if let keyStoreError = error as? VaultKeyStoreError {
            switch keyStoreError {
            case .passcodeNotSet:
                return .devicePasscodeNotSet
            case .authenticationFailed:
                return .authenticationFailed
            case .keyGenerationFailed, .keychainFailed, .inconsistentKeyState,
                 .cryptoOperationFailed, .unexpectedKeyLength:
                return .vaultUnavailable(String(describing: keyStoreError))
            }
        }
        if let vaultError = error as? FfiVaultError {
            return .vaultUnavailable(vaultError.errorDescription ?? String(describing: vaultError))
        }
        if let pathError = error as? VaultPathsError {
            return .vaultUnavailable(String(describing: pathError))
        }
        return .vaultUnavailable(error.localizedDescription)
    }
}

@MainActor
final class VaultSession: ObservableObject {
    @Published private(set) var isUnlocked = false
    @Published private(set) var entries: [FfiEntry] = []
    @Published private(set) var lastError: VaultSessionError?

    private let keyStore: VaultKeyStore
    private var handle: VaultHandle?

    init(keyStore: VaultKeyStore = VaultKeyStore()) {
        self.keyStore = keyStore
    }

    /// Authenticates (Face ID/Touch ID/passcode, via `VaultKeyStore`) and
    /// opens the on-device vault at `VaultPaths.vaultFileURL()`. Safe to
    /// call again after a prior failure (e.g. the user cancelled) — it
    /// never leaves the session in a half-unlocked state.
    @discardableResult
    func unlock() async -> Bool {
        lastError = nil
        do {
            let vaultKey = try await keyStore.unlockVaultKey()
            let path = try VaultPaths.vaultFileURL().path
            let handle = try VaultHandle(path: path, vaultKey: vaultKey)
            self.handle = handle
            self.isUnlocked = true
            refreshEntries()
            return true
        } catch {
            self.handle = nil
            self.isUnlocked = false
            self.lastError = .from(error)
            return false
        }
    }

    /// Drops this session's copy of the vault key and handle. Nothing
    /// sensitive should survive this call (I2/I5) — there is no timer-based
    /// auto-lock calling this yet (S4), but anything that does call it must
    /// find a clean slate.
    func lock() {
        keyStore.wipeVaultKey()
        handle = nil
        entries = []
        isUnlocked = false
    }

    func refreshEntries() {
        guard let handle else {
            entries = []
            return
        }
        entries = handle.listEntries()
    }

    /// FR-AC-5: the only place a draft becomes a saved entry. Called from
    /// Confirm entry's Save action, never earlier.
    @discardableResult
    func addEntry(draft: FfiEntryDraft) throws -> FfiEntry {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let entry = try handle.addEntry(draft: draft)
        refreshEntries()
        return entry
    }

    func currentCode(entryId: String) throws -> FfiCode {
        guard let handle else { throw VaultSessionError.notUnlocked }
        return try handle.currentCode(entryId: entryId)
    }
}
