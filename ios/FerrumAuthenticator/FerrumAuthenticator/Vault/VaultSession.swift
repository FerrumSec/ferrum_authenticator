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
//  Sprint S4 adds: the real Lock screen's distinct FR-LK-4 path
//  (`unlock(acknowledgingEnrollmentChange:)`), `lock()` now being driven by
//  `AppLockCoordinator`'s auto-lock timer as well as any future manual
//  "lock now" affordance, and `withFreshAuthentication` — FR-LK-5's
//  re-authentication mechanism for export/show-QR/delete. That gate is
//  deliberately independent of `isUnlocked`: per `ios-platform-security`,
//  "a fresh `evaluatePolicy` call scoped to that action, not a check of
//  'is the app currently unlocked'" — so it is exercised here even though
//  no sensitive-action screen calls it yet (Entry detail/Export/Show-QR are
//  later sprints).
//
//  2026-12-11 review fix: both calls here that put a system prompt on
//  screen — the Secure Enclave unwrap inside `unlock()` and
//  `withFreshAuthentication`'s re-authentication — now run inside
//  `systemPrompts.withPrompt`, so `AutoLockController` can tell the
//  resign-active those prompts cause apart from the user leaving the app.
//  Without that, the default "Immediately" auto-lock locked the vault under
//  the FR-LK-5 prompt itself and `action` then failed with `.notUnlocked`.
//

import Foundation
import LocalAuthentication

/// User-facing errors this session can report, distinct from the raw
/// `VaultKeyStoreError`/`FfiVaultError` cases underneath so views don't have
/// to know those types' shapes.
enum VaultSessionError: Error, Equatable {
    case devicePasscodeNotSet
    case authenticationFailed
    case biometryEnrollmentChanged
    case vaultUnavailable(String)
    case vaultFileError(String)
    case notUnlocked

    var message: String {
        switch self {
        case .devicePasscodeNotSet:
            return "Ferrum needs a device passcode to protect your vault. "
                + "Go to Settings \u{2192} Face ID & Passcode, set one, then come back and try again."
        case .authenticationFailed:
            return "Authentication was cancelled or didn't succeed. Try again."
        case .biometryEnrollmentChanged:
            return "Your enrolled Face ID or Touch ID changed. Enter your device passcode once to keep using Ferrum."
        case .vaultUnavailable(let detail):
            return "Ferrum couldn't open your vault (\(detail))."
        case .vaultFileError(let message):
            // Already rendered by `VaultFileErrorMessage.message(for:)` in
            // `from(_:)` below - the same fixed-string mapper Import/Export
            // use (invariant I2). Stored pre-rendered, not as the raw
            // `FfiVaultError`, because that type isn't `Equatable` and this
            // enum needs to stay so (`LockScreenView`'s `== .biometry...`
            // checks).
            return message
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
            case .biometryEnrollmentChanged:
                return .biometryEnrollmentChanged
            case .keyGenerationFailed, .keychainFailed, .inconsistentKeyState,
                 .cryptoOperationFailed, .unexpectedKeyLength:
                return .vaultUnavailable(String(describing: keyStoreError))
            }
        }
        if let vaultError = error as? FfiVaultError {
            return .vaultFileError(VaultFileErrorMessage.message(for: vaultError))
        }
        if let pathError = error as? VaultPathsError {
            return .vaultUnavailable(String(describing: pathError))
        }
        return .vaultUnavailable(error.localizedDescription)
    }
}

/// FR-LK-5's re-authentication mechanism, factored out as a seam: the
/// production implementation is a fresh `LAContext.evaluatePolicy(
/// .deviceOwnerAuthentication, ...)` call per `ios-platform-security`
/// exactly — biometrics falling back to the device passcode automatically,
/// same as the Lock screen's own policy, but scoped to one action rather
/// than the whole app session. Tests substitute a fake so this can be
/// exercised without a live biometric/passcode prompt.
protocol ReauthenticationProvider: Sendable {
    func reauthenticate(reason: String) async throws
}

struct SystemReauthenticationProvider: ReauthenticationProvider {
    func reauthenticate(reason: String) async throws {
        let context = LAContext()
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                if success {
                    continuation.resume()
                } else {
                    continuation.resume(throwing: error ?? VaultSessionError.authenticationFailed)
                }
            }
        }
    }
}

@MainActor
final class VaultSession: ObservableObject {
    @Published private(set) var isUnlocked = false
    @Published private(set) var entries: [FfiEntry] = []
    @Published private(set) var lastError: VaultSessionError?

    /// Counts the system prompts this app has itself put on screen (Face
    /// ID/passcode here; the camera-permission alert from the two scanner
    /// screens). `AppLockCoordinator` hands this to `AutoLockController`,
    /// which uses it to avoid auto-locking on the app's own prompt.
    let systemPrompts: SelfInitiatedPromptTracker

    private let keyStore: VaultKeyStore
    private let reauthProvider: ReauthenticationProvider
    private var handle: VaultHandle?

    init(
        keyStore: VaultKeyStore = VaultKeyStore(),
        reauthProvider: ReauthenticationProvider = SystemReauthenticationProvider(),
        systemPrompts: SelfInitiatedPromptTracker = SelfInitiatedPromptTracker()
    ) {
        self.keyStore = keyStore
        self.reauthProvider = reauthProvider
        self.systemPrompts = systemPrompts
    }

    /// Authenticates (Face ID/Touch ID/passcode, via `VaultKeyStore`) and
    /// opens the on-device vault at `VaultPaths.vaultFileURL()`. Safe to
    /// call again after a prior failure (e.g. the user cancelled) — it
    /// never leaves the session in a half-unlocked state.
    ///
    /// `acknowledgingEnrollmentChange` is `true` only when the Lock screen
    /// already showed the user the FR-LK-4 "your biometrics changed, use
    /// your passcode" message and the user chose to continue — see
    /// `VaultKeyStoreError.biometryEnrollmentChanged`'s doc comment for why
    /// this still succeeds rather than permanently losing the vault.
    @discardableResult
    func unlock(acknowledgingEnrollmentChange: Bool = false) async -> Bool {
        lastError = nil
        do {
            // The unwrap is what raises Face ID/the passcode sheet; counted
            // as a self-initiated prompt only for as long as that call
            // takes, whichever way it ends.
            let vaultKey = try await systemPrompts.withPrompt {
                try await self.keyStore.unlockVaultKey(acknowledgingEnrollmentChange: acknowledgingEnrollmentChange)
            }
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

    /// FR-AC-4: generates `entryId`'s next HOTP code and **persists the
    /// advanced counter** — the mutating counterpart to `currentCode`
    /// above, which only ever reads. Unlike that thin forward, this
    /// follows the `addEntry`/`setFavorite`/`updateEntry`
    /// mutating-method pattern and calls `refreshEntries()` on success,
    /// so `entry.counter` is current for every observer of `entries`
    /// (`CodeListView`, `EntryDetailView`) right away, not just the one
    /// code value this returns. Calling this on a TOTP entry throws
    /// `FfiVaultError.NotApplicableForTotp` — callers are expected to
    /// gate on `entry.otpType == .hotp` first (see `HotpGenerateControl`),
    /// so this isn't expected to be hit in practice, but it still
    /// propagates like any other `FfiVaultError` would (same thin-forward
    /// shape as `currentCode`/`nextCode` — no mapping here; callers map
    /// via `VaultSessionError.from(_:)`/`VaultFileErrorMessage`, same as
    /// every other `FfiVaultError` catch site).
    @discardableResult
    func generateHotpCode(entryId: String) throws -> FfiCode {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let code = try handle.generateHotpCode(entryId: entryId)
        refreshEntries()
        return code
    }

    // MARK: Sprint S5 — export/import (FR-EX-1, FR-EX-2, FR-IM-1/2/3)
    //
    // Every call below is a thin forward to `VaultHandle`, matching
    // `addEntry`/`currentCode` above — `VaultSession` stays the one place
    // in the shell holding the handle, and every screen goes through it
    // rather than reaching for a handle of its own. The three importers
    // mutate the vault, so each refreshes `entries` on success, same as
    // `addEntry`; `exportToPassphrase` and `hasChangedSince` are read-only
    // and don't.

    /// FR-EX-1: exports the vault's current in-memory entries, encrypted
    /// under `passphrase`. The caller (`ExportView`) is responsible for the
    /// FR-LK-5 re-authentication gate *before* calling this — this method
    /// itself does not re-authenticate, matching `addEntry`/`currentCode`
    /// above (this session's `isUnlocked` gate is a separate, coarser check
    /// than FR-LK-5's per-action one; see `withFreshAuthentication`).
    func exportToPassphrase(passphrase: String) throws -> Data {
        guard let handle else { throw VaultSessionError.notUnlocked }
        return try handle.exportToPassphrase(passphrase: passphrase)
    }

    /// FR-EX-2's backup-banner convenience, forwarded as-is.
    func hasChangedSince(unixTime: Int64) -> Bool {
        guard let handle else { return false }
        return handle.hasChangedSince(unixTime: unixTime)
    }

    /// FR-IM-1: imports a `.ferrumvault` file's bytes under `passphrase`,
    /// merging into this session's vault. A wrong passphrase (or a
    /// corrupted file) throws before any state here changes — `entries` is
    /// only refreshed after a successful merge.
    @discardableResult
    func importFerrumvault(bytes: Data, passphrase: String) throws -> FfiMergeReport {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let report = try handle.importFerrumvault(bytes: bytes, passphrase: passphrase)
        refreshEntries()
        return report
    }

    /// FR-IM-2: imports one scanned Google Authenticator migration QR code.
    /// Called once per scanned code — the caller (`GoogleMigrationImportView`)
    /// owns accumulating `n of m` progress across several calls.
    @discardableResult
    func importGoogleMigration(migrationUri: String) throws -> FfiGoogleMigrationImportResult {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let result = try handle.importGoogleMigration(migrationUri: migrationUri)
        refreshEntries()
        return result
    }

    /// FR-IM-3: imports a plain `otpauth://` list, one URI per line. Bad
    /// lines never fail the whole batch (see `FfiPlainListImportResult`).
    @discardableResult
    func importPlainOtpauthList(text: String) throws -> FfiPlainListImportResult {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let result = try handle.importPlainOtpauthList(text: text)
        refreshEntries()
        return result
    }

    /// FR-LK-5: export, show-QR, and delete must each re-authenticate even
    /// when the app is already unlocked — a separate gate from
    /// `isUnlocked`, deliberately not short-circuited by it. `action` only
    /// runs after a *fresh* `reauthProvider.reauthenticate(reason:)`
    /// success; any failure (cancel, wrong passcode, lockout) propagates
    /// without running `action` at all.
    ///
    /// No sensitive-action screen calls this yet this sprint (Entry
    /// detail/Export/Show-QR are later sprints) — it exists so the
    /// mechanism itself is built and tested now, per this sprint's own
    /// scope note, not invoked from a placeholder screen built just to
    /// exercise it.
    ///
    /// The re-authentication is counted as a self-initiated prompt
    /// (`systemPrompts`) for exactly as long as it is on screen — success,
    /// failure and cancellation alike — so the resign-active it causes does
    /// not auto-lock the vault out from under `action`. `action` itself
    /// runs after the prompt has been counted back down.
    @discardableResult
    func withFreshAuthentication<T>(
        reason: String,
        action: () throws -> T
    ) async throws -> T {
        try await systemPrompts.withPrompt {
            try await self.reauthProvider.reauthenticate(reason: reason)
        }
        return try action()
    }

    // MARK: Sprint S6 — third-party importers and plaintext export
    // (FR-IM-4, FR-IM-5, FR-EX-3)
    //
    // Same thin-forward-and-refresh shape as the S5 importers above. Every
    // one of these calls takes already-decoded text (I3: this shell only
    // reads raw file bytes and decodes them as UTF-8 before handing the
    // string to the core — it never inspects the CXF/Aegis/2FAS/Proton
    // JSON, or the Ente `otpauth://` list, itself).

    /// FR-IM-4: imports a CXF 1.0 JSON export. HOTP-shaped credentials are
    /// counted in the result's `skipped`, never silently dropped (CXF has
    /// no HOTP credential type).
    @discardableResult
    func importCxf(text: String) throws -> FfiThirdPartyImportResult {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let result = try handle.importCxf(text: text)
        refreshEntries()
        return result
    }

    /// FR-IM-5: imports an Aegis plaintext export. An encrypted export
    /// throws `FfiVaultError.AegisEncrypted` before this session's state
    /// changes at all.
    @discardableResult
    func importAegis(text: String) throws -> FfiThirdPartyImportResult {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let result = try handle.importAegis(text: text)
        refreshEntries()
        return result
    }

    /// FR-IM-5: imports a 2FAS plaintext backup. An encrypted (password-
    /// protected) backup throws `FfiVaultError.TwoFasEncrypted`.
    @discardableResult
    func importTwofas(text: String) throws -> FfiThirdPartyImportResult {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let result = try handle.importTwofas(text: text)
        refreshEntries()
        return result
    }

    /// FR-IM-5: imports an Ente Auth plaintext export — the same
    /// one-`otpauth://`-per-line shape as `importPlainOtpauthList`, so this
    /// returns the same `FfiPlainListImportResult` (bad lines, not
    /// warnings).
    @discardableResult
    func importEnte(text: String) throws -> FfiPlainListImportResult {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let result = try handle.importEnte(text: text)
        refreshEntries()
        return result
    }

    /// FR-IM-5: imports a Proton Authenticator export. A password-protected
    /// export throws `FfiVaultError.ProtonPasswordProtected`; a Steam Guard
    /// entry is counted in `skipped` (non-RFC scheme).
    @discardableResult
    func importProton(text: String) throws -> FfiThirdPartyImportResult {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let result = try handle.importProton(text: text)
        refreshEntries()
        return result
    }

    /// FR-EX-3: this handle's current entries as a plaintext `otpauth://`
    /// list, one URI per line. **Not passphrase-protected** — the caller
    /// (`PlainTextExportView`) is responsible for FR-LK-5's re-
    /// authentication gate and the unprotected-file warning *before*
    /// calling this, exactly as `exportToPassphrase` already documents for
    /// itself. Read-only: never refreshes `entries`.
    func exportOtpauthList() -> String {
        guard let handle else { return "" }
        return handle.exportOtpauthList()
    }

    /// FR-EX-3: this handle's current entries as a plaintext CXF 1.0 JSON
    /// file. Same re-authentication/warning responsibility as
    /// `exportOtpauthList` above. HOTP entries are excluded and counted in
    /// `skippedHotp` (CXF has no HOTP credential type).
    func exportCxf() -> FfiCxfExportResult {
        guard let handle else { return FfiCxfExportResult(data: Data(), exported: 0, skippedHotp: 0) }
        return handle.exportCxf()
    }

    // MARK: Sprint S6 — Entry detail actions (FR-OR-2 through FR-OR-5,
    // FR-AC-6)
    //
    // Same thin-forward-and-refresh shape as every other `VaultHandle` call
    // above — `VaultSession` stays the one place in the shell holding the
    // handle, and `EntryDetailView`/`CodeListView`/`ConfirmEntryView` go
    // through it rather than reaching for a handle of their own.
    // `updateEntry`/`setFavorite`/`deleteEntry`/`reorder` all mutate the
    // vault, so each refreshes `entries` on success, same as `addEntry`;
    // `entryOtpauthUri` and `findDuplicate` are read-only and don't.

    /// FR-OR-3: updates issuer/account/note on an existing entry. Never
    /// touches the secret, algorithm, digits, or period/counter —
    /// `VaultHandle.updateEntry`'s own signature has no parameter for any
    /// of those (see that method's doc comment), so there is nothing here
    /// that could accidentally pass one through either.
    @discardableResult
    func updateEntry(id: String, issuer: String?, account: String, note: String?) throws -> FfiEntry {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let entry = try handle.updateEntry(id: id, issuer: issuer, account: account, note: note)
        refreshEntries()
        return entry
    }

    /// FR-OR-2: toggles an entry's favorite flag. `refreshEntries()` below
    /// calls `listEntries()`, which re-derives the favorites-first display
    /// order itself — this session never re-sorts `entries` on its own.
    @discardableResult
    func setFavorite(id: String, favorite: Bool) throws -> FfiEntry {
        guard let handle else { throw VaultSessionError.notUnlocked }
        let entry = try handle.setFavorite(id: id, favorite: favorite)
        refreshEntries()
        return entry
    }

    /// FR-OR-2: persists a new display order for the ids in `orderedIds`.
    /// Sending the full list of every currently-visible id is always a
    /// safe call — an id omitted from `orderedIds` simply keeps its
    /// existing `sort`, per `VaultHandle.reorder`'s own doc comment, so a
    /// caller reordering only part of the list (e.g. a search-filtered
    /// subset) doesn't corrupt the rest.
    func reorder(orderedIds: [String]) throws {
        guard let handle else { throw VaultSessionError.notUnlocked }
        try handle.reorder(orderedIds: orderedIds)
        refreshEntries()
    }

    /// FR-OR-4: tombstones an entry. The caller (`EntryDetailView`) is
    /// responsible for the "can lock you out" warning and the FR-LK-5
    /// re-authentication gate *before* calling this, exactly as
    /// `exportToPassphrase` already documents for itself — this method
    /// itself does not re-authenticate.
    func deleteEntry(id: String) throws {
        guard let handle else { throw VaultSessionError.notUnlocked }
        try handle.deleteEntry(id: id)
        refreshEntries()
    }

    /// FR-OR-5/I2: the fourth sanctioned seed-exit path (alongside add,
    /// import, export). **The caller must already have re-authenticated
    /// (FR-LK-5) before calling this** — this method itself does not,
    /// matching `VaultHandle.entryOtpauthUri`'s own doc comment exactly
    /// (the same shell/core split `exportToPassphrase` already has). The
    /// returned URI is read-only here and this method never refreshes
    /// `entries` or caches the result anywhere beyond returning it.
    func entryOtpauthUri(id: String) throws -> String {
        guard let handle else { throw VaultSessionError.notUnlocked }
        return try handle.entryOtpauthUri(id: id)
    }

    /// FR-AC-6: checks whether `draft` matches an entry already in this
    /// vault (secret + issuer + account, entirely compared inside Rust —
    /// see `VaultHandle.findDuplicate`'s own doc comment). Returns `nil`
    /// when `handle` is unavailable, same as a vault with no matching
    /// entry — there's nothing to warn about either way.
    func findDuplicate(draft: FfiEntryDraft) -> FfiEntry? {
        guard let handle else { return nil }
        return handle.findDuplicate(draft: draft)
    }
}
