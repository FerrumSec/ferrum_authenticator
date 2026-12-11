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
//  2026-12-11, owner's decisions:
//
//  - A vault that can no longer be opened has a way out. Before every
//    unlock, and once at launch, the session reads what is actually on the
//    device (`DeviceVaultFacts`: is there a vault file, is there key
//    material) and publishes what follows (`deviceAssessment`). A vault
//    whose key is gone is reported as `.vaultUnopenable` without a prompt;
//    one whose key the core refuses after a successful unwrap is reported
//    the same way afterwards. Every other failure — a cancelled or failed
//    authentication, a lockout, anything unclassified — stays "try again".
//    `eraseUnopenableVault()` is the way out, and works in no other state.
//    Nothing on this path shows an error's own text (I2): `forUnlockFailure`
//    maps to fixed strings only.
//  - A device with no vault file and no key material is a first run
//    whatever its preferences say: the onboarding flag and the biometric
//    baseline that a restore brought along are cleared, so the app
//    onboards instead of unlocking into an empty vault.
//  - Every export authenticates afresh. `exportToPassphrase`,
//    `exportOtpauthList` and `exportCxf` ask for Face ID / the passcode
//    themselves, each time, before anything is sealed — the session no
//    longer has an export call that does not.
//
//  2026-12-11, seeds and keys do not outlive their use in the shell:
//
//  - `lock()` is the one place in the shell where "the vault is locking"
//    is handled. It first has every seed-, passphrase- or key-bearing
//    value the shell holds given up (`SecretHolderRegistry.wipeAll()` —
//    see `SecretHolders.swift` for what holds them and what "given up"
//    can mean for each type), then lets go of the core's handle. When the
//    core gains an explicit "wipe now" call on that handle, `lock()` is
//    where it goes; the spot is marked. The one seed-bearing value a lock
//    leaves alone, by the owner's decision, is an `otpauth://` link that
//    was opened and is still waiting to reach Confirm entry
//    (`DeepLinkCoordinator`).
//  - The vault key is in the shell only for the length of `unlock()`: it
//    is overwritten as soon as the core has been handed it, and equally
//    when the unlock fails.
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
    /// The vault can no longer be opened on this device, provably and for
    /// good. The Lock screen gives this its own layout (and the erase
    /// action); it is never produced by a failed authentication.
    case vaultUnopenable(VaultUnopenableReason)
    /// What is on the device could not be read just now. Nothing is
    /// concluded from that; the user tries again.
    case vaultStateUnknown
    /// The unlock failed for a reason that is neither the user's
    /// authentication nor a proven dead end. A fixed message, whatever the
    /// underlying error was.
    case unlockFailed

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
        case .vaultUnopenable(let reason):
            return "\(UnopenableVaultCopy.headline). \(UnopenableVaultCopy.explanation(for: reason))"
        case .vaultStateUnknown:
            return "Ferrum couldn't check what is stored on this iPhone just now. Try again."
        case .unlockFailed:
            return "Ferrum couldn't open your vault. Try again."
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

    /// What a failed `VaultSession.unlock()` is reported as. Separate from
    /// `from(_:)` because here the difference between "try again" and
    /// "this can never work" decides whether erasing is offered, and
    /// because nothing on the Lock screen may carry an error's own text.
    ///
    /// Permanent — and only these:
    /// - the key store found a wrapped vault key with no wrapping key
    ///   (`inconsistentKeyState`): nothing can unwrap it;
    /// - the core's authenticated decryption refused the key for the vault
    ///   file (`FfiVaultError.Tampered` from opening it). `keyOrigin` says
    ///   which case that is: an unwrapped key means the user authenticated
    ///   and the key on this device is not this file's key (or the file is
    ///   damaged) — `.keyRejected`; a key generated by this very unlock
    ///   means the file's own key was not on the device at all —
    ///   `.keyMissing`.
    ///
    /// Everything else is retryable: a cancelled, failed or locked-out
    /// authentication and a Secure Enclave refusal all arrive as
    /// `authenticationFailed` and cannot be told apart, so none of them is
    /// ever treated as permanent; Keychain and key-generation failures may
    /// be transient; and the core's other errors (a file it cannot read, a
    /// format or version it does not know) do not prove the vault is lost —
    /// a newer build may well open it.
    static func forUnlockFailure(_ error: Error, keyOrigin: ReleasedVaultKey.Origin?) -> VaultSessionError {
        if let keyStoreError = error as? VaultKeyStoreError {
            switch keyStoreError {
            case .passcodeNotSet:
                return .devicePasscodeNotSet
            case .authenticationFailed:
                return .authenticationFailed
            case .biometryEnrollmentChanged:
                return .biometryEnrollmentChanged
            case .inconsistentKeyState:
                return .vaultUnopenable(.keyMissing)
            case .keyGenerationFailed, .keychainFailed, .cryptoOperationFailed, .unexpectedKeyLength:
                return .unlockFailed
            }
        }
        if let vaultError = error as? FfiVaultError {
            if case .Tampered = vaultError, let keyOrigin {
                return .vaultUnopenable(keyOrigin == .unwrappedExisting ? .keyRejected : .keyMissing)
            }
            return .vaultFileError(VaultFileErrorMessage.message(for: vaultError))
        }
        return .unlockFailed
    }
}

/// The vault file and the onboarding flag, as `VaultSession` reaches them.
/// The production value is `.system()`; tests point it at a temporary
/// directory and a defaults suite of their own, so a session under test
/// never reads or changes the host app's real vault or preferences.
struct VaultStorage {
    /// Whether the vault file is there. Creates nothing.
    var vaultFilePresence: () -> VaultFilePresence
    /// The path the core opens. Creates the vault's directory if needed.
    var vaultFilePath: () throws -> String
    /// Removes the vault file and anything the core left beside it.
    var removeVaultFile: () throws -> Void
    var clearOnboardingFlag: () -> Void

    static func system(
        defaults: UserDefaults = .standard,
        applicationSupportDirectory: URL? = nil
    ) -> VaultStorage {
        VaultStorage(
            vaultFilePresence: {
                VaultPaths.vaultFilePresence(applicationSupportDirectory: applicationSupportDirectory)
            },
            vaultFilePath: {
                try VaultPaths.vaultFileURL(applicationSupportDirectory: applicationSupportDirectory).path
            },
            removeVaultFile: {
                try VaultPaths.removeVaultFile(applicationSupportDirectory: applicationSupportDirectory)
            },
            clearOnboardingFlag: {
                defaults.removeObject(forKey: OnboardingFlag.defaultsKey)
            }
        )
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

    /// What the device held the last time it was read: at launch
    /// (`assessDevice()`), before each unlock, and after an erase.
    /// `RootView` routes on it (`LaunchRoute`). `.undetermined` until the
    /// first reading — creating a session reads nothing.
    @Published private(set) var deviceAssessment: DeviceVaultAssessment = .undetermined

    /// Counts the system prompts this app has itself put on screen (Face
    /// ID/passcode here; the camera-permission alert from the two scanner
    /// screens). `AppLockCoordinator` hands this to `AutoLockController`,
    /// which uses it to avoid auto-locking on the app's own prompt.
    let systemPrompts: SelfInitiatedPromptTracker

    private let keyStore: any VaultKeyProviding
    private let reauthProvider: ReauthenticationProvider
    private let storage: VaultStorage
    /// Everything outside this object that holds a seed, a passphrase or
    /// key bytes while the vault is open. Wiped in `lock()`.
    private let secrets: SecretHolderRegistry
    private var handle: VaultHandle?

    init(
        keyStore: any VaultKeyProviding = VaultKeyStore(),
        reauthProvider: ReauthenticationProvider = SystemReauthenticationProvider(),
        systemPrompts: SelfInitiatedPromptTracker = SelfInitiatedPromptTracker(),
        storage: VaultStorage = .system(),
        secrets: SecretHolderRegistry = .shared
    ) {
        self.keyStore = keyStore
        self.reauthProvider = reauthProvider
        self.systemPrompts = systemPrompts
        self.storage = storage
        self.secrets = secrets
    }

    // MARK: What is on this device

    private func currentFacts() -> DeviceVaultFacts {
        DeviceVaultFacts(vaultFile: storage.vaultFilePresence(), keyMaterial: keyStore.keyMaterialPresence())
    }

    /// Reads what is on the device and acts on the two findings that need
    /// no authentication to be certain of:
    ///
    /// - nothing here at all (`.firstRun`): the onboarding flag and the
    ///   biometric baseline, if a restore brought them along, are stale and
    ///   are cleared;
    /// - a vault that cannot be opened (`.unopenable`): reported in
    ///   `lastError`, so the Lock screen says so instead of prompting.
    ///
    /// Looks only — two Keychain existence queries and one file lookup; no
    /// prompt, nothing released. Called by the app at launch and by
    /// `unlock()` before each attempt. While the vault is open there is
    /// nothing to find out, and nothing is read.
    @discardableResult
    func assessDevice() -> DeviceVaultAssessment {
        guard handle == nil else { return deviceAssessment }
        let assessment = currentFacts().assessment
        adopt(assessment)
        return assessment
    }

    private func adopt(_ assessment: DeviceVaultAssessment) {
        switch assessment {
        case .firstRun:
            keyStore.clearBiometryEnrollmentBaseline()
            storage.clearOnboardingFlag()
            if case .vaultUnopenable = lastError { lastError = nil }
        case .unopenable(let reason):
            lastError = .vaultUnopenable(reason)
        case .openable, .undetermined:
            if case .vaultUnopenable = lastError { lastError = nil }
        }
        deviceAssessment = assessment
    }

    /// Erases a vault that can no longer be opened — the vault file, the
    /// wrapped key and its wrapping key, the biometric baseline and the
    /// onboarding flag — so the app starts over at onboarding. Returns
    /// whether it did.
    ///
    /// Does nothing unless this session has itself established that the
    /// vault is unopenable (`lastError` is `.vaultUnopenable`), and
    /// `VaultEraser` re-reads the device before removing anything. It
    /// never runs against an open vault, releases no key and shows
    /// nothing (I5, I8). The caller is responsible for the user's explicit
    /// confirmation.
    @discardableResult
    func eraseUnopenableVault() -> Bool {
        guard handle == nil, !isUnlocked, case .vaultUnopenable(let reason) = lastError else {
            return false
        }
        let eraser = VaultEraser(
            facts: { [unowned self] in self.currentFacts() },
            removeKeyMaterial: { [keyStore] in try keyStore.removeKeyMaterial() },
            clearBiometryBaseline: { [keyStore] in keyStore.clearBiometryEnrollmentBaseline() },
            removeVaultFile: storage.removeVaultFile,
            clearOnboardingFlag: storage.clearOnboardingFlag
        )
        do {
            try eraser.erase(proven: reason)
            lastError = nil
            deviceAssessment = .firstRun
            return true
        } catch {
            // Say what is true of the device now, not what was true before
            // the attempt.
            let facts = currentFacts()
            switch facts.assessment {
            case .firstRun:
                // Everything is gone after all; only the tidying-up was
                // missed.
                adopt(.firstRun)
                return true
            case .unopenable(let reasonNow):
                adopt(.unopenable(reasonNow))
            case .openable, .undetermined:
                if !VaultEraser.mayErase(provenReason: reason, facts: facts) {
                    // No longer provably unopenable: back to an ordinary
                    // locked vault, with nothing offered but "try again".
                    lastError = .vaultStateUnknown
                    deviceAssessment = facts.assessment
                }
                // Otherwise nothing was removed and the same rejected key
                // and vault file are still there: the state stands.
            }
            return false
        }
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
    ///
    /// Before anything is asked of the user, the device is read
    /// (`assessDevice()`): a vault whose key material is gone is reported
    /// as `.vaultUnopenable` at once — no prompt, and no new key generated
    /// beside a vault file it could never open — and a reading that could
    /// not be taken ends the attempt with `.vaultStateUnknown` rather than
    /// risk either mistake.
    @discardableResult
    func unlock(acknowledgingEnrollmentChange: Bool = false) async -> Bool {
        lastError = nil
        switch assessDevice() {
        case .unopenable:
            // `assessDevice()` has put it in `lastError`.
            return false
        case .undetermined:
            lastError = .vaultStateUnknown
            return false
        case .firstRun, .openable:
            break
        }

        // The vault key is in the shell for the length of this call and no
        // longer. Whichever way the call ends — the core took its copy, the
        // core refused the key, the vault file could not be found — the
        // bytes the key store released are overwritten on the way out.
        var released: ReleasedVaultKey?
        defer { released?.wipe() }

        var keyOrigin: ReleasedVaultKey.Origin?
        do {
            // The unwrap is what raises Face ID/the passcode sheet; counted
            // as a self-initiated prompt only for as long as that call
            // takes, whichever way it ends.
            let key = try await systemPrompts.withPrompt {
                try await self.keyStore.unlockVaultKey(
                    reason: "Unlock your Ferrum vault",
                    acknowledgingEnrollmentChange: acknowledgingEnrollmentChange
                )
            }
            released = key
            keyOrigin = key.origin
            let path = try storage.vaultFilePath()
            let handle = try VaultHandle(path: path, vaultKey: key.key)
            self.handle = handle
            self.isUnlocked = true
            self.deviceAssessment = .openable
            refreshEntries()
            return true
        } catch {
            self.handle = nil
            self.isUnlocked = false
            let failure = VaultSessionError.forUnlockFailure(error, keyOrigin: keyOrigin)
            if case .vaultUnopenable(let reason) = failure {
                deviceAssessment = .unopenable(reason)
            }
            self.lastError = failure
            return false
        }
    }

    /// **The one place in the shell where "the vault is locking" is
    /// handled.** Everything that locks the vault — the auto-lock policy
    /// through `AppLockCoordinator`, and anything added later — calls
    /// this, and nothing else in the shell reacts to a lock by clearing
    /// state of its own. Nothing sensitive survives it (I2/I5/I8):
    ///
    /// 1. Every seed, passphrase and key-bearing value the shell holds
    ///    outside the core is given up, synchronously, before anything is
    ///    published: passphrase fields, the secret being typed, a pasted
    ///    list, an account waiting on Confirm entry, the link behind an
    ///    open QR sheet, the bytes of a plain-text export
    ///    (`SecretHolderRegistry`). The screens holding them are about to
    ///    be torn down as well, but the wipe does not wait for that.
    ///    One thing is deliberately not among them: an `otpauth://` link
    ///    that has been opened and not yet reached Confirm entry stays
    ///    held across a lock (`DeepLinkCoordinator`; owner's decision,
    ///    2026-12-11).
    /// 2. The core's handle is let go, which today is what makes the core
    ///    drop the vault key and the decrypted entries.
    /// 3. The published state goes back to "locked", which is what swaps
    ///    the screens for the Lock screen.
    ///
    /// It is called on every resign-active under "Immediately", also when
    /// the vault is locked already; that is harmless.
    func lock() {
        secrets.wipeAll()

        // The core's explicit "wipe now" call on the handle belongs here,
        // on the handle that is about to be released, once the core has
        // one. Until then, dropping the last reference is the wipe.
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
    // and don't. `exportToPassphrase` is the one call here that is not a
    // thin forward: it authenticates first (see its own comment).

    /// FR-EX-1 and FR-LK-5: exports the vault's current entries, encrypted
    /// under `passphrase` — after a fresh authentication, every time. The
    /// gate is in here rather than left to the screen (owner's decision,
    /// 2026-12-11: every export asks again): the screen used to
    /// authenticate once on opening and could then export any number of
    /// times. A cancelled or failed authentication throws
    /// `VaultSessionError.authenticationFailed` and nothing is sealed.
    func exportToPassphrase(passphrase: String) async throws -> Data {
        try await authenticateForExport(reason: Self.encryptedExportReason)
        guard let handle else { throw VaultSessionError.notUnlocked }
        return try handle.exportToPassphrase(passphrase: passphrase)
    }

    static let encryptedExportReason = "Confirm it's you to export your vault"
    static let plainTextExportReason = "Confirm it's you to export an unprotected copy of your vault"

    /// One export, one authentication: never satisfied by an earlier one,
    /// and independent of `isUnlocked` (FR-LK-5). The vault has to be open
    /// both before the prompt — there is no point asking otherwise — and
    /// after it, since leaving the app while the prompt is up locks it.
    /// Whatever the authentication failed with is reported as the one
    /// fixed `authenticationFailed`, never as its own text (I2).
    private func authenticateForExport(reason: String) async throws {
        guard handle != nil else { throw VaultSessionError.notUnlocked }
        do {
            try await withFreshAuthentication(reason: reason) {}
        } catch {
            throw VaultSessionError.authenticationFailed
        }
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
    /// (`PlainTextExportView`) is responsible for the unprotected-file
    /// warning. The FR-LK-5 authentication is done here, afresh for every
    /// call, exactly as in `exportToPassphrase`; a locked vault throws
    /// rather than yielding an empty file. Read-only: never refreshes
    /// `entries`.
    func exportOtpauthList() async throws -> String {
        try await authenticateForExport(reason: Self.plainTextExportReason)
        guard let handle else { throw VaultSessionError.notUnlocked }
        return handle.exportOtpauthList()
    }

    /// FR-EX-3: this handle's current entries as a plaintext CXF 1.0 JSON
    /// file. Same warning responsibility, and the same authentication on
    /// every call, as `exportOtpauthList` above. HOTP entries are excluded
    /// and counted in `skippedHotp` (CXF has no HOTP credential type).
    func exportCxf() async throws -> FfiCxfExportResult {
        try await authenticateForExport(reason: Self.plainTextExportReason)
        guard let handle else { throw VaultSessionError.notUnlocked }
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
