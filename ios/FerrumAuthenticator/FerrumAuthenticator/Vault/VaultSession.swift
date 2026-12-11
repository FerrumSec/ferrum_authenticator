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
//  2026-12-11, security review of the above:
//
//  - Whether the device has a passcode is established before anything
//    else is read or concluded (`DeviceVaultFacts.devicePasscode`). With
//    none, the session reports `.devicePasscodeNotSet` and nothing else —
//    no "cannot be opened" verdict, no erase.
//  - A verdict is not left standing. `assessDevice()` is called again
//    whenever what it reads could have changed — when the app becomes
//    active (`AppLockCoordinator`), when the Lock screen appears, before
//    an erase is offered for confirmation — and replaces or withdraws
//    whatever it reported before. A rejected key, which the device's
//    facts cannot show, stands only for as long as the vault file is the
//    very one the key was refused for (`VaultFileIdentity`).
//  - With no vault file on the device there is nothing to lose, so when
//    an unlock fails there for a reason other than the user cancelling or
//    a biometric lockout, the session offers to start over
//    (`startOverOffered`, `startOverWithNothingStored()`).
//  - A failed unlock goes through `lock()` like every other way the vault
//    stops being open; there is no second place that handles it.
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
                 .cryptoOperationFailed, .unexpectedKeyLength, .unwrapRefused:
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
    /// Everything else is retryable: a cancelled or locked-out
    /// authentication (`authenticationFailed`) is the user's own; a key
    /// the Secure Enclave would not release for any other reason
    /// (`unwrapRefused`) proves nothing about the vault; Keychain and
    /// key-generation failures may be transient; and the core's other
    /// errors (a file it cannot read, a format or version it does not
    /// know) do not prove the vault is lost — a newer build may well open
    /// it. None of them is ever treated as permanent.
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
            case .keyGenerationFailed, .keychainFailed, .cryptoOperationFailed, .unexpectedKeyLength,
                 .unwrapRefused:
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

    /// Whether a failed unlock is of the kind after which starting over
    /// may be offered — *if* there is also no vault file on the device,
    /// which is `VaultEraser.mayStartOver`'s question, not this one's.
    ///
    /// Not after the user's own authentication did not complete (a
    /// cancelled prompt, a biometric lockout): trying again is the answer
    /// there. Not after the two failures that have a screen of their own
    /// (no device passcode; a changed biometric enrolment), nor after the
    /// one that already is an unopenable verdict. And not when the vault's
    /// location itself could not be resolved, since then nothing is known
    /// about what is stored. After anything else — the key not released,
    /// a Keychain failure, the core refusing, an error with no name —
    /// unlocking failed for a reason the user did not cause.
    static func unlockFailureAllowsStartingOver(_ error: Error) -> Bool {
        if let keyStoreError = error as? VaultKeyStoreError {
            switch keyStoreError {
            case .authenticationFailed, .passcodeNotSet, .biometryEnrollmentChanged, .inconsistentKeyState:
                return false
            case .unwrapRefused, .keyGenerationFailed, .keychainFailed, .cryptoOperationFailed,
                 .unexpectedKeyLength:
                return true
            }
        }
        if error is VaultPathsError {
            return false
        }
        return true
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
    /// Which file the vault file is right now, without reading it; `nil`
    /// when there is none or it cannot be looked up.
    var vaultFileIdentity: () -> VaultFileIdentity?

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
            },
            vaultFileIdentity: {
                VaultPaths.vaultFileIdentity(applicationSupportDirectory: applicationSupportDirectory)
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
    /// (`assessDevice()`), whenever the app becomes active, when the Lock
    /// screen appears, before each unlock, and after an erase. `RootView`
    /// routes on it (`LaunchRoute`). `.undetermined` until the first
    /// reading — creating a session reads nothing.
    @Published private(set) var deviceAssessment: DeviceVaultAssessment = .undetermined

    /// Whether the Lock screen may offer to start over: the last unlock
    /// failed for a reason other than the user cancelling or a biometric
    /// lockout, *and* there is definitely no vault file on this device —
    /// no accounts stored, so nothing to lose. Withdrawn as soon as either
    /// stops being true (`assessDevice()`, the next unlock attempt).
    @Published private(set) var startOverOffered = false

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
    /// The vault file the core refused the key for, when the standing
    /// verdict is `.keyRejected`. That verdict is about this file and no
    /// other: the device's facts cannot show a wrong key, so it is kept
    /// only while the file is still the same one.
    private var rejectedVaultFile: VaultFileIdentity?
    /// Unlock attempts that have gone past their own reading of the
    /// device and not ended yet. While there is one, nothing else reads
    /// the device and nothing is erased: the key store may be half-way
    /// through creating key material, and the attempt's own Face ID prompt
    /// makes the app resign and become active — which asks for a reading —
    /// as a matter of course.
    private var unlocksInFlight = 0
    /// A reading was asked for while an unlock was running. It is taken as
    /// soon as the last one ends.
    private var readingAskedForDuringUnlock = false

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
        // The passcode first: without one the other two readings are not
        // to be trusted, and `DeviceVaultFacts.assessment` ignores them.
        DeviceVaultFacts(
            devicePasscode: keyStore.devicePasscodePresence(),
            vaultFile: storage.vaultFilePresence(),
            keyMaterial: keyStore.keyMaterialPresence()
        )
    }

    /// Reads what is on the device and reports what needs no
    /// authentication to be certain of:
    ///
    /// - no device passcode (`.noDevicePasscode`): `.devicePasscodeNotSet`
    ///   in `lastError`, in place of whatever was there, and nothing else;
    /// - nothing here at all (`.firstRun`): the onboarding flag and the
    ///   biometric baseline, if a restore brought them along, are stale and
    ///   are cleared;
    /// - a vault that cannot be opened (`.unopenable`): reported in
    ///   `lastError`, so the Lock screen says so instead of prompting.
    ///
    /// It also *withdraws* what an earlier reading reported and this one
    /// no longer supports — a verdict, the passcode message, "could not
    /// check", the start-over offer — so nothing the Lock screen shows
    /// outlives the state it was true of. A rejected key is the one
    /// verdict the facts cannot re-establish; it is kept while the vault
    /// file is still the file the key was refused for, and dropped
    /// otherwise.
    ///
    /// Looks only — one question to LocalAuthentication, two Keychain
    /// existence queries and file attributes; no prompt, nothing released.
    /// Called at launch, when the app becomes active, when the Lock screen
    /// appears, before an erase is offered for confirmation, and by
    /// `unlock()` before each attempt. While the vault is open there is
    /// nothing to find out, and nothing is read. While an unlock is
    /// running nothing is read either — the attempt read the device
    /// itself, and what it finds decides what is reported — but the
    /// request is remembered and the reading taken when the attempt ends.
    @discardableResult
    func assessDevice() -> DeviceVaultAssessment {
        guard handle == nil else { return deviceAssessment }
        guard unlocksInFlight == 0 else {
            readingAskedForDuringUnlock = true
            return deviceAssessment
        }
        let facts = currentFacts()
        if startOverOffered, !VaultEraser.mayStartOver(facts: facts) {
            startOverOffered = false
        }
        if keyRejectionStillStands(given: facts) {
            return deviceAssessment
        }
        adopt(facts.assessment)
        return facts.assessment
    }

    /// Whether the standing verdict is a rejected key and everything it
    /// rested on is still there: a passcode, both halves of the key, and
    /// the same vault file.
    private func keyRejectionStillStands(given facts: DeviceVaultFacts) -> Bool {
        guard lastError == .vaultUnopenable(.keyRejected),
              deviceAssessment == .unopenable(.keyRejected),
              let rejectedVaultFile else {
            return false
        }
        return VaultEraser.mayErase(provenReason: .keyRejected, facts: facts)
            && facts.assessment == .openable
            && storage.vaultFileIdentity() == rejectedVaultFile
    }

    private func adopt(_ assessment: DeviceVaultAssessment) {
        switch assessment {
        case .noDevicePasscode:
            report(.devicePasscodeNotSet)
        case .firstRun:
            keyStore.clearBiometryEnrollmentBaseline()
            storage.clearOnboardingFlag()
            withdrawWhatAReadingReported()
        case .unopenable(let reason):
            report(.vaultUnopenable(reason))
        case .openable:
            withdrawWhatAReadingReported()
        case .undetermined:
            // The device has a passcode but could not be read. A verdict
            // that stood is not established any more — it gives way to
            // "could not check", so the erase it offered goes with it —
            // and the passcode message is simply out of date.
            switch lastError {
            case .vaultUnopenable:
                report(.vaultStateUnknown)
            case .devicePasscodeNotSet:
                report(nil)
            default:
                break
            }
        }
        // A rejected key is the one verdict no reading can establish;
        // `assessDevice()` only gets here once it no longer stands.
        rejectedVaultFile = nil
        if deviceAssessment != assessment {
            deviceAssessment = assessment
        }
    }

    /// Sets `lastError` — only when it changes, so that a reading which
    /// finds everything as it was publishes nothing.
    private func report(_ error: VaultSessionError?) {
        if lastError != error {
            lastError = error
        }
    }

    /// Clears `lastError` if it is one of the things `assessDevice()`
    /// itself reports. Anything an unlock attempt reported — a cancelled
    /// authentication, a file error — is not this method's to clear.
    private func withdrawWhatAReadingReported() {
        switch lastError {
        case .vaultUnopenable, .devicePasscodeNotSet, .vaultStateUnknown:
            lastError = nil
        default:
            break
        }
    }

    private func makeEraser() -> VaultEraser {
        VaultEraser(
            facts: { [unowned self] in self.currentFacts() },
            removeKeyMaterial: { [keyStore] in try keyStore.removeKeyMaterial() },
            clearBiometryBaseline: { [keyStore] in keyStore.clearBiometryEnrollmentBaseline() },
            removeVaultFile: storage.removeVaultFile,
            clearOnboardingFlag: storage.clearOnboardingFlag
        )
    }

    /// Erases a vault that can no longer be opened — the vault file, the
    /// wrapped key and its wrapping key, the biometric baseline and the
    /// onboarding flag — so the app starts over at onboarding. Returns
    /// whether it did.
    ///
    /// Does nothing unless this session has itself established that the
    /// vault is unopenable (`lastError` is `.vaultUnopenable`) and that
    /// still holds when the device is read again here; `VaultEraser` then
    /// reads it once more before removing anything, and refuses if the
    /// device has no passcode. It never runs against an open vault,
    /// releases no key and shows nothing (I5, I8). The caller is
    /// responsible for the user's explicit confirmation.
    @discardableResult
    func eraseUnopenableVault() -> Bool {
        guard handle == nil, !isUnlocked, unlocksInFlight == 0 else { return false }
        // The verdict the screen was showing may be from another moment.
        assessDevice()
        guard case .vaultUnopenable(let reason) = lastError else {
            return false
        }
        do {
            try makeEraser().erase(proven: reason)
            rejectedVaultFile = nil
            startOverOffered = false
            report(nil)
            deviceAssessment = .firstRun
            return true
        } catch {
            // Say what is true of the device now, not what was true before
            // the attempt. (After a failure part-way the key material may
            // be gone, which is a verdict of its own.)
            return assessDevice() == .firstRun
        }
    }

    /// Removes the key material where there is no vault file for it to
    /// protect, so the app starts over at onboarding. Returns whether it
    /// did.
    ///
    /// Does nothing unless the offer stands (`startOverOffered`) when the
    /// device is read again here; `VaultEraser.startOver()` then reads it
    /// once more and refuses if a vault file is present, if its presence
    /// cannot be told, or if the device has no passcode. Nothing is ever
    /// removed without this being called from an explicit, confirmed tap.
    @discardableResult
    func startOverWithNothingStored() -> Bool {
        guard handle == nil, !isUnlocked, unlocksInFlight == 0 else { return false }
        assessDevice()
        guard startOverOffered else { return false }
        do {
            try makeEraser().startOver()
            startOverOffered = false
            report(nil)
            deviceAssessment = .firstRun
            return true
        } catch {
            return assessDevice() == .firstRun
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
    /// (`assessDevice()`): with no device passcode the attempt ends there
    /// with `.devicePasscodeNotSet`; a vault whose key material is gone is
    /// reported as `.vaultUnopenable` at once — no prompt, and no new key
    /// generated beside a vault file it could never open — and a reading
    /// that could not be taken ends the attempt with `.vaultStateUnknown`
    /// rather than risk either mistake.
    @discardableResult
    func unlock(acknowledgingEnrollmentChange: Bool = false) async -> Bool {
        if startOverOffered {
            startOverOffered = false
        }
        // What the last attempt reported is over. What a *reading*
        // reported is `assessDevice()`'s to keep or withdraw, next.
        switch lastError {
        case .vaultUnopenable, .devicePasscodeNotSet, .vaultStateUnknown, nil:
            break
        default:
            lastError = nil
        }
        switch assessDevice() {
        case .noDevicePasscode, .unopenable:
            // `assessDevice()` has put it in `lastError`.
            return false
        case .undetermined:
            report(.vaultStateUnknown)
            return false
        case .firstRun, .openable:
            break
        }

        // From here until this call returns, the device is this attempt's:
        // see `unlocksInFlight`. A reading asked for meanwhile — the Face
        // ID prompt going away makes the app become active, which asks —
        // is taken once the attempt has ended and said what it found.
        unlocksInFlight += 1
        defer {
            unlocksInFlight -= 1
            if unlocksInFlight == 0, readingAskedForDuringUnlock {
                readingAskedForDuringUnlock = false
                assessDevice()
            }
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
            report(nil)
            refreshEntries()
            return true
        } catch {
            // The vault is not open — and that is handled in one place
            // only, whichever way it came about.
            lock()

            let failure = VaultSessionError.forUnlockFailure(error, keyOrigin: keyOrigin)
            if case .vaultUnopenable(let reason) = failure {
                deviceAssessment = .unopenable(reason)
                // A rejected key is a verdict about this particular file.
                rejectedVaultFile = reason == .keyRejected ? storage.vaultFileIdentity() : nil
            }
            self.lastError = failure
            // With no vault file there is nothing to lose: if this was not
            // the user's own doing, offer the way out. Read afresh — the
            // attempt itself may have created key material.
            startOverOffered = VaultSessionError.unlockFailureAllowsStartingOver(error)
                && VaultEraser.mayStartOver(facts: currentFacts())
            return false
        }
    }

    /// **The one place in the shell where "the vault is no longer open" is
    /// handled.** Everything that locks the vault — the auto-lock policy
    /// through `AppLockCoordinator`, a failed unlock, and anything added
    /// later — calls this, and nothing else in the shell reacts to a lock
    /// by clearing state of its own. Nothing sensitive survives it
    /// (I2/I5/I8):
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
