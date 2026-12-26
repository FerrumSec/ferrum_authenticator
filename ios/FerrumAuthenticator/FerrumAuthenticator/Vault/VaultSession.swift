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
//  2026-12-11, the core's explicit lock (core c4fd747):
//
//  - `lock()` calls `VaultHandle.lock()` on the handle it is about to let
//    go. The core overwrites the vault key and every seed it holds at that
//    moment — also while a call is still running on the handle off the
//    main actor, which dropping the last reference could not do.
//  - **One opening of the vault is a thing with an identity**
//    (`VaultOpening`): from the unlock that began it to the lock that ends
//    it. Anything that suspends and then hands back something that came
//    out of the vault — a link for a QR code, an export, an import's
//    report — checks, in the same synchronous step as it delivers, that
//    the vault is still in the opening it started in (`requireStill`). Not
//    merely "open": a lock and an unlock in between make another opening,
//    and what was asked of the first is not delivered into the second.
//  - Every call on the handle goes through `onOpenVault` (on the main
//    actor) or `offMainActor` (the two passphrase derivations). Both turn
//    the core's `FfiVaultError.Locked` into `VaultSessionError.notUnlocked`,
//    so a screen has one thing to recognise, and shows it as nothing
//    (`VaultFailureMessage`): the lock has already put the Lock screen in
//    front of the user. Every call that changes the vault goes through
//    them by way of `changing` / `changingOffMainActor`, which read the
//    list again at once when the core breaks the change off.
//  - The two calls that derive a key from a passphrase — an encrypted
//    export and the import of one — now run off the main actor, as the
//    core asks and as they always should have: they used to freeze the
//    app, and hold up the lock itself, for the length of an Argon2id
//    derivation. See `lock()` for what that means for how long a lock can
//    wait.
//  - An open vault locks at once when the device turns out to have no
//    passcode any more (`assessDevice()`, called on every return to the
//    app).
//  - An unlock is held to the same rule as everything else that comes
//    back from a suspension: if the vault was locked while its prompt was
//    up — the app was really left — the key that then arrives opens
//    nothing, and nothing is reported.
//  - Nothing built from an error object's own description reaches a
//    screen: `VaultSessionError.from(_:)` and `.vaultUnavailable` are
//    gone, in favour of `VaultFailureMessage`'s fixed sentences.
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
    /// A core error from opening the vault at unlock, already rendered as
    /// one of `VaultFileErrorMessage`'s fixed sentences — never the error's
    /// own text (I2). Stored rendered, not as the `FfiVaultError`, so that
    /// what the Lock screen shows is decided in exactly one place.
    case vaultFileError(String)
    /// The vault is not open: it never was, it has locked, or it locked and
    /// was opened again since the call began (`VaultOpening`). Also what
    /// the core's own `FfiVaultError.Locked` becomes on its way through the
    /// session. **Shown as nothing, everywhere** (`VaultFailureMessage`):
    /// whoever gets this is already looking at the Lock screen, or about
    /// to be.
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

    /// What the Lock screen (and onboarding's lock step) shows for an error
    /// in `VaultSession.lastError`. Fixed sentences only.
    var message: String {
        switch self {
        case .devicePasscodeNotSet:
            return "Ferrum needs a device passcode to protect your vault. "
                + "Go to Settings \u{2192} Face ID & Passcode (or Touch ID & Passcode), set one, then come back and try again."
        case .authenticationFailed:
            return "Authentication was cancelled or didn't succeed. Try again."
        case .biometryEnrollmentChanged:
            return "Your enrolled Face ID or Touch ID changed. Enter your device passcode once to keep using Ferrum."
        case .vaultFileError(let message):
            return message
        case .notUnlocked:
            // Never in `lastError` and never put on a screen — see the
            // case's own comment. Here only because this switch is total.
            return "Unlock Ferrum before doing that."
        case .vaultUnopenable(let reason):
            return "\(UnopenableVaultCopy.headline). \(UnopenableVaultCopy.explanation(for: reason))"
        case .vaultStateUnknown:
            return "Ferrum couldn't check what is stored on this iPhone just now. Try again."
        case .unlockFailed:
            return "Ferrum couldn't open your vault. Try again."
        }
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
    ///
    /// The core's `Locked` — the handle was locked while it was being
    /// opened, which nothing in the shell does — is `.notUnlocked`, and so
    /// is an attempt that a lock ended while its prompt was up; `unlock()`
    /// reports that as nothing at all.
    static func forUnlockFailure(_ error: Error, keyOrigin: ReleasedVaultKey.Origin?) -> VaultSessionError {
        if case .notUnlocked = error as? VaultSessionError {
            // The attempt was ended by a lock (`unlock()`): not a failure.
            return .notUnlocked
        }
        if error is CoreBrokeOff {
            // The core broke the open off (`CoreBoundary.swift`). That is
            // evidence of nothing — least of all that the vault can never
            // be opened. "Try again", and no verdict.
            return .unlockFailed
        }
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
            guard let message = VaultFileErrorMessage.message(for: vaultError) else {
                return .notUnlocked
            }
            return .vaultFileError(message)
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
    /// about what is stored. Nor after the core's `Locked`, which is no
    /// failure to open anything. After anything else — the key not
    /// released, a Keychain failure, the core refusing, an error with no
    /// name — unlocking failed for a reason the user did not cause.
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
        if case .Locked = error as? FfiVaultError {
            // Not a failure at all: the handle was locked as it was opened.
            return false
        }
        if case .notUnlocked = error as? VaultSessionError {
            // Nor is an attempt that a lock ended.
            return false
        }
        if error is CoreBrokeOff {
            // Nor a call the core broke off: nothing is known from it
            // about what is stored, and trying again is the answer.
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
    /// Opens the vault file at a path with the vault key: in production the
    /// core's `VaultHandle`. A test can stand in a handle that records what
    /// it was asked and answers as a locked one would.
    var openVault: (_ path: String, _ vaultKey: Data) throws -> any VaultHandleProtocol
    /// Records that an import changed the vault, at this moment
    /// (`BackupReminder`). Called where the core's answer is first in hand,
    /// which for a backup is off the main actor.
    var recordImportChange: @Sendable () -> Void = {}
    /// When an import last changed the vault, in whole seconds; `nil` if
    /// none has, or the record has been forgotten.
    var lastImportChange: () -> Int64? = { nil }
    /// Forgets the backup history — when a backup was last exported,
    /// that record of an import, and when the reminder was last dismissed
    /// (`AppSettings.forgetBackupHistory`): the vault they were about is
    /// gone.
    var forgetBackupHistory: @MainActor () -> Void = {}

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
            },
            openVault: { path, vaultKey in
                try VaultHandle(path: path, vaultKey: vaultKey)
            },
            recordImportChange: { [recorder = ImportChangeRecorder(defaults: defaults)] in
                recorder.recordNow()
            },
            lastImportChange: {
                BackupReminder.lastImportChange(in: defaults)
            },
            forgetBackupHistory: { [recorder = ImportChangeRecorder(defaults: defaults)] in
                recorder.forgetBackupHistory()
            }
        )
    }
}

/// One opening of the vault: from the unlock that began it to the lock that
/// ends it. A value of this type says *which* opening — two are equal only
/// if they are the same one — so that something started in one can tell,
/// when it comes back from a suspension, whether the vault is still in it
/// (`VaultSession.opening`, `VaultSession.requireStill`). Only the session
/// makes them.
struct VaultOpening: Equatable, Sendable {
    fileprivate let number: UInt64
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

/// What became of the latest read of the list of accounts in the opening
/// of the vault that is in progress.
///
/// `VaultSession.entries` can be empty when the vault is not: nothing has
/// been read yet, or the latest read was broken off and the list held is
/// what an earlier one said. Only an empty answer to the latest read is
/// "No accounts yet" — and on a phone with no backup, a user who is shown
/// that over a vault that has accounts may take the only copy for gone.
/// So the code list draws its empty state for `.answered` with no
/// accounts, and for nothing else.
///
/// **The latest read, not any earlier one** (review of `dd948fb`,
/// 2026-12-13). An earlier answer of "none" says nothing about the vault
/// once a change has gone through since: on a new or restored phone the
/// core answers "none", the user adds or imports the first accounts, the
/// save goes through, and the read after it is broken off. The list still
/// holds the "none", and it used to be drawn as "No accounts yet" under
/// the import's "N added".
enum EntriesReading: Equatable, Sendable {
    /// The latest read of the list in this opening did not answer.
    ///
    /// - `brokeOff: false`: none has been made in this opening, or there is
    ///   no vault open to read. `entries` is empty because nothing is
    ///   known.
    /// - `brokeOff: true`: the core broke it off. `entries` is what the
    ///   last read that answered in this opening said — which a change
    ///   since may have made untrue — or empty if none has. It is read
    ///   again at the code list's next tick. Until one answers, a list
    ///   held empty is drawn as the one sentence for a call the core broke
    ///   off, and one that holds accounts is drawn as it is.
    case unanswered(brokeOff: Bool)
    /// The latest read in this opening answered: `entries` is what it
    /// said, which may be no accounts at all.
    case answered
}

@MainActor
final class VaultSession: ObservableObject {
    @Published private(set) var isUnlocked = false
    @Published private(set) var entries: [FfiEntry] = []
    /// What became of the latest read of the list in this opening
    /// (`EntriesReading`).
    @Published private(set) var entriesReading = EntriesReading.unanswered(brokeOff: false)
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
    /// What the system may have written out for a save sheet. Emptied in
    /// `lock()`; the export screens tell it when a save is going on.
    let temporaryFiles: TemporaryFiles
    private var handle: (any VaultHandleProtocol)?
    /// The opening in progress; `nil` while the vault is locked. A screen
    /// reads this *before* it starts something that suspends, and hands it
    /// to `requireStill` when that comes back. Not published: nothing is
    /// drawn from it.
    private(set) var opening: VaultOpening?
    private var openingsSoFar: UInt64 = 0
    /// The core has broken a call off since the list was last read;
    /// `entries` is what was read before. Not published: nothing is drawn
    /// from it (and it can be set while a view is drawn).
    private var listIsToBeReadAgain = false
    /// What the core last answered to `hasChangedSince` in this opening,
    /// kept for the one case in which it does not answer
    /// (`hasChangedSince(unixTime:)`). Not published, and written while a
    /// view is drawn. Like the flag above and `entriesReading`, it is about
    /// one opening of one vault and goes when that ends
    /// (`forgetWhatWasReadInThisOpening`).
    private var lastAnswerToHasChangedSince = false
    /// How often `lock()` has run, whether or not a vault was open. An
    /// unlock reads it before its prompt goes up and again when the key
    /// comes back: a lock in between — really leaving the app does that —
    /// ends the attempt.
    private var locksSoFar: UInt64 = 0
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
        secrets: SecretHolderRegistry = .shared,
        temporaryFiles: TemporaryFiles = TemporaryFiles(directory: nil)
    ) {
        self.keyStore = keyStore
        self.reauthProvider = reauthProvider
        self.systemPrompts = systemPrompts
        self.storage = storage
        self.secrets = secrets
        self.temporaryFiles = temporaryFiles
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
    /// `unlock()` before each attempt. While the vault is open only the
    /// passcode is looked at (see the end of this comment). While an
    /// unlock is running nothing is read — the attempt read the device
    /// itself, and what it finds decides what is reported — but the
    /// request is remembered and the reading taken when the attempt ends.
    ///
    /// The one thing an open vault *is* looked at for is the device
    /// passcode. If it has gone — the user switched it off in Settings and
    /// came back inside the auto-lock delay — the vault locks at once,
    /// through `lock()`, and the reading goes on as for any locked vault:
    /// the Lock screen says a passcode is needed. Without one there is
    /// nothing the key was ever released against.
    @discardableResult
    func assessDevice() -> DeviceVaultAssessment {
        if handle != nil {
            guard keyStore.devicePasscodePresence() == .notSet else {
                return deviceAssessment
            }
            lock()
        }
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
            storage.forgetBackupHistory()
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
            // With the onboarding flag goes everything else the shell
            // remembers about the vault that is being erased: when it was
            // last backed up, that an import changed it, and when the
            // reminder to back it up was dismissed
            // (`AppSettings.forgetBackupHistory`).
            clearOnboardingFlag: { [storage] in
                storage.clearOnboardingFlag()
                storage.forgetBackupHistory()
            }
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
        let locksAtTheStart = locksSoFar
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
            // The same rule as for everything else that comes back from a
            // suspension: if the vault was locked while the prompt was up
            // — the app was really left, or the prompt outstayed its
            // allowance — the key that has now arrived opens nothing. It
            // is wiped on the way out like any other, nothing is reported,
            // and the user, who is on the Lock screen, unlocks again.
            guard locksSoFar == locksAtTheStart else { throw VaultSessionError.notUnlocked }
            let path = try storage.vaultFilePath()
            // Under the one rule for every call into the core
            // (`Core.answering`): an open the core breaks off ends as
            // `CoreBrokeOff`, not as one of the core's own errors — which
            // this method reads for evidence about the vault.
            let handle = try Core.answering(FfiVaultError.self) { try storage.openVault(path, key.key) }
            // Should a vault be open already — nothing in the app unlocks
            // one twice — that opening ends here, the way every opening
            // ends: its handle is locked, not merely let go.
            self.handle?.lock()
            self.handle = handle
            // Nothing read in an earlier opening says anything about this
            // one — which, after an erase, is of a different vault.
            forgetWhatWasReadInThisOpening()
            openingsSoFar += 1
            self.opening = VaultOpening(number: openingsSoFar)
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
            // (`.notUnlocked` is the core saying the handle was locked as
            // it was opened. There is nothing to tell the user: they are
            // on the Lock screen, and can try again.)
            self.lastError = failure == .notUnlocked ? nil : failure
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
    /// through `AppLockCoordinator`, a failed unlock, a device that turns
    /// out to have no passcode any more, and anything added later — calls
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
    /// 2. The core's handle is locked (`VaultHandle.lock()`), then let go.
    ///    The vault key and every seed the core holds are overwritten now,
    ///    and the handle is unusable for good — also for a call still
    ///    running on it off the main actor, which either had the vault in
    ///    hand and finishes first, or ends in `Locked` having written and
    ///    returned nothing.
    /// 3. The opening ends (`opening`). Whatever a call that began in it
    ///    hands back from now on is discarded (`requireStill`), whether or
    ///    not the vault has been opened again by then.
    /// 4. The published state goes back to "locked", which is what swaps
    ///    the screens for the Lock screen.
    ///
    /// It is called on every resign-active under "Immediately", also when
    /// the vault is locked already; that is harmless.
    ///
    /// **How long this can hold up the main actor.** `VaultHandle.lock()`
    /// waits only while another thread is inside the vault itself. Three
    /// calls in this app run off the main actor at all — the encrypted
    /// export, the import of one, and the carrying-out of an import that
    /// asked (`resolveImport`), `offMainActor` below. The first two do not
    /// hold the vault while they derive their key, which is where their
    /// time goes. So the most this can wait for is the short second half
    /// of one of them, or a resolve: an export being serialized and
    /// encrypted in memory, or an import being merged and saved (at most
    /// 5,000 accounts merged, sealed, read back and written to disk with a
    /// flush). Everything else the app asks of the core runs on the main
    /// actor and has therefore returned before this method can begin.
    ///
    /// An import that is waiting for the user's choices goes with the lock
    /// on both sides: the core wipes its half with the handle, and the
    /// shell's half — the accounts asked about, the import's id, what else
    /// its first call returned — is one of the holders wiped in step 1
    /// (`WaitingImports`). That holder otherwise tells the core to drop
    /// whatever it lets go of; in a wipe it only forgets, because step 2
    /// does the core's part — and whatever it still tries to tell the core
    /// later is bound to this opening and does nothing in the next
    /// (`dropOfImport`).
    func lock() {
        locksSoFar &+= 1
        secrets.wipeAll()

        // The core's own lock, on the handle that is about to be let go.
        handle?.lock()
        handle = nil
        opening = nil

        entries = []
        forgetWhatWasReadInThisOpening()
        isUnlocked = false

        // Last: files, and nothing above waits for the file system.
        temporaryFiles.vaultLocked()
    }

    /// What the session remembers of what the core said in one opening —
    /// the list, whether it has been read, whether it is to be read again,
    /// and the last answer about changes since the last export — is about
    /// that opening and no other. It goes where the vault stops being
    /// open, and before another opening begins: after an erase and a new
    /// vault in the same process, the old vault's answer would otherwise
    /// be given for the new one the first time the core did not answer.
    private func forgetWhatWasReadInThisOpening() {
        if !entries.isEmpty {
            entries = []
        }
        listIsToBeReadAgain = false
        lastAnswerToHasChangedSince = false
        if entriesReading != .unanswered(brokeOff: false) {
            entriesReading = .unanswered(brokeOff: false)
        }
    }

    // MARK: One opening of the vault, and what must not outlive it

    /// **The one check behind "a late result is discarded".** Throws
    /// `.notUnlocked` unless the vault is, right now, in the opening
    /// `started` — the very same one. A vault that has locked fails it; so
    /// does one that locked and was unlocked again, because what was asked
    /// of the first opening is not owed to the second.
    ///
    /// Used in the same synchronous step as the delivery it guards: by
    /// this class after each of its own suspensions, and by every screen
    /// between an `await` on the session and what it then shows, holds or
    /// hands to a save sheet. `started` is `opening` as read before the
    /// work began.
    func requireStill(_ started: VaultOpening?) throws {
        guard let started, started == opening, handle != nil else {
            throw VaultSessionError.notUnlocked
        }
    }

    /// Every call on the open handle that runs here, on the main actor.
    /// With no vault open it throws `.notUnlocked`; and the core's own
    /// answer for a locked handle, `FfiVaultError.Locked`, leaves here as
    /// that same error, so nothing above this has two things to recognise.
    ///
    /// (The session never holds a locked handle — `lock()` locks it and
    /// lets it go in one step — so `Locked` is not expected here at all.
    /// The translation is for the day that stops being true.)
    private func onOpenVault<T>(_ body: (any VaultHandleProtocol) throws -> T) throws -> T {
        guard let handle else { throw VaultSessionError.notUnlocked }
        do {
            // A call the core breaks off leaves here as `CoreBrokeOff`
            // (`CoreBoundary.swift`), carrying nothing.
            return try Core.answering(FfiVaultError.self) { try body(handle) }
        } catch FfiVaultError.Locked {
            throw VaultSessionError.notUnlocked
        } catch let brokeOff as CoreBrokeOff {
            // Nothing is known about what became of the call. The list is
            // read again at the code list's next tick, so that the screen
            // shows the vault as it is then read — and, for a change, at
            // once as well (`changing`; not here, because this also serves
            // calls made while a view is drawn).
            listIsToBeReadAgain = true
            throw brokeOff
        }
    }

    /// The two calls that derive a key from a passphrase — about a second
    /// of Argon2id each, more for an imported file that asks for more —
    /// run through here, off the main actor, so that the app goes on
    /// drawing, codes go on changing, and a lock is not held up behind
    /// them. So does the carrying-out of an import that asked
    /// (`resolveImport`).
    ///
    /// **"Codes go on changing" is true of the key derivations only.** The
    /// core does not hold the vault while it derives a key. It does hold
    /// it for the rest of those two calls, and for the whole of a resolve
    /// — the merge, the read-back and the save — and while it does, every
    /// other call on the handle waits, `currentCode` included. The code
    /// list asks for codes on the main actor once a second, so the main
    /// actor can be held for that long after all. Measured on the Mac
    /// this was written on, 2026-12-13: a resolve of 300 answers holds the
    /// vault for about 50 ms in a release build of the core and 150 to
    /// 350 ms in a debug one; of 5,000 answers, about 150 ms and about
    /// 2 s (`ImportChoicesCoreTests` prints the figure for 300 on every
    /// run). The tick has not been taken off the main actor for it.
    ///
    /// The handle the call runs on is the one open when it starts. If the
    /// vault locks while it runs, that handle is locked under it: the core
    /// ends the call in `Locked`, or lets it finish if it was already
    /// saving. Either way, what comes back here comes back to a vault that
    /// is no longer in the opening the call was made in, and is dropped —
    /// value or error — in favour of `.notUnlocked`. That is the check on
    /// the first line after the suspension; nothing a stale handle
    /// produced can get past it.
    private func offMainActor<T: Sendable>(
        _ body: @escaping @Sendable (any VaultHandleProtocol) throws -> T
    ) async throws -> T {
        guard let handle, let started = opening else { throw VaultSessionError.notUnlocked }
        let outcome = await Task.detached(priority: .userInitiated) { () -> Result<T, Error> in
            // As in `onOpenVault`: broken off, it is `CoreBrokeOff`.
            Result { try Core.answering(FfiVaultError.self) { try body(handle) } }
        }.value
        try requireStill(started)
        do {
            return try outcome.get()
        } catch FfiVaultError.Locked {
            throw VaultSessionError.notUnlocked
        } catch let brokeOff as CoreBrokeOff {
            // As in `onOpenVault`.
            listIsToBeReadAgain = true
            throw brokeOff
        }
    }

    // MARK: A change the core breaks off

    /// Every call that changes the vault and runs on the main actor: as
    /// `onOpenVault` — and if the core breaks the call off, the list is
    /// read again **at once**, before the error goes on.
    ///
    /// A change the core breaks off may have gone through: broken off
    /// after its save, it is in the vault and only its answer was lost
    /// (`CoreBoundary.swift`). The list used to wait for the code list's
    /// next tick — up to a second, during which a list the core had said
    /// was empty went on being drawn as "No accounts yet" over the first
    /// account just saved (review, 2026-12-13). Read at once, the list is
    /// the vault as it now reads, or — if that read is itself broken off —
    /// the one sentence where the empty state would be (`EntriesReading`).
    ///
    /// For changes only, which are made from what the user did and never
    /// while a view is being drawn: `refreshEntries` publishes. That is
    /// why this is not in `onOpenVault`, which also serves calls made
    /// while a view is drawn (`hasChangedSince`). A call that only reads,
    /// and dropping an import that waits (`cancelImport`, which changes no
    /// account and is made wherever an import is let go of), are read
    /// again at the next tick, as before.
    private func changing<T>(_ body: (any VaultHandleProtocol) throws -> T) throws -> T {
        do {
            return try onOpenVault(body)
        } catch let brokeOff as CoreBrokeOff {
            refreshEntries()
            throw brokeOff
        }
    }

    /// `changing`, for a change made off the main actor (`offMainActor`).
    /// The list is read again only while the vault is still in the
    /// opening the change was made in: `offMainActor` lets `CoreBrokeOff`
    /// out only past its own `requireStill`, and this checks again, in the
    /// same step as the read — and from an opening that has ended throws
    /// `.notUnlocked`, as every late result does.
    private func changingOffMainActor<T: Sendable>(
        _ body: @escaping @Sendable (any VaultHandleProtocol) throws -> T
    ) async throws -> T {
        let started = opening
        do {
            return try await offMainActor(body)
        } catch let brokeOff as CoreBrokeOff {
            // From an opening that has ended, this is a late result, and a
            // late result is `.notUnlocked` everywhere in the session — never
            // the broken-off sentence shown to an opening that did not make
            // the call. (`offMainActor` has already checked, so this cannot
            // fail today; it holds if that ever changes. Second review,
            // 2026-12-13.)
            try requireStill(started)
            refreshEntries()
            throw brokeOff
        }
    }

    func refreshEntries() {
        // (Cleared first: a read that is itself broken off sets it again,
        // in `onOpenVault`.)
        listIsToBeReadAgain = false
        do {
            entries = try onOpenVault { try $0.listEntries() }
            if entriesReading != .answered {
                entriesReading = .answered
            }
        } catch is CoreBrokeOff {
            // The core broke the read off. An empty list would be a false
            // one: the list keeps what it last read, and is read again at
            // the code list's next tick
            // (`refreshEntriesAfterABrokenOffCall`). But what it last read
            // is no longer the vault's own account of itself — whether it
            // is the nothing a lock left, or an earlier "none" that the
            // change this read follows may have made untrue — so it is
            // marked as such (`EntriesReading`), whatever was known
            // before, and an empty list is not drawn as a vault with no
            // accounts.
            if entriesReading != .unanswered(brokeOff: true) {
                entriesReading = .unanswered(brokeOff: true)
            }
        } catch {
            // A locked vault has no list — which is not the same as an
            // empty one, but is what there is to show: nothing. Nor has
            // anything been answered.
            entries = []
            if entriesReading != .unanswered(brokeOff: false) {
                entriesReading = .unanswered(brokeOff: false)
            }
        }
    }

    /// Reads the list again if the core has broken a call off since it
    /// was last read — the read itself, or any other call: a call that was
    /// broken off says nothing about what became of it, and the screen
    /// shows the vault as it is next read. (A change is read again at once
    /// as well, `changing`; this is what keeps asking while the read
    /// itself is broken off.) Called by the code list once a second, with
    /// its codes.
    func refreshEntriesAfterABrokenOffCall() {
        if listIsToBeReadAgain {
            refreshEntries()
        }
    }

    /// FR-AC-5: the only place a draft becomes a saved entry. Called from
    /// Confirm entry's Save action, never earlier.
    @discardableResult
    func addEntry(draft: FfiEntryDraft) throws -> FfiEntry {
        let entry = try changing { try $0.addEntry(draft: draft) }
        refreshEntries()
        return entry
    }

    func currentCode(entryId: String) throws -> FfiCode {
        return try onOpenVault { try $0.currentCode(entryId: entryId) }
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
    /// shape as `currentCode` — no mapping here beyond `onOpenVault`'s;
    /// callers map via `VaultFailureMessage`, same as every other catch
    /// site).
    @discardableResult
    func generateHotpCode(entryId: String) throws -> FfiCode {
        let code = try changing { try $0.generateHotpCode(entryId: entryId) }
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
    // and don't. `exportToPassphrase` and `importFerrumvault` are the two
    // that are not thin forwards: each derives a key from a passphrase, so
    // each runs off the main actor (`offMainActor`), and the export
    // authenticates first (see its own comment).

    /// FR-EX-1 and FR-LK-5: exports the vault's current entries, encrypted
    /// under `passphrase` — after a fresh authentication, every time. The
    /// gate is in here rather than left to the screen (owner's decision,
    /// 2026-12-11: every export asks again): the screen used to
    /// authenticate once on opening and could then export any number of
    /// times. A cancelled or failed authentication throws
    /// `VaultSessionError.authenticationFailed` and nothing is sealed.
    ///
    /// The file comes back only to the opening of the vault it was asked
    /// for in. If the vault locks while the prompt is up or while the key
    /// is being derived — or locks and is opened again — this throws
    /// `.notUnlocked` and no file is returned.
    func exportToPassphrase(passphrase: String) async throws -> Data {
        try await authenticateForExport(reason: Self.encryptedExportReason)
        return try await offMainActor { try $0.exportToPassphrase(passphrase: passphrase) }
    }

    static let encryptedExportReason = "Confirm it's you to export your vault"
    static let plainTextExportReason = "Confirm it's you to export an unprotected copy of your vault"

    /// One export, one authentication: never satisfied by an earlier one,
    /// and independent of `isUnlocked` (FR-LK-5). The vault has to be open
    /// both before the prompt — there is no point asking otherwise — and
    /// after it, *in the same opening*, since leaving the app while the
    /// prompt is up locks it (`withFreshAuthentication` checks that, and
    /// throws `.notUnlocked`). A failed authentication is the one fixed
    /// `authenticationFailed`, never the error's own text (I2).
    private func authenticateForExport(reason: String) async throws {
        guard handle != nil else { throw VaultSessionError.notUnlocked }
        try await withFreshAuthentication(reason: reason) {}
    }

    /// FR-EX-2's backup-banner convenience. A locked vault cannot say; the
    /// banner is not shown for it. (Called while a view is being drawn, so
    /// it must not change anything the session publishes — and does not.)
    ///
    /// If the core breaks the call off, the banner keeps the answer it
    /// last had: there is no room on it for a sentence, and neither
    /// showing nor hiding it would be a finding.
    func hasChangedSince(unixTime: Int64) -> Bool {
        do {
            let answer = try onOpenVault { try $0.hasChangedSince(unixTime: unixTime) }
            lastAnswerToHasChangedSince = answer
            return answer
        } catch is CoreBrokeOff {
            return lastAnswerToHasChangedSince
        } catch {
            return false
        }
    }

    /// When an import last changed this vault, in whole seconds — the
    /// shell's own record, which the backup reminder reads beside the
    /// core's answer (`BackupReminder.changedSinceLastExport`). `nil` if
    /// none has.
    var lastImportChangeAt: Int64? { storage.lastImportChange() }

    /// An import call, made so that a change to the vault is recorded the
    /// moment the core has answered — on whichever thread that is, and
    /// before anything can keep the answer from being delivered. A
    /// backup's import that lands as the app locks is in the vault, and
    /// its answer is dropped (`offMainActor`); the reminder still has to
    /// know. An import that asked, or that the core refused, has changed
    /// nothing, and records nothing. One the core broke off is recorded
    /// too (below): nothing is known about what became of it.
    private func noting<Answer: ImportResult & Sendable>(
        _ call: @escaping @Sendable (any VaultHandleProtocol) throws -> Answer
    ) -> @Sendable (any VaultHandleProtocol) throws -> Answer {
        let record = storage.recordImportChange
        return { handle in
            let result: Answer
            do {
                result = try Core.answering(FfiVaultError.self) { try call(handle) }
            } catch is CoreBrokeOff {
                // The core broke the import off. Its numbers never arrive,
                // and nothing is known about how far it got: recorded as
                // an import that *may* have changed the vault. A reminder
                // that was not needed is the safe mistake; a missing one
                // is not. (One of the core's own errors is a refusal, and
                // records nothing: it is thrown on above, untouched.)
                record()
                throw CoreBrokeOff()
            }
            if case .imported(let report) = result.outcome, BackupReminder.changedTheVault(report) {
                record()
            }
            return result
        }
    }

    /// FR-IM-1: imports a `.ferrumvault` file's bytes under `passphrase`,
    /// merging into this session's vault. A wrong passphrase (or a
    /// corrupted file) throws before any state here changes — `entries` is
    /// only refreshed after a successful merge.
    ///
    /// Runs off the main actor (one Argon2id derivation). If the vault
    /// locks meanwhile, this throws `.notUnlocked` and no result is
    /// returned — whether the core stopped the import (nothing was merged
    /// or written) or had just finished it (the accounts are in the vault,
    /// and will be in the list after the next unlock). The same if the
    /// vault was locked and opened again: the result belongs to an opening
    /// that is over.
    ///
    /// **What every `import…` method here returns** (2026-12-12): a result
    /// whose `outcome` is either `imported` — merged and saved, with the
    /// report — or `needsChoices`: the file holds accounts the vault
    /// already has, with something the vault's entries have not got, and
    /// *nothing has been imported*. The import then waits in the core for
    /// `resolveImport` or `cancelImport`; the screen that started it shows
    /// the choices (`ImportChoicesView`).
    @discardableResult
    func importFerrumvault(bytes: Data, passphrase: String) async throws -> FfiFerrumVaultImportResult {
        let result = try await changingOffMainActor(noting { try $0.importFerrumvault(bytes: bytes, passphrase: passphrase) })
        refreshEntries(after: result.outcome)
        return result
    }

    /// FR-IM-2: imports one scanned Google Authenticator migration QR code.
    /// Called once per scanned code — the caller (`GoogleMigrationImportView`)
    /// owns accumulating `n of m` progress across several calls, and must
    /// not start the next code while one is waiting for the user's choices
    /// (starting an import ends the one that was waiting).
    @discardableResult
    func importGoogleMigration(migrationUri: String) throws -> FfiGoogleMigrationImportResult {
        let result = try changing(noting { try $0.importGoogleMigration(migrationUri: migrationUri) })
        refreshEntries(after: result.outcome)
        return result
    }

    /// FR-IM-3: imports a plain `otpauth://` list, one URI per line. Bad
    /// lines never fail the whole batch (see `FfiPlainListImportResult`).
    @discardableResult
    func importPlainOtpauthList(text: String) throws -> FfiPlainListImportResult {
        let result = try changing(noting { try $0.importPlainOtpauthList(text: text) })
        refreshEntries(after: result.outcome)
        return result
    }

    /// An import that is waiting has changed nothing: the list is read
    /// again only after one that was carried out.
    private func refreshEntries(after outcome: FfiImportOutcome) {
        if case .imported = outcome {
            refreshEntries()
        }
    }

    // MARK: An import that asked (owner's decision, 2026-12-12)

    /// Carries out the import that is waiting in the core under `importId`,
    /// with one choice for each account it asked about, in the order it
    /// asked. Everything the import does happens in this one call — the
    /// merge, the read-back and the save — so it runs off the main actor,
    /// like the import of a backup. The report is for the whole import.
    /// (Off the main actor is not the same as out of the vault's way: the
    /// core holds the vault for the length of this call, and a call made
    /// on the main actor meanwhile waits for it — see `offMainActor`.)
    ///
    /// The import is used up by this call whether or not the save
    /// succeeds (the one exception: the wrong number of choices leaves it
    /// waiting). What it throws:
    ///
    /// - one of the core's own errors, none of which has changed the vault
    ///   (a save that fails changes nothing):
    ///   - `FfiVaultError.NoImportWaiting`: the import is no longer there —
    ///     another change to the vault, or another import, ended it. This
    ///     is what keeps an answer from being applied to a vault other
    ///     than the one the questions were about.
    ///   - `FfiVaultError.WrongNumberOfChoices`, `.Io`, `.Malformed`.
    /// - `.notUnlocked`: the vault locked before the call, under it, or
    ///   locked and was opened again before it came back. Not a statement
    ///   about the vault: a lock that came while the core was already
    ///   saving lets the import finish, and it is in the vault after the
    ///   next unlock. Whatever the core did, nothing is returned to an
    ///   opening that did not ask.
    /// - `CoreBrokeOff`: the core broke the call off. Nothing is known of
    ///   what became of the import — broken off before its save had gone
    ///   through, it changed nothing; after, it is in the vault and only
    ///   the report was lost. So it is recorded as an import that may have
    ///   changed the vault (as in `noting`), and the list is read again at
    ///   once, before this throws (`changingOffMainActor`), and shows
    ///   which.
    @discardableResult
    func resolveImport(importId: UInt64, choices: [FfiConflictChoice]) async throws -> FfiMergeReport {
        let record = storage.recordImportChange
        let report = try await changingOffMainActor { vault in
            let report: FfiMergeReport
            do {
                report = try Core.answering(FfiVaultError.self) {
                    try vault.resolveImport(importId: importId, choices: choices)
                }
            } catch is CoreBrokeOff {
                // As in `noting`: an answer the core broke off may have
                // changed the vault, and is recorded as one that did. A
                // refusal — one of the core's own errors — records
                // nothing.
                record()
                throw CoreBrokeOff()
            }
            // As for an import that asked nothing (`noting`): recorded
            // where the core's answer is first in hand.
            if BackupReminder.changedTheVault(report) {
                record()
            }
            return report
        }
        refreshEntries()
        return report
    }

    /// Drops the import that is waiting in the core under `importId`:
    /// nothing is imported, and the core overwrites its copy of the file's
    /// secrets. Says nothing either way — an import that is already gone,
    /// and a vault that has locked (which wiped it), are both what a
    /// cancel asks for.
    func cancelImport(importId: UInt64) {
        try? onOpenVault { try $0.cancelImport(importId: importId) }
    }

    /// The way for whoever holds the import that is waiting under
    /// `importId` to tell the core to drop it later (`WaitingImports`
    /// keeps it with the import, and uses it when the import leaves its
    /// hands unresolved). **Bound to the opening of the vault it is made
    /// in**, which is the one the import belongs to: called after a lock —
    /// or after a lock and another unlock — it does nothing. The lock has
    /// wiped the import, and what was asked for in one opening is not
    /// asked of the next.
    func dropOfImport(_ importId: UInt64) -> @MainActor @Sendable () -> Void {
        let started = opening
        return { [weak self] in
            guard let self, (try? self.requireStill(started)) != nil else { return }
            self.cancelImport(importId: importId)
        }
    }

    /// An import whose answer has arrived with nobody left to show it to —
    /// the screen that started it went away while the key was being
    /// derived. If it is waiting for choices there is nobody to ask, and
    /// it is dropped in the core; one that was carried out is in the vault
    /// and in the list, and there is nothing to do.
    func dropIfWaiting(_ outcome: FfiImportOutcome) {
        if case .needsChoices(let importId, _, _) = outcome {
            cancelImport(importId: importId)
        }
    }

    /// The accounts that keep this vault from being exported as a
    /// `.ferrumvault` backup, each with why — for the Export screen to
    /// name them when an export is refused. In the vault's stored order,
    /// not the list's: match by id. Empty for almost every vault. Reads
    /// only.
    ///
    /// Throws when the core did not answer — the vault is locked
    /// (`notUnlocked`), or the core broke the call off (`CoreBrokeOff`).
    /// Until 2026-12-13 both read as "no account is in the way", and an
    /// export the core had refused was then explained with a sentence
    /// that was a guess.
    func entriesBlockingExport() throws -> [FfiExportBlocker] {
        try onOpenVault { try $0.entriesBlockingExport() }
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
    ///
    /// Two things about how it ends (2026-12-11):
    ///
    /// - A failed authentication is thrown as `.authenticationFailed`,
    ///   whatever LocalAuthentication reported: its own error, and that
    ///   error's text, go no further than here (I2).
    /// - `action` runs only if the vault is still in the opening — or
    ///   still in the same locked state — it was in when the prompt went
    ///   up. If it locked meanwhile (really leaving the app does that),
    ///   or locked and was opened again, this throws `.notUnlocked`
    ///   instead, also when the authentication itself failed: a delete
    ///   confirmed in one opening is not carried out in the next. What
    ///   `action` returns still has to pass the caller's own
    ///   `requireStill` before it is shown.
    @discardableResult
    func withFreshAuthentication<T>(
        reason: String,
        action: () throws -> T
    ) async throws -> T {
        let started = opening
        let authenticated: Bool
        do {
            try await systemPrompts.withPrompt {
                try await self.reauthProvider.reauthenticate(reason: reason)
            }
            authenticated = true
        } catch {
            authenticated = false
        }
        guard opening == started else { throw VaultSessionError.notUnlocked }
        guard authenticated else { throw VaultSessionError.authenticationFailed }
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
        let result = try changing(noting { try $0.importCxf(text: text) })
        refreshEntries(after: result.outcome)
        return result
    }

    /// FR-IM-5: imports an Aegis plaintext export. An encrypted export
    /// throws `FfiVaultError.AegisEncrypted` before this session's state
    /// changes at all.
    @discardableResult
    func importAegis(text: String) throws -> FfiThirdPartyImportResult {
        let result = try changing(noting { try $0.importAegis(text: text) })
        refreshEntries(after: result.outcome)
        return result
    }

    /// FR-IM-5: imports a 2FAS plaintext backup. An encrypted (password-
    /// protected) backup throws `FfiVaultError.TwoFasEncrypted`.
    @discardableResult
    func importTwofas(text: String) throws -> FfiThirdPartyImportResult {
        let result = try changing(noting { try $0.importTwofas(text: text) })
        refreshEntries(after: result.outcome)
        return result
    }

    /// FR-IM-5: imports an Ente Auth plaintext export — the same
    /// one-`otpauth://`-per-line shape as `importPlainOtpauthList`, so this
    /// returns the same `FfiPlainListImportResult` (bad lines, not
    /// warnings).
    @discardableResult
    func importEnte(text: String) throws -> FfiPlainListImportResult {
        let result = try changing(noting { try $0.importEnte(text: text) })
        refreshEntries(after: result.outcome)
        return result
    }

    /// FR-IM-5: imports a Proton Authenticator export. A password-protected
    /// export throws `FfiVaultError.ProtonPasswordProtected`; a Steam Guard
    /// entry is counted in `skipped` (non-RFC scheme).
    @discardableResult
    func importProton(text: String) throws -> FfiThirdPartyImportResult {
        let result = try changing(noting { try $0.importProton(text: text) })
        refreshEntries(after: result.outcome)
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
        return try onOpenVault { try $0.exportOtpauthList() }
    }

    /// FR-EX-3: this handle's current entries as a plaintext CXF 1.0 JSON
    /// file. Same warning responsibility, and the same authentication on
    /// every call, as `exportOtpauthList` above. HOTP entries are excluded
    /// and counted in `skippedHotp` (CXF has no HOTP credential type).
    func exportCxf() async throws -> FfiCxfExportResult {
        try await authenticateForExport(reason: Self.plainTextExportReason)
        return try onOpenVault { try $0.exportCxf() }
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
        let entry = try changing { try $0.updateEntry(id: id, issuer: issuer, account: account, note: note) }
        refreshEntries()
        return entry
    }

    /// FR-OR-2: toggles an entry's favorite flag. `refreshEntries()` below
    /// calls `listEntries()`, which re-derives the favorites-first display
    /// order itself — this session never re-sorts `entries` on its own.
    @discardableResult
    func setFavorite(id: String, favorite: Bool) throws -> FfiEntry {
        let entry = try changing { try $0.setFavorite(id: id, favorite: favorite) }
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
        try changing { try $0.reorder(orderedIds: orderedIds) }
        refreshEntries()
    }

    /// FR-OR-4: tombstones an entry. The caller (`EntryDetailView`) is
    /// responsible for the "can lock you out" warning and the FR-LK-5
    /// re-authentication gate *before* calling this, exactly as
    /// `exportToPassphrase` already documents for itself — this method
    /// itself does not re-authenticate.
    func deleteEntry(id: String) throws {
        try changing { try $0.deleteEntry(id: id) }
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
        return try onOpenVault { try $0.entryOtpauthUri(id: id) }
    }

    /// FR-AC-6: checks whether `draft` matches an entry already in this
    /// vault (secret + issuer + account, entirely compared inside Rust —
    /// see `VaultHandle.findDuplicate`'s own doc comment). `nil` is the
    /// core's answer that nothing in the vault matches.
    ///
    /// Throws when the core did not answer — the vault is locked
    /// (`notUnlocked`), or the core refused or broke the call off. That
    /// is not "no duplicate": until 2026-12-13 it read as one, and an
    /// account was then added without the question FR-AC-6 asks. Whoever
    /// calls this adds nothing unless it answered (`ConfirmEntrySave`).
    func findDuplicate(draft: FfiEntryDraft) throws -> FfiEntry? {
        try onOpenVault { try $0.findDuplicate(draft: draft) }
    }
}

/// What every import call returns, whatever else it carries: whether the
/// import was carried out or asks.
protocol ImportResult {
    var outcome: FfiImportOutcome { get }
}

extension FfiFerrumVaultImportResult: ImportResult {}
extension FfiGoogleMigrationImportResult: ImportResult {}
extension FfiPlainListImportResult: ImportResult {}
extension FfiThirdPartyImportResult: ImportResult {}
