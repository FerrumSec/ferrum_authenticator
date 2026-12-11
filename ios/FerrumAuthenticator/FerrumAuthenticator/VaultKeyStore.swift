//
//  VaultKeyStore.swift
//  FerrumAuthenticator
//
//  Sprint S2 ("Vault and storage"): the iOS half of the hardware-backed
//  vault key (invariant I5, FR-LK-6). There is no vault yet to actually open
//  with this key — no screens, no lock UI (that's S3+) — this file's only
//  job is producing and guarding the 32 raw key bytes for whoever eventually
//  calls into the Rust core (`core/vault`/`core/crypto`, via the `ffi` crate,
//  not wired up yet) with them.
//
//  This is the one deliberately-allowed exception to "no crypto in the
//  shell" (invariant I3): it talks to the Secure Enclave and the Keychain to
//  obtain bytes. It does NOT implement Argon2id, XChaCha20-Poly1305, or any
//  vault-file parsing — see `FORMAT.md` and `core/crypto`/`core/vault` for
//  that, which this wrapper never reaches into.
//
//  Design, following `ios-platform-security`'s "Hardware-backed vault key"
//  recipe exactly:
//
//  - The Secure Enclave can only hold an asymmetric EC key pair
//    (`SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`); it
//    cannot store or export an arbitrary 256-bit symmetric value directly.
//    So the actual vault key (32 random bytes from the OS CSPRNG) is
//    generated once in software, then *wrapped* (sealed) under the Secure
//    Enclave key's public half via ECIES
//    (`eciesEncryptionCofactorX963SHA256AESGCM`) — a public-key operation
//    that needs no authentication. The wrapped blob is what's persisted;
//    the raw vault key is never written to disk unwrapped.
//  - Unwrapping (releasing the raw bytes for the session) uses the Secure
//    Enclave private key's decrypt operation, which the access control
//    below gates behind user authentication — this is where
//    `LAContext.evaluateAccessControl` comes in (I5): the prompt is tied to
//    the exact `SecAccessControl` the key was created with, not a generic
//    `LAPolicy` check.
//  - Access control flags: `.privateKeyUsage` (required for any Secure
//    Enclave key that will be *used*, not just created, under access
//    control) combined with `.biometryCurrentSet` — NOT `.biometryAny` —
//    which is what makes a newly enrolled fingerprint/face invalidate the
//    old key automatically (FR-LK-4, enforced by the OS, not by code here)
//    — `.or`'d with `.devicePasscode` so a user with no biometrics
//    enrolled, only a passcode, is never locked out of their own vault.
//  - Protection class: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, as
//    the *first* argument to `SecAccessControlCreateWithFlags` — this value
//    doubles as the resulting Keychain item's accessibility, which is why
//    there is no separate `kSecAttrAccessible` set anywhere alongside an
//    access control (the two would conflict). `ThisDeviceOnly` is the
//    literal mechanism behind D7/T-09 ("seeds never ride iCloud backups"):
//    it is what excludes the item from iCloud Keychain sync.
//  - The wrapped-vault-key blob is stored as its own Keychain item
//    (`kSecClassGenericPassword`), also `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`,
//    for the same reason — even though it is ciphertext, nothing derived
//    from the vault key should sync off this device.
//  - FR-LK-6: before touching the Secure Enclave or Keychain at all,
//    `LAContext.canEvaluatePolicy(.deviceOwnerAuthentication, error:)` must
//    report that *some* device owner authentication is configured. If it
//    isn't (`.passcodeNotSet`), this type refuses to generate or release
//    anything and surfaces `VaultKeyStoreError.passcodeNotSet` — a distinct,
//    checkable case, not a silent failure or a degraded no-auth fallback.
//  - First-ever use (no wrapping key yet) generates one; every later call
//    reuses the existing key and unwraps the existing blob. A key that
//    already exists is never regenerated — doing so would make whatever it
//    already wrapped unrecoverable (irreversible data loss).
//
//  2026-12-11 (a vault that can no longer be opened needs a way out):
//
//  - `keyMaterialPresence()` reports which of the two Keychain items exist
//    without creating, releasing or prompting for anything. `VaultSession`
//    reads it before every unlock and at launch (`DeviceVaultFacts`).
//  - A wrapped vault key whose wrapping key is gone is reported as
//    `inconsistentKeyState` on *every* unlock. It used to be reported once:
//    the unlock created a new wrapping key before it noticed, so from the
//    second attempt on both items existed, the unwrap could only fail, and
//    that failure looked exactly like a cancelled authentication. No
//    wrapping key is created any more while a wrapped key exists.
//  - `unlockVaultKey` says whether the key it returns was unwrapped (which
//    means the user authenticated) or newly generated (which means there
//    was no vault key before this call).
//  - `removeKeyMaterial()` and `clearBiometryEnrollmentBaseline()` are the
//    Keychain and baseline halves of `VaultEraser`. They delete; they do
//    not weaken anything about how a key is created or released (I5).
//
//  2026-12-11 (seeds and keys do not outlive their use in the shell):
//
//  - This type no longer keeps the vault key. It used to hold a second
//    copy (`sessionKey`) for the whole unlocked session — a copy nothing
//    ever read: the core has had the key since `VaultHandle` was opened.
//    `wipeVaultKey()`, which only ever cleared that copy, went with it.
//  - What an unlock hands back (`ReleasedVaultKey`) holds the key in a
//    buffer that is overwritten, not merely released, as soon as
//    `VaultSession` has passed it to the core (`WipeableBytes`), and the
//    byte arrays this file works with on the way — the unwrapped key, a
//    freshly generated one, the copy handed to the wrap — are zeroed
//    before `unlockVaultKey` returns, however it returns.
//  - What cannot be overwritten from here: the `CFData` in which the
//    Security framework returns the unwrapped key. It is released as soon
//    as its bytes have been copied out; its memory is the system's.
//
//  2026-12-11 (security review):
//
//  - `devicePasscodePresence()` answers "does this device have a passcode"
//    on its own, so `VaultSession` can establish that *before* it reads or
//    concludes anything else (it used to surface only as `passcodeNotSet`
//    from inside an unlock, after the Keychain had been read).
//  - A failed unwrap is no longer one undifferentiated
//    `authenticationFailed`. When the failure is the user's own
//    authentication not completing — cancelled, by them or by the system,
//    or biometrics locked out — it still is. Anything else is
//    `unwrapRefused`: the key was not released for a reason retrying
//    cannot be expected to change. Nothing permanent follows from that
//    while a vault file exists; where there is none, it is what lets the
//    Lock screen offer to start over (`VaultEraser.mayStartOver`). The
//    split is made from the error's domain *and* code — the same number
//    means different things from LocalAuthentication, the Security
//    framework and CryptoTokenKit — using Apple's documented codes, not
//    codes observed on hardware.
//

import Foundation
import Security
import LocalAuthentication

// MARK: - Errors

/// Every way this wrapper can fail, surfaced as distinct, checkable cases.
/// FR-LK-6's "no passcode" rejection in particular must not be a silent
/// failure, and neither should anything else here.
enum VaultKeyStoreError: Error, Equatable {
    /// FR-LK-6: the device has neither a passcode nor biometrics enrolled,
    /// so there is nothing `LAContext.canEvaluatePolicy(.deviceOwnerAuthentication, ...)`
    /// could ever authenticate against. This wrapper stores and releases
    /// nothing in this state.
    case passcodeNotSet

    /// The authentication prompt tied to the Secure Enclave key's access
    /// control did not complete: the user cancelled it, the system or the
    /// app took it away, or biometrics are locked out. The user's own
    /// doing, or the moment's — trying again is the answer. See
    /// `VaultKeyStore.isAuthenticationNotCompleted(domain:code:)` for
    /// exactly which errors.
    case authenticationFailed(OSStatus)

    /// The Secure Enclave key's decrypt failed with anything else: the key
    /// was not released, and not because an authentication was cancelled
    /// or locked out. A key that came back with a restore and is no
    /// longer honoured would end up here; so would any failure this code
    /// has no name for. Never treated as proof that a vault is lost.
    case unwrapRefused(OSStatus)

    /// `SecKeyCreateRandomKey` could not create the Secure Enclave wrapping
    /// key (e.g. no Secure Enclave on this device/host), or the access
    /// control describing it could not be constructed.
    case keyGenerationFailed(OSStatus)

    /// A Keychain read/write for the wrapping key or the wrapped blob did
    /// not return `errSecSuccess`.
    case keychainFailed(OSStatus)

    /// Found a wrapped vault key blob but no Secure Enclave wrapping key
    /// for it. The blob can never be unwrapped again, and this wrapper
    /// refuses to paper over that by generating a new wrapping key beside
    /// it. Thrown on every unlock while the state lasts, before any prompt.
    case inconsistentKeyState

    /// The OS CSPRNG, the ECIES wrap, or the ECIES unwrap failed outright.
    case cryptoOperationFailed(OSStatus)

    /// The unwrapped plaintext was not exactly 32 bytes.
    case unexpectedKeyLength(Int)

    /// FR-LK-4: the enrolled Face ID/Touch ID set has changed since this
    /// device's last successful unlock, detected via
    /// `LAContext.evaluatedPolicyDomainState` (Apple's own documented
    /// mechanism for exactly this — see
    /// `SystemBiometryEnrollmentState`/`checkBiometryEnrollmentChanged()`
    /// below) rather than inferred from a generic `OSStatus`/`LAError`
    /// code; iOS has no dedicated "biometry enrollment changed" error the
    /// way Android's `KeyPermanentlyInvalidatedException` does. Thrown
    /// *before* the Secure Enclave is touched, so the caller can show a
    /// specific "your biometrics changed, use your passcode" message and
    /// retry via `unlockVaultKey(acknowledgingEnrollmentChange: true)`,
    /// which still succeeds through the access control's `.devicePasscode`
    /// branch — FR-LK-4 only asks that the passcode be demanded once, not
    /// that the vault become unreadable.
    case biometryEnrollmentChanged
}

// MARK: - Testability seam for FR-LK-6's gate

/// A seam over `LAContext.canEvaluatePolicy` so FR-LK-6's "no passcode set"
/// rejection path can be exercised by a test deterministically, without
/// depending on how a given Simulator instance happens to be configured
/// (whether it has a passcode/Face ID enrolled is outside this wrapper's —
/// and the test suite's — control). The real implementation below is a
/// one-line pass-through; nothing about the production decision changes by
/// this protocol existing.
protocol DeviceAuthenticationAvailability {
    /// Mirrors `LAContext.canEvaluatePolicy(.deviceOwnerAuthentication, error:)`
    /// exactly: `true` with `nil` error if some form of device owner
    /// authentication (biometric or passcode) is configured; `false` with a
    /// non-nil `LAError` otherwise (e.g. `.passcodeNotSet`).
    func canEvaluateDeviceOwnerAuthentication() -> (canEvaluate: Bool, error: NSError?)
}

/// The real, production seam implementation: a fresh `LAContext` per call,
/// exactly as `ios-platform-security` describes.
struct SystemDeviceAuthenticationAvailability: DeviceAuthenticationAvailability {
    func canEvaluateDeviceOwnerAuthentication() -> (canEvaluate: Bool, error: NSError?) {
        let context = LAContext()
        var error: NSError?
        let canEvaluate = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
        return (canEvaluate, error)
    }
}

// MARK: - Testability seam for FR-LK-4's enrollment-change detection

/// A seam over `LAContext.evaluatedPolicyDomainState`, Apple's documented
/// mechanism for detecting that the enrolled biometric set changed since a
/// previous evaluation — the correct basis for FR-LK-4, rather than
/// pattern-matching an `OSStatus`/`LAError` code after an auth failure
/// (which iOS does not distinguish for this case the way Android's
/// `KeyPermanentlyInvalidatedException` does). A seam because exercising
/// the real one deterministically needs real biometric enrollment/
/// re-enrollment on a device, which a unit test can't drive.
protocol BiometryEnrollmentState {
    /// `nil` when no biometrics are enrolled at all right now (nothing
    /// meaningful to compare); otherwise a value that changes if and only
    /// if the enrolled fingerprint/face set has changed since the last time
    /// this was read.
    func currentDomainState() -> Data?
}

struct SystemBiometryEnrollmentState: BiometryEnrollmentState {
    func currentDomainState() -> Data? {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            return nil
        }
        return context.evaluatedPolicyDomainState
    }
}

// MARK: - What an unlock hands back

/// The vault key for one unlocked session, and where it came from.
struct ReleasedVaultKey: Sendable {
    enum Origin: Equatable, Sendable {
        /// Unwrapped from the Keychain by the Secure Enclave key, which the
        /// system only allows after Face ID, Touch ID or the passcode.
        case unwrappedExisting
        /// There was no vault key: this one was generated, wrapped and
        /// stored by this very call.
        case newlyGenerated
    }

    /// The 32 key bytes, in a buffer that `wipe()` overwrites.
    let bytes: WipeableBytes
    let origin: Origin

    /// The key as the core's constructor takes it. Shares `bytes`' buffer
    /// rather than copying it, so it reads as zeros once `wipe()` has run.
    var key: Data { bytes.data }

    init(bytes: WipeableBytes, origin: Origin) {
        self.bytes = bytes
        self.origin = origin
    }

    /// Copies `key` into a wipeable buffer. The `Data` passed in stays the
    /// caller's.
    init(key: Data, origin: Origin) {
        self.init(bytes: WipeableBytes(copying: key), origin: origin)
    }

    /// Overwrites the key. `VaultSession` calls this as soon as the core
    /// has taken its own copy — and when the unlock fails instead.
    func wipe() {
        bytes.wipe()
    }
}

// MARK: - The seam `VaultSession` uses

/// Everything `VaultSession` asks of the key store. `VaultKeyStore` is the
/// only production implementation; tests substitute one that hands back a
/// fixed key, which is what lets the real session be unlocked against the
/// real core without a device's authentication.
protocol VaultKeyProviding: AnyObject, Sendable {
    /// Whether the device has a passcode at all. Asked before anything
    /// else is read or concluded.
    func devicePasscodePresence() -> DevicePasscodePresence
    func unlockVaultKey(reason: String, acknowledgingEnrollmentChange: Bool) async throws -> ReleasedVaultKey
    func keyMaterialPresence() -> KeyMaterialPresence
    func removeKeyMaterial() throws
    func clearBiometryEnrollmentBaseline()
}

// MARK: - VaultKeyStore

/// Wraps the one hardware-backed vault key this device ever has. Knows
/// nothing about what a vault *is* (see `FORMAT.md` / `core/vault` for
/// that) — it only produces 32 raw bytes for whoever unlocks, and keeps
/// none of them itself.
///
/// It has no mutable state of its own: everything it holds is set once in
/// `init`, and everything else lives in the Keychain or in `UserDefaults`,
/// both of which are safe to use from any thread. `@unchecked Sendable`
/// only because two of those constants are protocol-typed seams.
final class VaultKeyStore: VaultKeyProviding, @unchecked Sendable {

    /// Tag identifying this app's Secure Enclave wrapping key in the
    /// Keychain. Scoped to the bundle so a reused Simulator/device doesn't
    /// collide with another app's key, and to `keyTagSuffix` so tests can
    /// point at an isolated Keychain namespace rather than the app's real one.
    private let wrappingKeyTag: Data
    private let wrappedVaultKeyService: String
    private let wrappedVaultKeyAccount = "wrappedVaultKey"
    private let authenticationAvailability: DeviceAuthenticationAvailability
    private let biometryEnrollmentState: BiometryEnrollmentState
    private let defaults: UserDefaults

    init(
        keyTagSuffix: String = "vaultWrappingKey",
        service: String = "com.ferrumsec.authenticator.vaultKey",
        authenticationAvailability: DeviceAuthenticationAvailability = SystemDeviceAuthenticationAvailability(),
        biometryEnrollmentState: BiometryEnrollmentState = SystemBiometryEnrollmentState(),
        defaults: UserDefaults = .standard
    ) {
        let bundleID = Bundle.main.bundleIdentifier ?? "com.ferrumsec.authenticator"
        self.wrappingKeyTag = Data("\(bundleID).\(keyTagSuffix)".utf8)
        self.wrappedVaultKeyService = "\(service).\(keyTagSuffix)"
        self.authenticationAvailability = authenticationAvailability
        self.biometryEnrollmentState = biometryEnrollmentState
        self.defaults = defaults
    }

    // MARK: Public API

    /// Releases the 256-bit (32-byte) vault key for this unlocked session.
    ///
    /// On first-ever use (no Secure Enclave wrapping key yet in the
    /// Keychain) this generates one, generates a fresh 32-byte vault key
    /// from the OS CSPRNG, wraps it under the new Secure Enclave key, and
    /// persists the wrapped blob. On every later call it reuses the
    /// existing wrapping key and unwraps the existing blob — an existing key
    /// is never regenerated.
    ///
    /// Throws `VaultKeyStoreError.passcodeNotSet` (FR-LK-6) before touching
    /// the Secure Enclave or Keychain at all if the device has no passcode
    /// and no biometrics enrolled.
    ///
    /// Throws `VaultKeyStoreError.biometryEnrollmentChanged` (FR-LK-4),
    /// also before touching the Secure Enclave, if the enrolled biometrics
    /// changed since the last successful unlock — unless
    /// `acknowledgingEnrollmentChange` is `true`, which a caller sets after
    /// showing the user that specific message and getting them to retry;
    /// the actual unwrap below still succeeds via the access control's
    /// `.devicePasscode` branch, so this acknowledgment never leaves the
    /// vault permanently unreadable.
    ///
    /// Throws `VaultKeyStoreError.inconsistentKeyState` — every time, and
    /// before any prompt — when a wrapped vault key exists and its
    /// wrapping key does not.
    func unlockVaultKey(
        reason: String = "Unlock your Ferrum vault",
        acknowledgingEnrollmentChange: Bool = false
    ) async throws -> ReleasedVaultKey {
        try Self.assertDeviceAuthenticationAvailable(using: authenticationAvailability)

        if !acknowledgingEnrollmentChange, checkBiometryEnrollmentChanged() {
            throw VaultKeyStoreError.biometryEnrollmentChanged
        }

        let existingWrapped = try readWrappedVaultKey()
        let existingWrappingKey = try fetchWrappingKey()

        if existingWrapped != nil, existingWrappingKey == nil {
            // A wrapped blob survived and its wrapping key did not. Nothing
            // can unwrap it. Say so — and create nothing: a new wrapping
            // key here would leave two halves that do not belong together,
            // which no later attempt could tell apart from an
            // authentication that simply failed.
            throw VaultKeyStoreError.inconsistentKeyState
        }

        let wrappingKey = try existingWrappingKey ?? generateWrappingKey()

        // The key in the clear, for as long as this call runs and no
        // longer: overwritten on every way out, including the throwing
        // ones. What is returned is a copy in a buffer of its own
        // (`ReleasedVaultKey`), which the caller overwrites in turn.
        var plaintext: [UInt8] = []
        defer { plaintext.overwriteWithZeros() }

        let origin: ReleasedVaultKey.Origin
        if let wrapped = existingWrapped {
            plaintext = try await unwrap(wrapped, using: wrappingKey, reason: reason)
            origin = .unwrappedExisting
        } else {
            plaintext = try Self.generateRandomVaultKeyBytes()
            let wrapped = try wrapForStorage(plaintext, using: wrappingKey)
            try storeWrappedVaultKey(wrapped)
            origin = .newlyGenerated
        }

        guard plaintext.count == 32 else {
            throw VaultKeyStoreError.unexpectedKeyLength(plaintext.count)
        }

        // A successful unlock is the right moment to (re)record the
        // baseline: this is what makes FR-LK-4's "demand the passcode
        // once" literal — the next unlock after an acknowledged change no
        // longer reports one, until biometrics change again.
        recordCurrentBiometryEnrollmentState()

        return ReleasedVaultKey(bytes: WipeableBytes(copying: plaintext), origin: origin)
    }

    /// Whether iOS can authenticate the device's owner at all — in
    /// practice, whether a passcode is set (FR-LK-6). The same question
    /// `unlockVaultKey` asks first, answered through the same seam,
    /// without touching the Keychain.
    func devicePasscodePresence() -> DevicePasscodePresence {
        authenticationAvailability.canEvaluateDeviceOwnerAuthentication().canEvaluate ? .set : .notSet
    }

    /// Which of the two Keychain items exist. Looks; never creates,
    /// releases or prompts. Any Keychain answer other than "found" or "not
    /// found" — a locked device, for one — is `.unknown`, not "absent".
    func keyMaterialPresence() -> KeyMaterialPresence {
        let hasWrappingKey: Bool
        let hasWrappedKey: Bool
        do {
            hasWrappingKey = try fetchWrappingKey() != nil
            hasWrappedKey = try readWrappedVaultKey() != nil
        } catch {
            return .unknown
        }
        switch (hasWrappingKey, hasWrappedKey) {
        case (false, false): return .none
        case (true, false): return .wrappingKeyOnly
        case (false, true): return .wrappedKeyOnly
        case (true, true): return .complete
        }
    }

    /// Deletes the wrapped vault key and the Secure Enclave wrapping key.
    /// For `VaultEraser` only: after this, whatever the vault key sealed
    /// can never be opened again. An item that is already gone is not an
    /// error; any other Keychain failure is thrown, and leaves whatever
    /// was not yet deleted in place.
    func removeKeyMaterial() throws {
        try deleteKeychainItems(matching: wrappedVaultKeyQuery)
        try deleteKeychainItems(matching: wrappingKeyQuery)
    }

    /// Forgets the recorded Face ID / Touch ID enrolment. The baseline is
    /// an ordinary preference, so it arrives on a new iPhone with a
    /// restore, where it describes the old phone's enrolment and reads as
    /// "your Face ID changed". It means something only next to the key it
    /// was recorded for: `VaultSession` clears it when there is no key
    /// material at all, and `VaultEraser` when the key is removed. The
    /// wrapping key's own access control (`.biometryCurrentSet`) is
    /// enforced by the Secure Enclave and does not depend on it.
    func clearBiometryEnrollmentBaseline() {
        defaults.removeObject(forKey: enrollmentStateDefaultsKey)
    }

    private var wrappingKeyQuery: [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: wrappingKeyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
    }

    private var wrappedVaultKeyQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: wrappedVaultKeyService,
            kSecAttrAccount as String: wrappedVaultKeyAccount,
        ]
    }

    private func deleteKeychainItems(matching query: [String: Any]) throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VaultKeyStoreError.keychainFailed(status)
        }
    }

    // MARK: FR-LK-6 gate

    /// The decision FR-LK-6 is built on, factored out so it can be tested on
    /// its own (both the "refuse" and "allow" branches) independent of the
    /// Secure Enclave/Keychain calls that follow it.
    static func assertDeviceAuthenticationAvailable(
        using availability: DeviceAuthenticationAvailability
    ) throws {
        let (canEvaluate, _) = availability.canEvaluateDeviceOwnerAuthentication()
        guard canEvaluate else {
            // FR-LK-6 is about the device having *no* owner authentication
            // configured at all — any failure of `canEvaluatePolicy` for
            // `.deviceOwnerAuthentication` (passcode not set, or no
            // biometrics enrolled either) means the same thing for this
            // wrapper's purposes: there is nothing to authenticate against,
            // so refuse uniformly rather than only matching one LAError code.
            throw VaultKeyStoreError.passcodeNotSet
        }
    }

    // MARK: FR-LK-4 gate

    /// A per-instance (bundle ID + `keyTagSuffix`-scoped) `UserDefaults` key
    /// for the enrollment-state baseline — scoped the same way the
    /// Keychain items above are, so tests using an isolated
    /// `keyTagSuffix`/`defaults` pair never collide with the app's real
    /// state or with each other.
    private var enrollmentStateDefaultsKey: String {
        "\(wrappedVaultKeyService).biometryEnrollmentState"
    }

    /// `true` if the enrolled biometrics have changed since the last
    /// successful unlock recorded a baseline — see
    /// `BiometryEnrollmentState`'s doc comment for why this, not an
    /// `OSStatus`/`LAError` code, is the right signal. `internal`, not
    /// `private`, so tests can exercise it directly without a full
    /// `unlockVaultKey()` round trip.
    func checkBiometryEnrollmentChanged() -> Bool {
        guard let current = biometryEnrollmentState.currentDomainState() else {
            // Nothing enrolled right now (or the Simulator/host can't
            // evaluate biometrics at all) — there's nothing meaningful to
            // compare, so this is not "changed."
            return false
        }
        guard let stored = defaults.data(forKey: enrollmentStateDefaultsKey) else {
            // First time this has ever been observable on this device —
            // record a baseline, but a baseline being created is not
            // itself a change.
            defaults.set(current, forKey: enrollmentStateDefaultsKey)
            return false
        }
        return stored != current
    }

    private func recordCurrentBiometryEnrollmentState() {
        guard let current = biometryEnrollmentState.currentDomainState() else { return }
        defaults.set(current, forKey: enrollmentStateDefaultsKey)
    }

    // MARK: Secure Enclave wrapping key

    /// Returns the existing Secure Enclave wrapping key, or generates one if
    /// none exists yet. `internal`, not `private`, so tests can exercise the
    /// real Keychain/Secure Enclave mechanics directly.
    func ensureWrappingKeyExists() throws -> (key: SecKey, wasFreshlyGenerated: Bool) {
        if let existing = try fetchWrappingKey() {
            return (existing, false)
        }
        return (try generateWrappingKey(), true)
    }

    private func fetchWrappingKey(context: LAContext? = nil) throws -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: wrappingKeyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true,
        ]
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            // Guaranteed to be a SecKey: this query is for kSecClassKey with
            // kSecReturnRef set.
            guard let key = item else { throw VaultKeyStoreError.keychainFailed(status) }
            return (key as! SecKey) // swiftlint:disable:this force_cast
        case errSecItemNotFound:
            return nil
        default:
            throw VaultKeyStoreError.keychainFailed(status)
        }
    }

    private func generateWrappingKey() throws -> SecKey {
        let accessControl = try Self.makeAccessControl()

        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: wrappingKeyTag,
                kSecAttrAccessControl as String: accessControl,
            ],
        ]
        #if !targetEnvironment(simulator)
        // The Secure Enclave is real hardware the Simulator cannot emulate
        // (confirmed: `SecKeyCreateRandomKey` with this attribute set always
        // fails there, `errSecAuthFailed`, no matter what's enrolled) — this
        // `#if` compiles out of every Simulator *and device* build the same
        // way, except it is only ever false for the Simulator, so I5's "the
        // vault key is hardware-backed" holds on every build that can ship
        // (App Store/TestFlight builds are always device builds). Omitting
        // this attribute in a Simulator build yields an ordinary Keychain-
        // backed key instead, which is enough to exercise every screen past
        // the lock step for visual/layout QA — never a substitute for
        // testing the real Secure Enclave path on a physical device.
        attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        #endif

        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw VaultKeyStoreError.keyGenerationFailed(Self.osStatus(from: error))
        }
        return privateKey
    }

    /// The access control every wrapping key is created with, and the one
    /// re-asserted (as an equivalent, freshly-constructed descriptor — a
    /// `SecAccessControl` is a declarative policy snapshot, not a stateful
    /// handle tied to one `SecKey` instance) before every decrypt.
    private static func makeAccessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet, .or, .devicePasscode],
            &error
        ) else {
            throw VaultKeyStoreError.keyGenerationFailed(Self.osStatus(from: error))
        }
        return accessControl
    }

    // MARK: Wrap / unwrap (the only crypto this file performs)

    private static let wrapAlgorithm: SecKeyAlgorithm = .eciesEncryptionCofactorX963SHA256AESGCM

    /// Wraps `plaintext` under `wrappingKey`'s public half. A public-key
    /// operation: needs no authentication, so this may run before the user
    /// has been prompted at all (used on first-ever use, right after the
    /// wrapping key itself is created).
    func wrapForStorage(_ plaintext: [UInt8], using wrappingKey: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(wrappingKey) else {
            throw VaultKeyStoreError.cryptoOperationFailed(errSecParam)
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, Self.wrapAlgorithm) else {
            throw VaultKeyStoreError.cryptoOperationFailed(errSecUnimplemented)
        }
        // The copy of the key handed to the Security framework is this
        // function's own, and is overwritten before it returns.
        var input = Data(plaintext)
        defer { input.overwriteWithZeros() }

        var error: Unmanaged<CFError>?
        guard let ciphertext = SecKeyCreateEncryptedData(
            publicKey, Self.wrapAlgorithm, input as CFData, &error
        ) else {
            throw VaultKeyStoreError.cryptoOperationFailed(Self.osStatus(from: error))
        }
        return ciphertext as Data
    }

    /// Unwraps `wrapped` using `wrappingKey`'s private half — the operation
    /// the access control actually gates. Ties the authentication prompt to
    /// the exact access control the key was created with by attaching an
    /// `LAContext` to the Keychain fetch (`kSecUseAuthenticationContext`)
    /// and letting the subsequent `SecKeyCreateDecryptedData` call trigger
    /// the system Face ID/passcode prompt itself, per I5.
    ///
    /// This deliberately does **not** pre-check the access control via
    /// `LAContext.evaluateAccessControl(..., operation: .useKeyDecrypt, ...)`
    /// first — that combination (`.privateKeyUsage` + `.useKeyDecrypt`)
    /// reproducibly fails on a real device with
    /// `LAError -1009 "ACL operation is not allowed"` (confirmed via
    /// temporary diagnostic logging during S7 real-device testing; Apple's
    /// own docs describe `.privateKeyUsage` as being for sign/verify, and
    /// multiple Apple Developer Forum threads report the same -1009 for
    /// this exact decrypt pre-check pattern). `.privateKeyUsage` still
    /// gates the key for cryptographic use generally (`makeAccessControl`
    /// below) — this method just stops asking `evaluateAccessControl` to
    /// pre-approve an operation tag it doesn't actually support, and lets
    /// the real crypto call surface the prompt instead, which is the
    /// pattern Apple's own Secure Enclave sample code uses.
    private func unwrap(_ wrapped: Data, using wrappingKey: SecKey, reason: String) async throws -> [UInt8] {
        let context = LAContext()
        context.localizedReason = reason

        let authenticatedKey = try fetchWrappingKey(context: context) ?? wrappingKey

        guard SecKeyIsAlgorithmSupported(authenticatedKey, .decrypt, Self.wrapAlgorithm) else {
            throw VaultKeyStoreError.cryptoOperationFailed(errSecUnimplemented)
        }

        var error: Unmanaged<CFError>?
        guard let plaintext = SecKeyCreateDecryptedData(
            authenticatedKey, Self.wrapAlgorithm, wrapped as CFData, &error
        ) else {
            throw Self.unwrapFailure(from: error)
        }
        // Copied out into an array the caller overwrites. The `CFData` the
        // Security framework returned is released here; its memory is the
        // system's and is not ours to overwrite.
        return [UInt8](plaintext as Data)
    }

    /// What a failed unwrap is reported as, from the domain and code of
    /// the error the Security framework gave (`nil` when it gave none).
    static func unwrapFailure(domain: String?, code: Int) -> VaultKeyStoreError {
        let status = OSStatus(truncatingIfNeeded: code)
        return isAuthenticationNotCompleted(domain: domain, code: code)
            ? .authenticationFailed(status)
            : .unwrapRefused(status)
    }

    private static func unwrapFailure(from error: Unmanaged<CFError>?) -> VaultKeyStoreError {
        guard let error = error?.takeRetainedValue() else {
            return .unwrapRefused(errSecAuthFailed)
        }
        return unwrapFailure(domain: CFErrorGetDomain(error) as String?, code: CFErrorGetCode(error))
    }

    /// The domain CryptoTokenKit reports in (`TKErrorDomain`), through
    /// which every Secure Enclave key operation goes, and its "cancelled
    /// by the user" code (`TKError.Code.canceledByUser`). Spelled out so
    /// the app does not link that framework for two constants; a test
    /// checks both against the framework's own.
    static let cryptoTokenKitErrorDomain = "CryptoTokenKit"
    static let cryptoTokenKitCanceledByUser = -4

    /// Whether an error says the authentication prompt did not complete:
    /// the user cancelled it, chose the fallback, the system or the app
    /// took it away (`.notInteractive` is what a prompt raised while the
    /// app is not active gets), or biometrics are locked out.
    ///
    /// **The domain is part of the answer.** A Secure Enclave key
    /// operation can fail in three domains, and the same small negative
    /// numbers mean unrelated things in each: `-3` is "the user chose the
    /// fallback" from LocalAuthentication and "corrupted data" from
    /// CryptoTokenKit — which is just what a key the Secure Enclave no
    /// longer honours may answer with — and `-8` is a biometric lockout
    /// from one and "bad parameter" from the other. So only these count:
    ///
    /// - LocalAuthentication: `userCancel`, `userFallback`, `systemCancel`,
    ///   `appCancel`, `notInteractive`, `biometryLockout`;
    /// - the Security framework's own `errSecUserCanceled`;
    /// - CryptoTokenKit's `canceledByUser`.
    ///
    /// Everything else — any other code, any other domain, no error at
    /// all, and `LAError.authenticationFailed`, which this access
    /// control's passcode fallback should never let through for a working
    /// key — is "not released for some other reason" (`unwrapRefused`).
    ///
    /// The list is from Apple's documentation and headers, not from
    /// watching a real device fail each way. The two ways of being wrong
    /// are not equal, and the list leans to the harmless one: a
    /// cancellation that arrives in a shape not listed here reads "Ferrum
    /// couldn't open your vault. Try again." instead of "Authentication
    /// was cancelled", and — only where there is no vault file, so nothing
    /// to lose, and only behind an explicit confirmation — brings up the
    /// offer to start over. The other way round, a dead key mistaken for a
    /// cancellation, would leave the user with no way out at all.
    static func isAuthenticationNotCompleted(domain: String?, code: Int) -> Bool {
        switch domain {
        case LAError.errorDomain:
            let notCompleted: Set<Int> = [
                LAError.Code.userCancel.rawValue,
                LAError.Code.userFallback.rawValue,
                LAError.Code.systemCancel.rawValue,
                LAError.Code.appCancel.rawValue,
                LAError.Code.notInteractive.rawValue,
                LAError.Code.biometryLockout.rawValue,
            ]
            return notCompleted.contains(code)
        case NSOSStatusErrorDomain:
            return code == Int(errSecUserCanceled)
        case cryptoTokenKitErrorDomain:
            return code == cryptoTokenKitCanceledByUser
        default:
            return false
        }
    }

    // MARK: Wrapped vault key blob (Keychain generic password)

    private func readWrappedVaultKey() throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: wrappedVaultKeyService,
            kSecAttrAccount as String: wrappedVaultKeyAccount,
            kSecReturnData as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else {
                throw VaultKeyStoreError.keychainFailed(status)
            }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw VaultKeyStoreError.keychainFailed(status)
        }
    }

    private func storeWrappedVaultKey(_ data: Data) throws {
        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: wrappedVaultKeyService,
            kSecAttrAccount as String: wrappedVaultKeyAccount,
            // Same accessibility class as the wrapping key, for the same
            // reason (D7/T-09): excluded from iCloud Keychain sync.
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw VaultKeyStoreError.keychainFailed(status)
        }
    }

    // MARK: OS CSPRNG

    /// Generates a fresh 256-bit (32-byte) vault key from the OS CSPRNG.
    /// `internal`, not `private`, purely so tests can confirm this draws
    /// real random bytes rather than a fixed buffer.
    static func generateRandomVaultKeyBytes() throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw VaultKeyStoreError.cryptoOperationFailed(status)
        }
        return bytes
    }

    /// The code of an error one of the Security framework's `…Create…`
    /// functions handed back through its `error` out-parameter, or
    /// `fallback` if it handed back none.
    ///
    /// That error comes with a reference the caller owns (the Create
    /// Rule), and this takes it: `takeRetainedValue` gives it to ARC, which
    /// releases the error when this returns. Until 2026-12-11 it was read
    /// with `takeUnretainedValue`, which left that reference — and so one
    /// `CFError` for every failed call, in each of the three places below
    /// that create the access control, create the wrapping key and wrap
    /// the vault key — never released. Call it once per error.
    static func osStatus(from error: Unmanaged<CFError>?, fallback: OSStatus = errSecParam) -> OSStatus {
        guard let error = error?.takeRetainedValue() else { return fallback }
        return OSStatus(truncatingIfNeeded: CFErrorGetCode(error))
    }

    // MARK: - Test-only introspection and cleanup
    //
    // Guarded by #if DEBUG so none of this ships in a Release build: these
    // exist purely so XCTest can confirm real Secure Enclave/Keychain state
    // (I5) and clean up after itself, not for any production code path.
    #if DEBUG
    /// Returns the wrapping key's own Keychain attributes — used by tests to
    /// confirm `kSecAttrTokenID` is actually `kSecAttrTokenIDSecureEnclave`
    /// (i.e. this is a real Secure Enclave-backed key, not a software
    /// fallback), without ever touching the private key material itself.
    func debugWrappingKeyAttributes() throws -> [String: Any]? {
        guard let key = try fetchWrappingKey() else { return nil }
        return SecKeyCopyAttributes(key) as? [String: Any]
    }

    /// Deletes every Keychain item this instance's tag/service identify.
    /// Test teardown only — never called from production code.
    func deleteAllKeychainState() {
        SecItemDelete(wrappingKeyQuery as CFDictionary)
        SecItemDelete(wrappedVaultKeyQuery as CFDictionary)
        clearBiometryEnrollmentBaseline()
    }

    /// Stores `data` as the wrapped vault key, exactly as a real first
    /// unlock would — so a test can build the "wrapped key without its
    /// wrapping key" state, which no sequence of public calls produces.
    func debugStoreWrappedVaultKey(_ data: Data) throws {
        try storeWrappedVaultKey(data)
    }
    #endif
}
