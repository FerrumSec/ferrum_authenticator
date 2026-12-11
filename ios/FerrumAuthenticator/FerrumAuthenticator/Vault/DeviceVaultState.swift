//
//  DeviceVaultState.swift
//  FerrumAuthenticator
//
//  What is actually on this device — a vault file, the key material that
//  opens it — and what follows from that, as plain values. Nothing in this
//  file touches the Keychain, the file system, `UserDefaults` or the UI, so
//  every decision here is tested without a device (`DeviceVaultStateTests`).
//
//  Why it exists (owner's decision, 2026-12-11). Two dead ends were found
//  by review:
//
//  - The "onboarding done" flag is an ordinary preference, so it rides an
//    iCloud or device restore to a new iPhone. The vault file (excluded
//    from backup) and the Keychain items (`…ThisDeviceOnly`) do not. The
//    new phone skipped onboarding, reported a changed Face ID enrolment
//    (the old phone's baseline rode along too) and then opened an empty
//    code list without a word. "Is this a first run?" is therefore decided
//    from what is on the device (`DeviceVaultFacts`), not from that flag.
//  - A vault whose key is gone, or whose key no longer opens it, gave a
//    failed unlock for ever, with no way to reach Import. That state is
//    now named (`DeviceVaultAssessment.unopenable`) and has one way out
//    (`VaultEraser`).
//
//  The rule this file is written to: a vault is called unopenable only when
//  that is provable — never on a failed, cancelled or locked-out
//  authentication, and never on a reading that could not be taken.
//
//  And never while the device has no passcode (security review,
//  2026-12-11). The wrapping key is created under an access control that
//  needs the device passcode; nobody can say from reading how the Keychain
//  answers for such a key while the passcode is switched off, or whether
//  the key is usable again once a passcode is set. If iOS answers "not
//  found", the facts would read "wrapped key only" and an erase would turn
//  a state that might recover by itself into one that cannot. So whether
//  the device has a passcode is established *first*, and without one
//  nothing at all is concluded about the vault: the app asks for a
//  passcode and offers nothing else.
//

import Foundation

/// Whether the device has a passcode — whether iOS can authenticate its
/// owner at all (FR-LK-6). Read before anything else, because without one
/// the Keychain readings below are not to be trusted.
enum DevicePasscodePresence: Equatable, Sendable {
    case set
    case notSet
}

/// Whether the on-device vault file is there.
enum VaultFilePresence: Equatable, Sendable {
    /// The file system said "no such file". Nothing else counts as absent.
    case absent
    case present
    /// The question could not be answered (the location could not be
    /// resolved, or the lookup failed for any reason other than "no such
    /// file").
    case unknown
}

/// Which of the two Keychain items behind the vault key exist: the Secure
/// Enclave wrapping key, and the vault key wrapped under it. Existence
/// only — reading this never asks the user to authenticate and never
/// releases anything.
enum KeyMaterialPresence: Equatable, Sendable {
    case none
    /// A wrapping key with nothing wrapped under it: set-up stopped half
    /// way, before a vault key existed. The next unlock finishes it.
    case wrappingKeyOnly
    /// A wrapped vault key whose wrapping key is gone. It can never be
    /// unwrapped again.
    case wrappedKeyOnly
    case complete
    /// A Keychain query failed with something other than "not found" —
    /// for instance because the device is locked.
    case unknown
}

/// Why a vault can no longer be opened on this device.
enum VaultUnopenableReason: Equatable, Sendable {
    /// The key material is missing or incomplete.
    case keyMissing
    /// The key was released after a successful authentication and the
    /// core's authenticated decryption refused it for this file.
    case keyRejected
}

enum DeviceVaultAssessment: Equatable, Sendable {
    /// The device has no passcode. Nothing is concluded about the vault or
    /// its key — not "first run", not "unopenable" — until it has one.
    case noDevicePasscode
    /// No vault file and no key material: this device has never been set
    /// up, whatever a restored preference says.
    case firstRun
    /// Nothing here says the vault cannot be opened. Go on to
    /// authenticate.
    case openable
    /// Provably permanent. The only state in which erasing is offered.
    case unopenable(VaultUnopenableReason)
    /// A reading could not be taken. Never treated as a first run and
    /// never as unopenable: the user is asked to try again.
    case undetermined
}

struct DeviceVaultFacts: Equatable, Sendable {
    var devicePasscode: DevicePasscodePresence
    var vaultFile: VaultFilePresence
    var keyMaterial: KeyMaterialPresence

    /// What the readings mean together. The passcode comes first: without
    /// one, the other two are not looked at.
    ///
    /// The vault key exists in exactly one place: wrapped, in the
    /// Keychain, under a wrapping key that never leaves the Secure
    /// Enclave. So:
    ///
    /// - a vault file with no wrapped key, or with a wrapped key that has
    ///   lost its wrapping key, has no key anywhere any more;
    /// - a wrapped key without its wrapping key is dead even where there
    ///   is no vault file, and set-up cannot complete around it;
    /// - a wrapping key alone, with no vault file, is only an unfinished
    ///   set-up — nothing was ever sealed under a key that never existed.
    ///
    /// What these readings cannot show is a key that is present and
    /// *wrong*. Only an attempt to open the file can show that; see
    /// `VaultUnopenableReason.keyRejected`.
    var assessment: DeviceVaultAssessment {
        guard devicePasscode == .set else {
            return .noDevicePasscode
        }
        switch (vaultFile, keyMaterial) {
        case (.unknown, _), (_, .unknown):
            return .undetermined
        case (.absent, .none):
            return .firstRun
        case (.absent, .wrappingKeyOnly), (.absent, .complete), (.present, .complete):
            return .openable
        case (.absent, .wrappedKeyOnly),
             (.present, .none), (.present, .wrappingKeyOnly), (.present, .wrappedKeyOnly):
            return .unopenable(.keyMissing)
        }
    }
}

/// Which of the two top-level flows the app shows.
enum LaunchRoute: Equatable, Sendable {
    case onboarding
    /// The Lock screen, and behind it the code list.
    case vault

    /// - A device with nothing on it is onboarded, whatever the flag says:
    ///   a set flag there is one that came with a restore.
    /// - An unopenable vault goes to the Lock screen, which explains it
    ///   and offers the way out — also when the flag is not set, because
    ///   onboarding's app-lock step could never succeed against it.
    /// - Otherwise the flag decides, as it always did. That includes an
    ///   undetermined reading and a device with no passcode: nothing is
    ///   concluded from either, and both screens the flag can lead to say
    ///   what is needed.
    static func decide(assessment: DeviceVaultAssessment, onboardingComplete: Bool) -> LaunchRoute {
        switch assessment {
        case .firstRun:
            return .onboarding
        case .unopenable:
            return .vault
        case .openable, .undetermined, .noDevicePasscode:
            return onboardingComplete ? .vault : .onboarding
        }
    }
}

/// The "has this device been through onboarding" preference. Not a secret
/// and not a fact about the device: it is restored with the rest of the
/// app's preferences, which is why `LaunchRoute` does not rest on it alone.
enum OnboardingFlag {
    static let defaultsKey = "com.ferrumsec.authenticator.onboardingComplete"
}
