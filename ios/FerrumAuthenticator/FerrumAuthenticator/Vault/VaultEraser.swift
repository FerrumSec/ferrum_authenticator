//
//  VaultEraser.swift
//  FerrumAuthenticator
//
//  The only code in the shell that removes the vault file or its key
//  material. Two ways in, each with a guard of its own that is re-read from
//  the device here — not taken from what a screen showed a minute ago:
//
//  - `erase(proven:)` — the way out of a vault that can no longer be
//    opened on this device (`DeviceVaultAssessment.unopenable`): remove it
//    and everything that belonged to it, so the app starts over at
//    onboarding, from where Import is reachable again.
//  - `startOver()` — the way out when unlocking keeps failing and there is
//    *no vault file at all*: the key material protects nothing, so removing
//    it loses nothing (security review, 2026-12-11; see `mayStartOver`).
//
//  The steps themselves are handed in as closures (the Keychain, the file
//  system and `UserDefaults` are `VaultSession`'s to supply), so the order,
//  the guards and the failure handling below are tested with fakes and a
//  temporary directory (`VaultEraserTests`).
//
//  What makes this safe to offer:
//
//  - Neither way removes anything while the device has no passcode. The
//    Keychain's answers are not to be trusted then (see
//    `DeviceVaultState.swift`), and what looks lost may come back when a
//    passcode is set.
//  - `erase(proven:)` refuses unless the vault is provably unopenable
//    *now*. `startOver()` refuses unless the vault file is *definitely*
//    absent now — present or unknown, and it removes nothing. So key
//    material beside a vault file that might still open is never touched.
//  - They only ever remove things that can no longer be of use: a vault
//    file whose key is gone or wrong, and key material that either cannot
//    open anything or has nothing to open. They release nothing and show
//    nothing (I5, I8).
//  - Either can be interrupted at any point and run again. The order — key
//    material, then the vault file, then the onboarding flag — is chosen
//    so that every state in between is either still one in which the way
//    out is offered, or already "first run" (onboarding). No state in
//    between opens an empty vault as if nothing had happened.
//
//  Nothing here runs by itself: both are reached only from an explicit,
//  confirmed tap on the Lock screen.
//

import Foundation

struct VaultEraser {
    enum Step: Equatable, Sendable {
        case keyMaterial
        case vaultFile
    }

    enum Failure: Error, Equatable {
        /// The device does not (or no longer does) show a vault that
        /// cannot be opened. Nothing was removed.
        case notProvenUnopenable
        /// The device does not show, for certain, that no vault file is
        /// stored on it. Nothing was removed.
        case notProvenEmpty
        /// A removal failed. What was removed before it stays removed;
        /// the erase can be run again.
        case stepFailed(Step)
        /// Every step reported success and something is still there.
        /// The onboarding flag was left alone.
        case somethingWasLeftBehind
    }

    /// A fresh reading of the device.
    var facts: () -> DeviceVaultFacts
    /// Removes the wrapped vault key and its wrapping key. "Already gone"
    /// is success.
    var removeKeyMaterial: () throws -> Void
    /// Forgets the recorded Face ID / Touch ID enrolment: it belonged to
    /// the key that is being removed.
    var clearBiometryBaseline: () -> Void
    /// Removes the vault file, and whatever the core left beside it under
    /// the same name. "Already gone" is success.
    var removeVaultFile: () throws -> Void
    var clearOnboardingFlag: () -> Void

    // MARK: A vault that can no longer be opened

    /// Whether erasing is justified for `reason`, given what the device
    /// shows right now.
    ///
    /// A missing key shows in the facts themselves. A rejected key does
    /// not — vault file and key material are both there — so for that
    /// reason the caller's own failed open is the proof, and the facts
    /// only have to be consistent with it: a vault file, and a complete
    /// key that was the one refused.
    ///
    /// Never while the device has no passcode: the assessment is
    /// `.noDevicePasscode` then, whatever else the facts say.
    static func mayErase(provenReason reason: VaultUnopenableReason, facts: DeviceVaultFacts) -> Bool {
        switch facts.assessment {
        case .unopenable:
            return true
        case .openable:
            return reason == .keyRejected && facts.vaultFile == .present && facts.keyMaterial == .complete
        case .firstRun, .undetermined, .noDevicePasscode:
            return false
        }
    }

    /// Erases the vault. Throws `Failure`, and only `Failure`.
    func erase(proven reason: VaultUnopenableReason) throws {
        try removeEverything(
            ifAllowedBy: { Self.mayErase(provenReason: reason, facts: $0) },
            otherwise: .notProvenUnopenable
        )
    }

    // MARK: Nothing stored, and unlocking keeps failing

    /// Whether starting over is justified, given what the device shows
    /// right now: it has a passcode, there is **definitely no vault file**
    /// ("no such file" — never "could not tell"), and there is key
    /// material to remove.
    ///
    /// With no vault file the vault key protects nothing on this device —
    /// an export is sealed under a key of its own — so removing the key
    /// material loses nothing, whatever the reason unlocking failed. That
    /// is the whole justification, and it is why this guard does not ask
    /// about the failure: the Lock screen only *offers* this after an
    /// unlock failed for a reason that is not the user cancelling or a
    /// biometric lockout, but it would be harmless at any time.
    ///
    /// A wrapped key without its wrapping key is not handled here: that is
    /// an unopenable vault (`mayErase`), offered and worded as such.
    static func mayStartOver(facts: DeviceVaultFacts) -> Bool {
        guard facts.devicePasscode == .set, facts.vaultFile == .absent else {
            return false
        }
        switch facts.keyMaterial {
        case .complete, .wrappingKeyOnly:
            return true
        case .none, .wrappedKeyOnly, .unknown:
            return false
        }
    }

    /// Removes the key material — and with no vault file there is nothing
    /// else — so the app starts over at onboarding. Throws `Failure`, and
    /// only `Failure`.
    func startOver() throws {
        try removeEverything(ifAllowedBy: Self.mayStartOver(facts:), otherwise: .notProvenEmpty)
    }

    // MARK: The removal itself

    private func removeEverything(
        ifAllowedBy isAllowed: (DeviceVaultFacts) -> Bool,
        otherwise refusal: Failure
    ) throws {
        let before = facts()
        // Already nothing left: an earlier run was interrupted after its
        // last removal. Only the tidying-up below remains.
        if before.assessment != .firstRun {
            guard isAllowed(before) else {
                throw refusal
            }
            do {
                try removeKeyMaterial()
            } catch {
                throw Failure.stepFailed(.keyMaterial)
            }
            clearBiometryBaseline()
            do {
                // For `startOver()` the vault file is absent by its guard;
                // this takes a temporary file an interrupted first save
                // may have left beside where it would be.
                try removeVaultFile()
            } catch {
                throw Failure.stepFailed(.vaultFile)
            }
            guard facts().assessment == .firstRun else {
                throw Failure.somethingWasLeftBehind
            }
        }
        clearBiometryBaseline()
        // Last, and only once nothing of the old vault is left: this is
        // what sends the app to onboarding.
        clearOnboardingFlag()
    }
}
