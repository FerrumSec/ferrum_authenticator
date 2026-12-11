//
//  VaultEraser.swift
//  FerrumAuthenticator
//
//  The one way out of a vault that can no longer be opened on this device
//  (`DeviceVaultAssessment.unopenable`): remove it and everything that
//  belonged to it, so the app starts over at onboarding — from where Import
//  is reachable again.
//
//  The steps themselves are handed in as closures (the Keychain, the file
//  system and `UserDefaults` are `VaultSession`'s to supply), so the order,
//  the guard and the failure handling below are tested with fakes and a
//  temporary directory (`VaultEraserTests`).
//
//  What makes this safe to offer:
//
//  - It refuses unless the vault is provably unopenable *now*. The proof
//    is re-read from the device here, not taken from what a screen showed
//    a minute ago.
//  - It only ever removes things that can no longer be used: a vault file
//    whose key is gone or wrong, and that key material. It releases
//    nothing and shows nothing (I5, I8).
//  - It can be interrupted at any point and run again. The order — key
//    material, then the vault file, then the onboarding flag — is chosen
//    so that every state in between is either still "unopenable" (the
//    erase is offered again) or already "first run" (onboarding). No
//    state in between opens an empty vault as if nothing had happened.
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

    /// Whether erasing is justified for `reason`, given what the device
    /// shows right now.
    ///
    /// A missing key shows in the facts themselves. A rejected key does
    /// not — vault file and key material are both there — so for that
    /// reason the caller's own failed open is the proof, and the facts
    /// only have to be consistent with it: a vault file, and a complete
    /// key that was the one refused.
    static func mayErase(provenReason reason: VaultUnopenableReason, facts: DeviceVaultFacts) -> Bool {
        switch facts.assessment {
        case .unopenable:
            return true
        case .openable:
            return reason == .keyRejected && facts.vaultFile == .present && facts.keyMaterial == .complete
        case .firstRun, .undetermined:
            return false
        }
    }

    /// Erases the vault. Throws `Failure`, and only `Failure`.
    func erase(proven reason: VaultUnopenableReason) throws {
        let before = facts()
        // Already nothing left: an earlier erase was interrupted after
        // its last removal. Only the tidying-up below remains.
        if before.assessment != .firstRun {
            guard Self.mayErase(provenReason: reason, facts: before) else {
                throw Failure.notProvenUnopenable
            }
            do {
                try removeKeyMaterial()
            } catch {
                throw Failure.stepFailed(.keyMaterial)
            }
            clearBiometryBaseline()
            do {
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
