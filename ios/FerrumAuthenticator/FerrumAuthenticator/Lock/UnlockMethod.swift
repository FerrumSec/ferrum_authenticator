//
//  UnlockMethod.swift
//  FerrumAuthenticator
//
//  What this iPhone will ask for when Ferrum unlocks: Face ID, Touch ID,
//  or the device passcode. The `s2` artboard draws Face ID, and until
//  2026-12-26 the Lock screen said so on every iPhone, including those
//  with Touch ID and those where no biometry is set up.
//
//  This is wording only. What actually releases the vault key is the
//  key's own access control (`VaultKeyStore`), whatever is shown here.
//

import LocalAuthentication

enum UnlockMethod: Equatable {
    case faceID
    case touchID
    case passcode

    /// - Parameter biometryIsUsable: whether biometry would be asked for
    ///   now. A device that has the sensor still reports its type when
    ///   nothing is enrolled, when the user has refused Ferrum the use of
    ///   it, and while it is locked out; the system then asks for the
    ///   passcode, and that is what is named.
    init(biometryIsUsable: Bool, type: LABiometryType) {
        switch type {
        case .faceID where biometryIsUsable: self = .faceID
        case .touchID where biometryIsUsable: self = .touchID
        default: self = .passcode
        }
    }

    /// Read from the device now. Puts nothing on the screen.
    static func current() -> UnlockMethod {
        let context = LAContext()
        // Asked first: `biometryType` is only filled in by this call.
        let usable = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return UnlockMethod(biometryIsUsable: usable, type: context.biometryType)
    }

    /// The Lock screen's main action, as a caption and for VoiceOver.
    var unlockTitle: String {
        switch self {
        case .faceID: return "Unlock with Face ID"
        case .touchID: return "Unlock with Touch ID"
        case .passcode: return "Unlock with passcode"
        }
    }

    /// Settings' "App lock" row.
    var name: String {
        switch self {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .passcode: return "Passcode"
        }
    }

    /// The system's own symbol where the design has no drawing of its own.
    var systemImage: String? {
        switch self {
        case .faceID: return nil
        case .touchID: return "touchid"
        case .passcode: return "lock.fill"
        }
    }
}

/// What the Lock screen's two buttons say. Both make the same attempt.
struct UnlockControls: Equatable {
    /// What the main button names and which symbol it carries.
    let method: UnlockMethod
    let title: String
    /// The second button, or `nil` where it would only repeat the first.
    let secondTitle: String?

    /// - Parameter enrollmentChanged: FR-LK-4's message is up. The device's
    ///   biometry works, but not for the vault key any more: the next
    ///   attempt can only be answered with the passcode.
    init(device: UnlockMethod, enrollmentChanged: Bool) {
        if enrollmentChanged {
            method = .passcode
            title = "Continue with device passcode"
            secondTitle = nil
        } else {
            method = device
            title = device.unlockTitle
            secondTitle = device == .passcode ? nil : "Use device passcode"
        }
    }
}
