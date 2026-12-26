//
//  UnlockMethodTests.swift
//  FerrumAuthenticatorTests
//
//  The Lock screen and Settings name what the iPhone will ask for, not
//  Face ID on every device.
//

import LocalAuthentication
import UIKit
import XCTest
@testable import FerrumAuthenticator

final class UnlockMethodTests: XCTestCase {

    func testUsableBiometryIsNamed() {
        XCTAssertEqual(UnlockMethod(biometryIsUsable: true, type: .faceID), .faceID)
        XCTAssertEqual(UnlockMethod(biometryIsUsable: true, type: .touchID), .touchID)
    }

    func testASensorThatWouldNotBeAskedIsNotNamed() {
        // Nothing enrolled, refused in Settings, or locked out: the device
        // still reports the type of its sensor.
        XCTAssertEqual(UnlockMethod(biometryIsUsable: false, type: .faceID), .passcode)
        XCTAssertEqual(UnlockMethod(biometryIsUsable: false, type: .touchID), .passcode)
        XCTAssertEqual(UnlockMethod(biometryIsUsable: false, type: .none), .passcode)
    }

    func testABiometryThisAppHasNoNameForIsCalledThePasscode() {
        XCTAssertEqual(UnlockMethod(biometryIsUsable: true, type: .none), .passcode)
        XCTAssertEqual(UnlockMethod(biometryIsUsable: true, type: .opticID), .passcode)
    }

    func testTheButtonSaysWhatWillBeAskedFor() {
        XCTAssertEqual(UnlockMethod.faceID.unlockTitle, "Unlock with Face ID")
        XCTAssertEqual(UnlockMethod.touchID.unlockTitle, "Unlock with Touch ID")
        XCTAssertEqual(UnlockMethod.passcode.unlockTitle, "Unlock with passcode")
    }

    func testTheLockScreenOffersThePasscodeAsASecondWayInUnlessItIsTheFirst() {
        let face = UnlockControls(device: .faceID, enrollmentChanged: false)
        XCTAssertEqual(face.title, "Unlock with Face ID")
        XCTAssertEqual(face.secondTitle, "Use device passcode")
        XCTAssertEqual(UnlockControls(device: .touchID, enrollmentChanged: false).secondTitle, "Use device passcode")
        let passcode = UnlockControls(device: .passcode, enrollmentChanged: false)
        XCTAssertEqual(passcode.title, "Unlock with passcode")
        XCTAssertNil(passcode.secondTitle)
    }

    func testAfterAChangedEnrolmentOnlyThePasscodeIsNamed() {
        for device in [UnlockMethod.faceID, .touchID, .passcode] {
            let controls = UnlockControls(device: device, enrollmentChanged: true)
            XCTAssertEqual(controls.method, .passcode)
            XCTAssertEqual(controls.title, "Continue with device passcode")
            XCTAssertNil(controls.secondTitle)
        }
    }

    func testSettingsNamesTheSameThing() {
        XCTAssertEqual(UnlockMethod.faceID.name, "Face ID")
        XCTAssertEqual(UnlockMethod.touchID.name, "Touch ID")
        XCTAssertEqual(UnlockMethod.passcode.name, "Passcode")
    }

    func testTheSymbolsExist() {
        XCTAssertNil(UnlockMethod.faceID.systemImage, "the design's own drawing")
        for method in [UnlockMethod.touchID, .passcode] {
            let name = method.systemImage ?? ""
            XCTAssertNotNil(UIImage(systemName: name), name)
        }
    }

    func testNoPasscodeMessageNamesBothSettingsPages() {
        let message = VaultSessionError.devicePasscodeNotSet.message
        XCTAssertTrue(message.contains("Face ID & Passcode"), message)
        XCTAssertTrue(message.contains("Touch ID & Passcode"), message)
    }
}
