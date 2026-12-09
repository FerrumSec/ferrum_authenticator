//
//  VaultKeyStoreNoPasscodeTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S2: covers FR-LK-6 ("no passcode set" must refuse to generate or
//  release a key, with a distinct, checkable error — never a silent
//  failure) via an injected `DeviceAuthenticationAvailability` seam.
//
//  Why a seam instead of the real `LAContext`: whether a given Simulator
//  instance reports `.passcodeNotSet` depends on whatever passcode/Face ID
//  state happens to be configured on it — this test suite doesn't control
//  that and shouldn't depend on it for a deterministic result. The seam
//  exercises VaultKeyStore's actual decision logic (the
//  `assertDeviceAuthenticationAvailable` gate that runs before any
//  Keychain/Secure Enclave call) for both outcomes, independent of host
//  configuration. This is the injectable-seam approach the task explicitly
//  allows when the real device-level condition can't be relied on to
//  trigger deterministically.
//

import XCTest
import LocalAuthentication
@testable import FerrumAuthenticator

final class VaultKeyStoreNoPasscodeTests: XCTestCase {

    private struct StubAuthenticationAvailability: DeviceAuthenticationAvailability {
        let canEvaluate: Bool
        let errorCode: Int?

        func canEvaluateDeviceOwnerAuthentication() -> (canEvaluate: Bool, error: NSError?) {
            guard !canEvaluate else { return (true, nil) }
            let code = errorCode ?? LAError.passcodeNotSet.rawValue
            return (false, NSError(domain: LAError.errorDomain, code: code))
        }
    }

    func testUnlockRefusesWithPasscodeNotSetWhenNoDeviceAuthenticationIsConfigured() async {
        let store = VaultKeyStore(
            keyTagSuffix: "VaultKeyStoreTests.noPasscode",
            authenticationAvailability: StubAuthenticationAvailability(canEvaluate: false, errorCode: nil)
        )
        defer { store.deleteAllKeychainState() }

        do {
            _ = try await store.unlockVaultKey()
            XCTFail("expected unlockVaultKey() to throw when no device authentication is configured")
        } catch VaultKeyStoreError.passcodeNotSet {
            // Expected: a distinct, checkable error case, not a silent
            // no-op or a degraded fallback.
        } catch {
            XCTFail("expected VaultKeyStoreError.passcodeNotSet, got \(error)")
        }

        // The refusal must happen *before* anything is written to the
        // Keychain — storing nothing at all is the point of FR-LK-6, not
        // just returning the right error after the Secure Enclave key was
        // already created.
        XCTAssertNil(
            try? store.debugWrappingKeyAttributes(),
            "no wrapping key should have been created when the gate refuses"
        )
    }

    func testGateAllowsThroughWhenDeviceAuthenticationIsConfigured() {
        let availability = StubAuthenticationAvailability(canEvaluate: true, errorCode: nil)
        // Exercises exactly the same static gate unlockVaultKey() calls
        // first, without going on to the real (interactive) Secure Enclave
        // unlock — proves the "allowed" branch on its own, deterministically.
        XCTAssertNoThrow(try VaultKeyStore.assertDeviceAuthenticationAvailable(using: availability))
    }

    func testGateRejectsEveryUnavailableReasonNotJustThePasscodeNotSetCode() {
        // FR-LK-6's intent is "nothing to authenticate against at all", not
        // only the exact `.passcodeNotSet` LAError code — a device that
        // can't evaluate device-owner authentication for any reason (e.g.
        // no biometrics enrolled either) must still be refused uniformly.
        let availability = StubAuthenticationAvailability(
            canEvaluate: false,
            errorCode: LAError.biometryNotAvailable.rawValue
        )
        XCTAssertThrowsError(try VaultKeyStore.assertDeviceAuthenticationAvailable(using: availability)) { error in
            XCTAssertEqual(error as? VaultKeyStoreError, .passcodeNotSet)
        }
    }
}
