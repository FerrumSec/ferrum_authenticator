//
//  VaultKeyStoreEnrollmentChangeTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S4, FR-LK-4: covers `checkBiometryEnrollmentChanged()` via the
//  injected `BiometryEnrollmentState` seam — whether a given Simulator
//  instance actually has biometrics enrolled (and whether that enrollment
//  can be changed from a test) isn't something this suite controls, so the
//  seam exercises the real decision logic deterministically, the same
//  approach `VaultKeyStoreNoPasscodeTests` already uses for FR-LK-6.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultKeyStoreEnrollmentChangeTests: XCTestCase {

    private struct FakeBiometryEnrollmentState: BiometryEnrollmentState {
        let state: Data?
        func currentDomainState() -> Data? { state }
    }

    private struct AlwaysAvailable: DeviceAuthenticationAvailability {
        func canEvaluateDeviceOwnerAuthentication() -> (canEvaluate: Bool, error: NSError?) { (true, nil) }
    }

    private var suiteName: String!
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suiteName = "VaultKeyStoreEnrollmentChangeTests.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        super.tearDown()
    }

    func testFirstObservationRecordsABaselineAndIsNotItselfReportedAsAChange() {
        let store = VaultKeyStore(
            keyTagSuffix: "EnrollmentChangeTests.first",
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: Data([1, 2, 3])),
            defaults: defaults
        )

        XCTAssertFalse(store.checkBiometryEnrollmentChanged(), "recording a first-ever baseline is not a 'change'")
    }

    func testSameDomainStateOnTheNextCheckIsNotReportedAsChanged() {
        let state = FakeBiometryEnrollmentState(state: Data([1, 2, 3]))
        let store = VaultKeyStore(
            keyTagSuffix: "EnrollmentChangeTests.same",
            biometryEnrollmentState: state,
            defaults: defaults
        )

        _ = store.checkBiometryEnrollmentChanged() // records the baseline
        XCTAssertFalse(store.checkBiometryEnrollmentChanged())
    }

    func testADifferentDomainStateThanTheRecordedBaselineIsReportedAsChanged() {
        let keyTag = "EnrollmentChangeTests.changed"
        let before = VaultKeyStore(
            keyTagSuffix: keyTag,
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: Data([1, 2, 3])),
            defaults: defaults
        )
        _ = before.checkBiometryEnrollmentChanged() // records baseline [1, 2, 3]

        // A later check (e.g. the next app launch, after re-enrollment) —
        // modeled as a fresh instance sharing the same defaults namespace,
        // since the real baseline lives in `UserDefaults`, not in-memory.
        let after = VaultKeyStore(
            keyTagSuffix: keyTag,
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: Data([9, 9, 9])),
            defaults: defaults
        )

        XCTAssertTrue(after.checkBiometryEnrollmentChanged())
    }

    func testNoBiometricsEnrolledRightNowIsNeverReportedAsChanged() {
        // Nothing to compare -- the device might never have had biometrics
        // enrolled, or they were removed entirely; neither is "the
        // enrolled set changed."
        let store = VaultKeyStore(
            keyTagSuffix: "EnrollmentChangeTests.none",
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: nil),
            defaults: defaults
        )

        XCTAssertFalse(store.checkBiometryEnrollmentChanged())
    }

    func testUnlockVaultKeyThrowsBiometryEnrollmentChangedBeforeTouchingTheKeychain() async {
        let keyTag = "EnrollmentChangeTests.unlockGate"
        let before = VaultKeyStore(
            keyTagSuffix: keyTag,
            authenticationAvailability: AlwaysAvailable(),
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: Data([1, 2, 3])),
            defaults: defaults
        )
        _ = before.checkBiometryEnrollmentChanged() // records baseline

        let after = VaultKeyStore(
            keyTagSuffix: keyTag,
            authenticationAvailability: AlwaysAvailable(),
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: Data([9, 9, 9])),
            defaults: defaults
        )
        defer { after.deleteAllKeychainState() }

        do {
            _ = try await after.unlockVaultKey()
            XCTFail("expected biometryEnrollmentChanged to be thrown before any Secure Enclave access")
        } catch VaultKeyStoreError.biometryEnrollmentChanged {
            // expected
        } catch {
            XCTFail("expected VaultKeyStoreError.biometryEnrollmentChanged, got \(error)")
        }

        // Same discipline as FR-LK-6's gate: refusing must happen before
        // anything is written to the Keychain.
        XCTAssertNil(try? after.debugWrappingKeyAttributes())
    }

    func testAcknowledgingEnrollmentChangeSkipsTheGateAndProceeds() async {
        // The acknowledged retry must reach the real Secure Enclave flow
        // (which then fails for an unrelated, expected reason on the
        // Simulator host -- see `VaultKeyStoreSecureEnclaveTests`'s own
        // note on `.privateKeyUsage` not being supported there) rather
        // than being rejected by this gate a second time.
        let keyTag = "EnrollmentChangeTests.acknowledged"
        let before = VaultKeyStore(
            keyTagSuffix: keyTag,
            authenticationAvailability: AlwaysAvailable(),
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: Data([1, 2, 3])),
            defaults: defaults
        )
        _ = before.checkBiometryEnrollmentChanged()

        let after = VaultKeyStore(
            keyTagSuffix: keyTag,
            authenticationAvailability: AlwaysAvailable(),
            biometryEnrollmentState: FakeBiometryEnrollmentState(state: Data([9, 9, 9])),
            defaults: defaults
        )
        defer { after.deleteAllKeychainState() }

        do {
            _ = try await after.unlockVaultKey(acknowledgingEnrollmentChange: true)
        } catch VaultKeyStoreError.biometryEnrollmentChanged {
            XCTFail("acknowledgingEnrollmentChange: true must skip this specific gate")
        } catch {
            // Any other error (e.g. Secure Enclave unsupported on this
            // host) is acceptable here -- this test only asserts the gate
            // itself was bypassed, not that the whole unlock succeeds on
            // every CI/Simulator host.
        }
    }
}
