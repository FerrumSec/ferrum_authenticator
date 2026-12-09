//
//  VaultKeyStoreSecureEnclaveTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S2: exercises VaultKeyStore's real Secure Enclave + Keychain
//  mechanics directly — generation, persistence, non-regeneration, and the
//  ECIES wrap step. None of these calls are mocked:
//  `ensureWrappingKeyExists()`, `wrapForStorage(_:using:)`, and
//  `generateRandomVaultKeyBytes()` are the same `internal` methods
//  `unlockVaultKey()` itself calls, hitting real `SecKeyCreateRandomKey`/
//  `SecItemCopyMatching`/`SecKeyCreateEncryptedData` calls against the
//  Simulator's Keychain and Secure Enclave emulation.
//
//  CONFIRMED SIMULATOR LIMITATION (diagnosed while writing this suite, not
//  assumed): on this machine's Simulator runtime (Xcode 26.6 / iOS 26.5
//  Simulator), `SecKeyCreateRandomKey` for an `kSecAttrTokenIDSecureEnclave`
//  key succeeds with no `kSecAttrAccessControl` at all, but fails for *any*
//  access-control-gated variant — not only `.biometryCurrentSet` — with:
//
//      Error Domain=NSOSStatusErrorDomain Code=-25293 "Failed to generate
//      keypair" ... NSUnderlyingError=... Error Domain=com.apple.
//      LocalAuthentication Code=-1020 "This call is not supported on iOS
//      Simulator."
//
//  This was verified directly (and is not FR-LK-6's gate misfiring):
//  `LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error:)`
//  reports `true` on this Simulator instance, and a bare
//  `SecKeyCreateRandomKey` call with the exact same key type/size/token but
//  *no* `kSecAttrAccessControl` succeeds — isolating the failure to
//  "Secure Enclave key generation combined with any SecAccessControl",
//  specifically the LocalAuthentication-backed step that call requires,
//  which this Simulator runtime does not implement. `VaultKeyStore`'s
//  production access control is kept exactly as `ios-platform-security`
//  specifies regardless (`.privateKeyUsage, .biometryCurrentSet, .or,
//  .devicePasscode`) — this is a Simulator-only gap, not a reason to weaken
//  the real requirement, and it is expected to work on a physical device.
//
//  The three tests below that need an access-control-gated Secure Enclave
//  key wrap their Secure-Enclave-dependent assertions in `XCTExpectFailure`
//  with this exact reason, so the suite reports accurately on this
//  Simulator (rather than a false red) while still running the real
//  production code path and failing loudly — via `XCTExpectFailure`'s own
//  "unexpectedly passed" report — the moment a Simulator/Xcode update fixes
//  this.
//

import XCTest
import Security
@testable import FerrumAuthenticator

final class VaultKeyStoreSecureEnclaveTests: XCTestCase {

    private static let simulatorAccessControlLimitationReason = """
        Secure Enclave key generation combined with any SecAccessControl \
        (not only .biometryCurrentSet) fails on this Simulator runtime with \
        LAError -1020 "This call is not supported on iOS Simulator" — \
        confirmed by comparing against an access-control-free SE key, which \
        succeeds. Expected to pass on a physical device.
        """

    /// Isolates this suite's Keychain items from the app's real ones and
    /// from the other test file's, so re-running tests never trips over
    /// stale state from a previous run or another suite.
    private let testTag = "VaultKeyStoreTests.secureEnclave"

    override func tearDown() {
        VaultKeyStore(keyTagSuffix: testTag).deleteAllKeychainState()
        super.tearDown()
    }

    func testWrappingKeyIsActuallySecureEnclaveBacked() throws {
        let store = VaultKeyStore(keyTagSuffix: testTag)
        defer { store.deleteAllKeychainState() }

        try XCTExpectFailure(Self.simulatorAccessControlLimitationReason) {
            let (_, wasFreshlyGenerated) = try store.ensureWrappingKeyExists()
            XCTAssertTrue(wasFreshlyGenerated, "first call on clean Keychain state must generate a new key")

            guard let attributes = try store.debugWrappingKeyAttributes() else {
                XCTFail("expected to be able to read back the key's own attributes")
                return
            }

            // The documented, standard way to confirm a key is actually
            // backed by the Secure Enclave token rather than a plain
            // software key: see `ios-platform-security`'s recipe
            // (`kSecAttrTokenID: kSecAttrTokenIDSecureEnclave`) and Apple's
            // own Secure Enclave sample code, which checks this same
            // attribute back out.
            let tokenID = attributes[kSecAttrTokenID as String] as? String
            XCTAssertEqual(
                tokenID,
                kSecAttrTokenIDSecureEnclave as String,
                "wrapping key must report the Secure Enclave token, not a software fallback"
            )
        }
    }

    func testSecondCallOnANewStoreInstanceReusesTheExistingKeyRatherThanRegenerating() throws {
        let firstStore = VaultKeyStore(keyTagSuffix: testTag)
        defer { firstStore.deleteAllKeychainState() }

        try XCTExpectFailure(Self.simulatorAccessControlLimitationReason) {
            let (firstKey, firstWasFresh) = try firstStore.ensureWrappingKeyExists()
            XCTAssertTrue(firstWasFresh)

            // A brand-new `VaultKeyStore` instance holds no in-memory state
            // at all — the closest a unit test can get to "a new app
            // session" without relaunching the test host app. Its own
            // `ensureWrappingKeyExists()` must find the key already in the
            // Keychain rather than generating a second one, which would
            // make anything the first key had already wrapped unrecoverable.
            let secondStore = VaultKeyStore(keyTagSuffix: testTag)
            let (secondKey, secondWasFresh) = try secondStore.ensureWrappingKeyExists()
            XCTAssertFalse(secondWasFresh, "an existing wrapping key must never be regenerated")

            var firstError: Unmanaged<CFError>?
            var secondError: Unmanaged<CFError>?
            guard
                let firstPublic = SecKeyCopyPublicKey(firstKey),
                let secondPublic = SecKeyCopyPublicKey(secondKey),
                let firstBytes = SecKeyCopyExternalRepresentation(firstPublic, &firstError) as Data?,
                let secondBytes = SecKeyCopyExternalRepresentation(secondPublic, &secondError) as Data?
            else {
                XCTFail("expected both keys to export a public-key representation")
                return
            }

            XCTAssertEqual(
                firstBytes, secondBytes,
                "retrieving the wrapping key a second time must return the identical key"
            )
        }
    }

    func testWrappingThirtyTwoRandomBytesProducesRealCiphertextDistinctFromThePlaintext() throws {
        let store = VaultKeyStore(keyTagSuffix: testTag)
        defer { store.deleteAllKeychainState() }

        try XCTExpectFailure(Self.simulatorAccessControlLimitationReason) {
            let (key, _) = try store.ensureWrappingKeyExists()
            let plaintext = try VaultKeyStore.generateRandomVaultKeyBytes()
            XCTAssertEqual(plaintext.count, 32, "the vault key is 256 bits")

            let wrapped = try store.wrapForStorage(plaintext, using: key)

            // A real ECIES seal: ciphertext is always larger than the
            // 32-byte plaintext (ephemeral public key plus AES-GCM tag
            // overhead) and never equal to the plaintext bytes it sealed.
            XCTAssertGreaterThan(wrapped.count, plaintext.count)
            XCTAssertNotEqual(wrapped, Data(plaintext))
        }
    }

    func testTwoSuccessiveGeneratedVaultKeysAreNotIdentical() throws {
        // Confirms generateRandomVaultKeyBytes() actually draws from the OS
        // CSPRNG each call rather than returning fixed/zeroed bytes. Does
        // not touch the Secure Enclave, so it is unaffected by the
        // Simulator limitation documented above and runs for real,
        // unconditionally.
        let first = try VaultKeyStore.generateRandomVaultKeyBytes()
        let second = try VaultKeyStore.generateRandomVaultKeyBytes()
        XCTAssertEqual(first.count, 32)
        XCTAssertEqual(second.count, 32)
        XCTAssertNotEqual(first, second)
    }
}
