//
//  VaultKeyStoreSecureEnclaveTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S2: exercises VaultKeyStore's real key-store mechanics directly —
//  generation, persistence, non-regeneration, and the ECIES wrap step. None
//  of these calls are mocked: `ensureWrappingKeyExists()`,
//  `wrapForStorage(_:using:)`, and `generateRandomVaultKeyBytes()` are the
//  same `internal` methods `unlockVaultKey()` itself calls, hitting real
//  `SecKeyCreateRandomKey`/`SecItemCopyMatching`/`SecKeyCreateEncryptedData`
//  calls against the Keychain of whatever the tests run on.
//
//  WHAT THE SIMULATOR CAN AND CANNOT SHOW HERE. The Simulator has no Secure
//  Enclave, and key generation that asks for one together with an access
//  control fails there outright. `VaultKeyStore.generateWrappingKey`
//  therefore leaves the Secure Enclave token out of *Simulator builds only*
//  (`#if !targetEnvironment(simulator)`): a Simulator build gets an
//  ordinary Keychain key under the same access control, while a device
//  build — the only kind that can ship — always asks for the Secure
//  Enclave.
//
//  So on the Simulator these tests cover everything except the hardware
//  backing itself: the wrapping key is generated, persisted, found again
//  rather than regenerated, and really wraps. The one thing they cannot
//  show is that the key lives in the Secure Enclave (I5). That test reports
//  itself as *skipped* on the Simulator — not passed, not failed — and is a
//  physical-device check.
//

import XCTest
import Security
@testable import FerrumAuthenticator

final class VaultKeyStoreSecureEnclaveTests: XCTestCase {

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

        let (_, wasFreshlyGenerated) = try store.ensureWrappingKeyExists()
        XCTAssertTrue(wasFreshlyGenerated, "first call on clean Keychain state must generate a new key")

        let attributes = try XCTUnwrap(
            try store.debugWrappingKeyAttributes(),
            "expected to be able to read back the key's own attributes"
        )

        // The documented, standard way to confirm a key is actually backed
        // by the Secure Enclave token rather than a plain software key: see
        // `ios-platform-security`'s recipe (`kSecAttrTokenID:
        // kSecAttrTokenIDSecureEnclave`) and Apple's own Secure Enclave
        // sample code, which checks this same attribute back out.
        let tokenID = attributes[kSecAttrTokenID as String] as? String

        #if targetEnvironment(simulator)
        XCTAssertNil(tokenID, "a Simulator build does not ask for, and must not report, a Secure Enclave key")
        throw XCTSkip(
            "Secure Enclave backing (I5) cannot be shown on the Simulator, which has none — run on a physical device"
        )
        #else
        XCTAssertEqual(
            tokenID,
            kSecAttrTokenIDSecureEnclave as String,
            "wrapping key must report the Secure Enclave token, not a software fallback"
        )
        #endif
    }

    func testSecondCallOnANewStoreInstanceReusesTheExistingKeyRatherThanRegenerating() throws {
        let firstStore = VaultKeyStore(keyTagSuffix: testTag)
        defer { firstStore.deleteAllKeychainState() }

        let (firstKey, firstWasFresh) = try firstStore.ensureWrappingKeyExists()
        XCTAssertTrue(firstWasFresh)

        // A brand-new `VaultKeyStore` instance holds no in-memory state at
        // all — the closest a unit test can get to "a new app session"
        // without relaunching the test host app. Its own
        // `ensureWrappingKeyExists()` must find the key already in the
        // Keychain rather than generating a second one, which would make
        // anything the first key had already wrapped unrecoverable.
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

    func testWrappingThirtyTwoRandomBytesProducesRealCiphertextDistinctFromThePlaintext() throws {
        let store = VaultKeyStore(keyTagSuffix: testTag)
        defer { store.deleteAllKeychainState() }

        let (key, _) = try store.ensureWrappingKeyExists()
        let plaintext = try VaultKeyStore.generateRandomVaultKeyBytes()
        XCTAssertEqual(plaintext.count, 32, "the vault key is 256 bits")

        let wrapped = try store.wrapForStorage(plaintext, using: key)

        // A real ECIES seal: ciphertext is always larger than the 32-byte
        // plaintext (ephemeral public key plus AES-GCM tag overhead) and
        // never equal to the plaintext bytes it sealed.
        XCTAssertGreaterThan(wrapped.count, plaintext.count)
        XCTAssertNotEqual(wrapped, Data(plaintext))
    }

    func testTwoSuccessiveGeneratedVaultKeysAreNotIdentical() throws {
        // Confirms generateRandomVaultKeyBytes() actually draws from the OS
        // CSPRNG each call rather than returning fixed/zeroed bytes. Does
        // not touch the key store at all.
        let first = try VaultKeyStore.generateRandomVaultKeyBytes()
        let second = try VaultKeyStore.generateRandomVaultKeyBytes()
        XCTAssertEqual(first.count, 32)
        XCTAssertEqual(second.count, 32)
        XCTAssertNotEqual(first, second)
    }
}
