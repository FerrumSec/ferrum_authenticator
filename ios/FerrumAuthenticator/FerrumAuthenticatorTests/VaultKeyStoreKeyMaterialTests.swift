//
//  VaultKeyStoreKeyMaterialTests.swift
//  FerrumAuthenticatorTests
//
//  The Keychain half of "a vault that can no longer be opened needs a way
//  out", against the real Keychain of whatever the tests run on (isolated
//  by key tag, as in `VaultKeyStoreSecureEnclaveTests`):
//
//  - `keyMaterialPresence()` reports each of the four states truthfully
//    and creates nothing while doing so;
//  - a wrapped vault key without its wrapping key is refused on *every*
//    unlock, and no wrapping key is created beside it — the old behaviour
//    reported it once and then looked like a failed authentication for
//    ever;
//  - `removeKeyMaterial()` removes both items and can be repeated;
//  - clearing the biometric baseline really forgets it.
//
//  As everywhere in this suite, the Simulator stands in for the Keychain
//  but not for the Secure Enclave: these tests show the bookkeeping, not
//  the hardware backing.
//

import XCTest
import Security
@testable import FerrumAuthenticator

final class VaultKeyStoreKeyMaterialTests: XCTestCase {

    private struct AlwaysAvailable: DeviceAuthenticationAvailability {
        func canEvaluateDeviceOwnerAuthentication() -> (canEvaluate: Bool, error: NSError?) { (true, nil) }
    }

    private struct FixedBiometryEnrollmentState: BiometryEnrollmentState {
        let state: Data?
        func currentDomainState() -> Data? { state }
    }

    private var tag: String!
    private var suiteName: String!
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        tag = "VaultKeyStoreKeyMaterialTests.\(UUID().uuidString)"
        suiteName = tag
        defaults = UserDefaults(suiteName: suiteName)
    }

    override func tearDown() {
        makeStore().deleteAllKeychainState()
        defaults.removePersistentDomain(forName: suiteName)
        super.tearDown()
    }

    private func makeStore(biometry: Data? = nil) -> VaultKeyStore {
        VaultKeyStore(
            keyTagSuffix: tag,
            authenticationAvailability: AlwaysAvailable(),
            biometryEnrollmentState: FixedBiometryEnrollmentState(state: biometry),
            defaults: defaults
        )
    }

    // MARK: Presence

    func testNothingInTheKeychainIsReportedAsNoneAndLookingCreatesNothing() throws {
        let store = makeStore()

        XCTAssertEqual(store.keyMaterialPresence(), .none)
        XCTAssertEqual(store.keyMaterialPresence(), .none)
        XCTAssertNil(try store.debugWrappingKeyAttributes(), "reading presence must never create the wrapping key")
    }

    func testAWrappingKeyWithNothingWrappedUnderItIsReportedAsWrappingKeyOnly() throws {
        let store = makeStore()
        _ = try store.ensureWrappingKeyExists()

        XCTAssertEqual(store.keyMaterialPresence(), .wrappingKeyOnly)
    }

    func testBothItemsAreReportedAsComplete() throws {
        let store = makeStore()
        let (wrappingKey, _) = try store.ensureWrappingKeyExists()
        let wrapped = try store.wrapForStorage(try VaultKeyStore.generateRandomVaultKeyBytes(), using: wrappingKey)
        try store.debugStoreWrappedVaultKey(wrapped)

        XCTAssertEqual(store.keyMaterialPresence(), .complete)
        // And a brand-new instance, with no memory of its own, agrees.
        XCTAssertEqual(makeStore().keyMaterialPresence(), .complete)
    }

    func testAWrappedKeyWhoseWrappingKeyIsGoneIsReportedAsWrappedKeyOnly() throws {
        let store = makeStore()
        try store.debugStoreWrappedVaultKey(Data(repeating: 0xAB, count: 97))

        XCTAssertEqual(store.keyMaterialPresence(), .wrappedKeyOnly)
    }

    // MARK: Where a released key came from

    func testTheFirstEverUnlockGeneratesTheKeyAndSaysSo() async throws {
        // No prompt on this path: with nothing to unwrap, the first unlock
        // creates the wrapping key, generates the vault key and stores it
        // wrapped. `VaultSession` relies on being told that this is what
        // happened: a newly generated key that the core then refuses for
        // an existing vault file means that file's own key was missing.
        let store = makeStore()

        let released = try await store.unlockVaultKey()

        XCTAssertEqual(released.origin, .newlyGenerated)
        XCTAssertEqual(released.key.count, 32)
        XCTAssertFalse(released.key.allSatisfy { $0 == 0 }, "a real key, not a zeroed buffer")
        XCTAssertEqual(store.keyMaterialPresence(), .complete)

        // The key store keeps no copy of its own any more; what it handed
        // out is the only one in the shell, and it can be overwritten.
        released.wipe()

        XCTAssertTrue(released.bytes.isWiped)
        XCTAssertEqual(released.key, Data(count: 32))
        XCTAssertEqual(store.keyMaterialPresence(), .complete, "wiping the released copy removes nothing from the Keychain")
    }

    // MARK: The inconsistent state is refused every time, and nothing is created

    func testUnlockRefusesAWrappedKeyWithoutItsWrappingKeyEveryTimeAndCreatesNoWrappingKey() async throws {
        let store = makeStore()
        try store.debugStoreWrappedVaultKey(Data(repeating: 0xAB, count: 97))

        for attempt in 1...3 {
            do {
                _ = try await store.unlockVaultKey()
                XCTFail("attempt \(attempt): expected inconsistentKeyState")
            } catch VaultKeyStoreError.inconsistentKeyState {
                // expected — on the first attempt and on every later one
            } catch {
                XCTFail("attempt \(attempt): expected inconsistentKeyState, got \(error)")
            }
            XCTAssertNil(
                try store.debugWrappingKeyAttributes(),
                "attempt \(attempt): a wrapping key must never be created beside a blob it cannot unwrap"
            )
            XCTAssertEqual(store.keyMaterialPresence(), .wrappedKeyOnly, "attempt \(attempt)")
        }
    }

    // MARK: Removal

    func testRemoveKeyMaterialRemovesBothItems() throws {
        let store = makeStore()
        let (wrappingKey, _) = try store.ensureWrappingKeyExists()
        let wrapped = try store.wrapForStorage(try VaultKeyStore.generateRandomVaultKeyBytes(), using: wrappingKey)
        try store.debugStoreWrappedVaultKey(wrapped)
        XCTAssertEqual(store.keyMaterialPresence(), .complete)

        try store.removeKeyMaterial()

        XCTAssertEqual(store.keyMaterialPresence(), .none)
        XCTAssertNil(try store.debugWrappingKeyAttributes())
    }

    func testRemoveKeyMaterialRemovesAnOrphanedWrappedKey() throws {
        let store = makeStore()
        try store.debugStoreWrappedVaultKey(Data(repeating: 0xAB, count: 97))

        try store.removeKeyMaterial()

        XCTAssertEqual(store.keyMaterialPresence(), .none)
    }

    func testRemoveKeyMaterialWithNothingToRemoveIsNotAnError() {
        let store = makeStore()

        XCTAssertNoThrow(try store.removeKeyMaterial())
        XCTAssertNoThrow(try store.removeKeyMaterial())
    }

    func testAfterRemovalTheNextSetUpStartsFromNothing() throws {
        // What the erase relies on: once removed, a later first-run set-up
        // generates a wrapping key of its own rather than finding the old
        // one.
        let store = makeStore()
        let (first, _) = try store.ensureWrappingKeyExists()
        let firstPublic = try XCTUnwrap(SecKeyCopyExternalRepresentation(try XCTUnwrap(SecKeyCopyPublicKey(first)), nil) as Data?)

        try store.removeKeyMaterial()
        let (second, wasFresh) = try store.ensureWrappingKeyExists()
        let secondPublic = try XCTUnwrap(SecKeyCopyExternalRepresentation(try XCTUnwrap(SecKeyCopyPublicKey(second)), nil) as Data?)

        XCTAssertTrue(wasFresh)
        XCTAssertNotEqual(firstPublic, secondPublic)
    }

    // MARK: The biometric baseline

    func testClearingTheBaselineForgetsAnotherPhonesEnrolment() {
        // The restore case: the baseline recorded on the old phone arrives
        // with the preferences, and the new phone's enrolment differs.
        _ = makeStore(biometry: Data([1, 2, 3])).checkBiometryEnrollmentChanged()
        let onTheNewPhone = makeStore(biometry: Data([9, 9, 9]))
        XCTAssertTrue(onTheNewPhone.checkBiometryEnrollmentChanged(), "the stale baseline reads as a changed enrolment")

        onTheNewPhone.clearBiometryEnrollmentBaseline()

        XCTAssertFalse(onTheNewPhone.checkBiometryEnrollmentChanged(), "with it cleared, this is a first observation")
        XCTAssertFalse(onTheNewPhone.checkBiometryEnrollmentChanged())
    }

    func testClearingTheBaselineDoesNotHideALaterRealChange() {
        let store = makeStore(biometry: Data([1, 2, 3]))
        store.clearBiometryEnrollmentBaseline()
        XCTAssertFalse(store.checkBiometryEnrollmentChanged()) // records [1, 2, 3]

        XCTAssertTrue(makeStore(biometry: Data([4, 5, 6])).checkBiometryEnrollmentChanged())
    }
}
