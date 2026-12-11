//
//  VaultSessionErrorTests.swift
//  FerrumAuthenticatorTests
//
//  What the Lock screen says after a failed unlock is decided in
//  `VaultSessionError.forUnlockFailure`, and nothing in it may come from
//  the error itself (I2).
//
//  History: this file began as the regression test for an I2 gap a
//  closing security review found in S5 — `VaultSessionError.from(_:)` had
//  its own mapping over `FfiVaultError` that echoed the error's raw detail
//  into the message `LockScreenView` renders. That was fixed by routing it
//  through `VaultFileErrorMessage`. On 2026-12-11 `from(_:)` itself went:
//  its last two branches still built a message out of
//  `String(describing:)` and `localizedDescription` for anything that was
//  not a core error. What every other screen says is now
//  `VaultFailureMessage`'s business (`VaultFailureMessageTests`); the
//  unlock path, which never used `from(_:)`, is what is left to pin here.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultSessionErrorTests: XCTestCase {

    /// A corrupted on-device vault file throwing `Malformed` with a raw
    /// parser-detail string that could itself echo a fragment of the
    /// file's own JSON content - this must never reach the rendered
    /// message verbatim.
    func testVaultFileErrorNeverLeaksTheRawFfiDetailIntoItsMessage() {
        let secretLookingDetail = "unexpected value at key \"secret\": \"JBSWY3DPEHPK3PXP\""
        let error = FfiVaultError.Malformed(secretLookingDetail)

        let sessionError = VaultSessionError.forUnlockFailure(error, keyOrigin: .unwrappedExisting)

        guard case .vaultFileError(let message) = sessionError else {
            return XCTFail("FfiVaultError must map to .vaultFileError, not a generic case")
        }
        XCTAssertFalse(
            message.contains(secretLookingDetail),
            "the raw FfiVaultError detail must never appear in the rendered message"
        )
        XCTAssertFalse(
            message.contains("JBSWY3DPEHPK3PXP"),
            "a secret-looking fragment from the detail must never survive into the message"
        )
        XCTAssertEqual(sessionError.message, message, "and what the Lock screen shows is exactly that sentence")
    }

    /// The unlock path routes every `FfiVaultError` through the same
    /// fixed-string mapper Import/Export use, not a mapping of its own.
    func testVaultFileErrorMessageMatchesTheSharedFixedStringMapperExactly() {
        let cases: [FfiVaultError] = [
            .WrongPassphrase,
            .UnsupportedFormat("some-foreign-format-tag"),
            .UnsupportedCipher("some-foreign-cipher-tag"),
            .Malformed("{\"unexpected\": true}"),
            .Io("raw io detail"),
            .CodeGeneration("raw codegen detail"),
        ]

        for error in cases {
            guard case .vaultFileError(let message) = VaultSessionError.forUnlockFailure(error, keyOrigin: nil) else {
                XCTFail("expected .vaultFileError for \(error)")
                continue
            }
            XCTAssertEqual(
                message,
                VaultFileErrorMessage.message(for: error),
                "VaultSession's mapping must match VaultFileErrorMessage's exactly for \(error)"
            )
        }
    }

    /// Every case with associated file-derived text must produce a fixed
    /// string that never interpolates that text.
    func testEveryDetailBearingCaseIsRenderedAsAFixedStringNotAnInterpolation() {
        let attackerDetail = "ATTACKER_CONTROLLED_MARKER"
        let detailBearingCases: [FfiVaultError] = [
            .UnsupportedFormat(attackerDetail),
            .UnsupportedCipher(attackerDetail),
            .Malformed(attackerDetail),
            .Kdf(attackerDetail),
            .Io(attackerDetail),
            .CodeGeneration(attackerDetail),
            .MigrationMalformed(attackerDetail),
            .MigrationWrongScheme(attackerDetail),
        ]

        for error in detailBearingCases {
            let mapped = VaultSessionError.forUnlockFailure(error, keyOrigin: .unwrappedExisting)
            XCTAssertFalse(
                mapped.message.contains(attackerDetail),
                "\(error) must not interpolate its associated detail into the rendered message"
            )
        }
    }

    /// Nothing an unlock can fail with is shown in the error's own words:
    /// not a key store status, not an error with a description of its own.
    func testNoUnlockFailureIsShownInTheErrorsOwnWords() {
        let raw = NSError(domain: "RAW_DOMAIN", code: 4242, userInfo: [NSLocalizedDescriptionKey: "RAW_ERROR_TEXT"])
        let failures: [Error] = [
            raw,
            VaultKeyStoreError.keychainFailed(-25308),
            VaultKeyStoreError.unwrapRefused(-25293),
            VaultKeyStoreError.cryptoOperationFailed(-50),
            VaultKeyStoreError.unexpectedKeyLength(31),
            VaultPathsError.applicationSupportDirectoryUnavailable,
            FfiVaultError.Io("RAW_ERROR_TEXT"),
        ]
        for failure in failures {
            let message = VaultSessionError.forUnlockFailure(failure, keyOrigin: nil).message
            for fragment in ["RAW_", "4242", "25308", "25293", "-50", "31", "keychainFailed", "unwrapRefused", "Error"] {
                XCTAssertFalse(message.contains(fragment), "\(failure): \(message)")
            }
        }
    }

    /// The core's `Locked` at unlock — the handle was locked as it was
    /// opened, which nothing in the shell does — is not "couldn't open
    /// your vault". It is `.notUnlocked`, which `unlock()` reports as
    /// nothing (`VaultSessionCoreLockTests`).
    func testLockedIsNeverCouldNotOpenYourVault() {
        for origin in [ReleasedVaultKey.Origin?.none, .unwrappedExisting, .newlyGenerated] {
            XCTAssertEqual(VaultSessionError.forUnlockFailure(FfiVaultError.Locked, keyOrigin: origin), .notUnlocked)
        }
    }
}
