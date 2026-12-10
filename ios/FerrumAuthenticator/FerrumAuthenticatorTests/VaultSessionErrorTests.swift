//
//  VaultSessionErrorTests.swift
//  FerrumAuthenticatorTests
//
//  Regression test for an I2 gap a closing security review found in S5:
//  `VaultSessionError.from(_:)` had its own, separate mapping over
//  `FfiVaultError` that echoed the error's raw associated detail text
//  (via `errorDescription`/`String(describing:)`) verbatim into the
//  message `LockScreenView` renders on every app launch's `unlock()` -
//  the exact anti-pattern `VaultFileErrorMessage` was fixed to avoid for
//  Import/Export, just reachable through a second, unguarded path.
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

        let sessionError = VaultSessionError.from(error)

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
    }

    /// `VaultSessionError.from` must route every `FfiVaultError` through
    /// the same fixed-string mapper Import/Export use, not reinvent its
    /// own - this is the actual fix: both paths produce identical text.
    func testVaultFileErrorMessageMatchesTheSharedFixedStringMapperExactly() {
        let cases: [FfiVaultError] = [
            .WrongPassphrase,
            .Tampered,
            .UnsupportedFormat("some-foreign-format-tag"),
            .UnsupportedCipher("some-foreign-cipher-tag"),
            .Malformed("{\"unexpected\": true}"),
            .Io("raw io detail"),
            .CodeGeneration("raw codegen detail"),
        ]

        for error in cases {
            guard case .vaultFileError(let message) = VaultSessionError.from(error) else {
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
    /// string that never interpolates that text - same assertion
    /// `VaultFileErrorMessage`'s own fix made, re-checked from the
    /// `VaultSession` entry point this time.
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
            guard case .vaultFileError(let message) = VaultSessionError.from(error) else {
                XCTFail("expected .vaultFileError for \(error)")
                continue
            }
            XCTAssertFalse(
                message.contains(attackerDetail),
                "\(error) must not interpolate its associated detail into the rendered message"
            )
        }
    }
}
