//
//  VaultFileErrorMessageTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6: proves every `FfiVaultError` case — including this sprint's
//  new CXF/Aegis/2FAS/Proton cases (FR-IM-4/FR-IM-5) — maps to its own
//  distinct, non-empty message, and that the three "this format is
//  protected" cases each name the specific app's own un-protect step
//  rather than a generic "can't open encrypted files" line. Same
//  discipline as `AddAccountErrorMessageTests`.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultFileErrorMessageTests: XCTestCase {

    func testEveryVaultErrorCaseProducesADistinctNonEmptyMessage() {
        let allCases: [FfiVaultError] = [
            .Io("io detail"),
            .Malformed("malformed detail"),
            .UnsupportedFormat("format detail"),
            .UnsupportedVersion(99),
            .UnsupportedCipher("cipher detail"),
            .NoPassphraseSlot,
            .Tampered,
            .WrongPassphrase,
            .Kdf("kdf detail"),
            .InvalidKeyLength(16),
            .EntryNotFound,
            .CodeGeneration("codegen detail"),
            .NotApplicableForHotp,
            .NotApplicableForTotp,
            .PassphraseTooShort(min: 12, got: 5),
            .MigrationMalformed("migration detail"),
            .MigrationWrongScheme("scheme detail"),
            .MigrationMissingData,
            .MigrationInvalidBase64("base64 detail"),
            .MigrationInvalidProtobuf("protobuf detail"),
            .CxfMalformed("cxf detail"),
            .AegisMalformed("aegis detail"),
            .AegisEncrypted,
            .TwoFasMalformed("twofas detail"),
            .TwoFasEncrypted,
            .ProtonMalformed("proton detail"),
            .ProtonUnsupportedVersion(99),
            .ProtonPasswordProtected,
        ]

        let messages = allCases.map(VaultFileErrorMessage.message(for:))

        for message in messages {
            XCTAssertFalse(message.isEmpty)
        }
        XCTAssertEqual(
            Set(messages).count, allCases.count,
            "every FfiVaultError case must produce its own distinct message"
        )
    }

    // MARK: I2 - no detail-bearing case echoes its own (possibly attacker/
    // foreign-file-controlled) associated text into the rendered message.

    func testNoDetailBearingCaseInterpolatesItsRawTextIntoTheMessage() {
        let marker = "ATTACKER_CONTROLLED_MARKER"
        let detailBearingCases: [FfiVaultError] = [
            .Io(marker),
            .Malformed(marker),
            .UnsupportedFormat(marker),
            .UnsupportedCipher(marker),
            .Kdf(marker),
            .CodeGeneration(marker),
            .MigrationMalformed(marker),
            .MigrationWrongScheme(marker),
            .MigrationInvalidBase64(marker),
            .MigrationInvalidProtobuf(marker),
            .CxfMalformed(marker),
            .AegisMalformed(marker),
            .TwoFasMalformed(marker),
            .ProtonMalformed(marker),
        ]

        for error in detailBearingCases {
            XCTAssertFalse(
                VaultFileErrorMessage.message(for: error).contains(marker),
                "\(error) must not interpolate its associated detail into the rendered message"
            )
        }
    }

    // MARK: Each "this export is protected" case names that app's own fix

    func testAegisEncryptedPointsAtAegissOwnUnencryptedExportOption() {
        let message = VaultFileErrorMessage.message(for: .AegisEncrypted)
        XCTAssertTrue(message.localizedCaseInsensitiveContains("Aegis"))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("without encryption"))
    }

    func testTwoFasEncryptedPointsAtTwoFassOwnUnencryptedBackupOption() {
        let message = VaultFileErrorMessage.message(for: .TwoFasEncrypted)
        XCTAssertTrue(message.localizedCaseInsensitiveContains("2FAS"))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("password"))
    }

    func testProtonPasswordProtectedPointsAtProtonsOwnUnprotectedExportOption() {
        let message = VaultFileErrorMessage.message(for: .ProtonPasswordProtected)
        XCTAssertTrue(message.localizedCaseInsensitiveContains("Proton"))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("password"))
    }

    // MARK: Wrong-format-file-on-the-wrong-row cases are still specific

    func testCxfMalformedNamesCxfSpecifically() {
        XCTAssertTrue(VaultFileErrorMessage.message(for: .CxfMalformed("x")).localizedCaseInsensitiveContains("Credential Exchange"))
    }

    func testAegisMalformedNamesAegisSpecifically() {
        XCTAssertTrue(VaultFileErrorMessage.message(for: .AegisMalformed("x")).localizedCaseInsensitiveContains("Aegis"))
    }
}
