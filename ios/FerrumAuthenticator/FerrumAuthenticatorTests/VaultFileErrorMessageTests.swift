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

        let messages = allCases.compactMap(VaultFileErrorMessage.message(for:))

        XCTAssertEqual(messages.count, allCases.count, "every case but Locked has a sentence")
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
            XCTAssertEqual(
                VaultFileErrorMessage.message(for: error)?.contains(marker), false,
                "\(error) must not interpolate its associated detail into the rendered message"
            )
        }
    }

    // MARK: Each "this export is protected" case names that app's own fix

    func testAegisEncryptedPointsAtAegissOwnUnencryptedExportOption() throws {
        let message = try XCTUnwrap(VaultFileErrorMessage.message(for: .AegisEncrypted))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("Aegis"))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("without encryption"))
    }

    func testTwoFasEncryptedPointsAtTwoFassOwnUnencryptedBackupOption() throws {
        let message = try XCTUnwrap(VaultFileErrorMessage.message(for: .TwoFasEncrypted))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("2FAS"))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("password"))
    }

    func testProtonPasswordProtectedPointsAtProtonsOwnUnprotectedExportOption() throws {
        let message = try XCTUnwrap(VaultFileErrorMessage.message(for: .ProtonPasswordProtected))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("Proton"))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("password"))
    }

    // MARK: Wrong-format-file-on-the-wrong-row cases are still specific

    func testCxfMalformedNamesCxfSpecifically() throws {
        let message = try XCTUnwrap(VaultFileErrorMessage.message(for: .CxfMalformed("x")))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("Credential Exchange"))
    }

    func testAegisMalformedNamesAegisSpecifically() throws {
        let message = try XCTUnwrap(VaultFileErrorMessage.message(for: .AegisMalformed("x")))
        XCTAssertTrue(message.localizedCaseInsensitiveContains("Aegis"))
    }

    // MARK: Locked is the one case with no sentence

    func testLockedHasNoMessageAtAll() {
        // Whoever is told "locked" is already looking at the Lock screen.
        // `nil`, so that no caller can show something by forgetting to ask.
        XCTAssertNil(VaultFileErrorMessage.message(for: .Locked))
    }

    // MARK: Nothing the core capped, and nothing that reads as if a value were missing

    func testNoMessageShowsAVersionNumberFromAFile() throws {
        // A number taken from input is capped at 100000 by the core
        // ("100000 or more"); none is shown either way.
        for error in [FfiVaultError.UnsupportedVersion(100_000), .ProtonUnsupportedVersion(100_000), .UnsupportedVersion(7)] {
            let message = try XCTUnwrap(VaultFileErrorMessage.message(for: error))
            XCTAssertNil(message.rangeOfCharacter(from: .decimalDigits), message)
        }
    }

    func testNoMessageReadsAsIfAValueWereMissingFromIt() throws {
        // These payloads are always empty since core c4fd747.
        let emptied: [FfiVaultError] = [
            .UnsupportedFormat(""), .UnsupportedCipher(""), .MigrationWrongScheme(""), .MigrationInvalidBase64(""),
        ]
        for error in emptied {
            let message = try XCTUnwrap(VaultFileErrorMessage.message(for: error))
            for oddity in ["''", "\"\"", "()", "  ", " .", " ,", ": ."] {
                XCTAssertFalse(message.contains(oddity), "\(error): \(message)")
            }
            XCTAssertTrue(message.hasSuffix("."), message)
        }
    }
}
