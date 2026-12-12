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

    // MARK: A field that is too long is said to be too long

    private static let lengthRefusals: [(text: String, sentence: String)] = [
        ("the issuer is longer than 255 characters",
         "The issuer is too long for Ferrum (255 characters at most)."),
        ("the account name is longer than 255 characters",
         "The account name is too long for Ferrum (255 characters at most)."),
        ("the note is longer than 4,096 characters",
         "The note is too long for Ferrum (4,096 characters at most)."),
        ("the secret is longer than 1,024 Base32 characters (640 bytes)",
         "The secret key is too long for Ferrum (1,024 characters at most)."),
    ]

    func testEachOfTheCoresFourLengthTextsHasItsOwnSentence() throws {
        // (That `addEntry` and `updateEntry` really send these texts is
        // `EntryFieldLimitCoreTests`' to prove; this is the mapping.)
        let generic = try XCTUnwrap(VaultFileErrorMessage.message(for: .Malformed("malformed detail")))
        XCTAssertEqual(generic, "This file's contents don't look right.")
        var sentences: Set<String> = []
        for (text, sentence) in Self.lengthRefusals {
            let message = try XCTUnwrap(VaultFileErrorMessage.message(for: .Malformed(text)))
            XCTAssertEqual(message, sentence)
            XCTAssertFalse(message.contains(text), "the core's own text is compared, never shown")
            XCTAssertFalse(message.localizedCaseInsensitiveContains("file"), "nothing is wrong with a file")
            sentences.insert(message)
        }
        XCTAssertEqual(sentences.count, 4)
        XCTAssertFalse(sentences.contains(generic))
    }

    func testOnlyTheWholeTextCountsAndNothingOfAnyOtherTextIsShown() throws {
        let generic = "This file's contents don't look right."
        let marker = "ATTACKER_CONTROLLED_MARKER"
        for (text, _) in Self.lengthRefusals {
            for other in ["\(text) \(marker)", "\(marker): \(text)", text + ".", text.uppercased(), " " + text] {
                let message = try XCTUnwrap(VaultFileErrorMessage.message(for: .Malformed(other)))
                XCTAssertEqual(message, generic, other)
                XCTAssertFalse(message.contains(marker))
            }
        }
    }

    func testOnlyMalformedCarriesALengthRefusal() {
        // The importers' own `…Malformed` cases keep their sentences even
        // if their payload were one of the four texts.
        let text = "the note is longer than 4,096 characters"
        XCTAssertEqual(
            VaultFileErrorMessage.message(for: .AegisMalformed(text)),
            VaultFileErrorMessage.message(for: .AegisMalformed(""))
        )
        XCTAssertEqual(
            VaultFileErrorMessage.message(for: .CxfMalformed(text)),
            VaultFileErrorMessage.message(for: .CxfMalformed(""))
        )
        XCTAssertEqual(
            VaultFileErrorMessage.message(for: .MigrationMalformed(text)),
            VaultFileErrorMessage.message(for: .MigrationMalformed(""))
        )
    }

    func testTheScreensThatSaveSayTheSameThroughTheirOwnMappers() {
        // Confirm entry's Save and Edit account's Save both go through
        // `VaultFailureMessage`; neither falls back to its "try again".
        let refusal = FfiVaultError.Malformed("the account name is longer than 255 characters")
        for fallback in [VaultFailureMessage.couldNotSaveAccount, VaultFailureMessage.couldNotSaveChange] {
            XCTAssertEqual(
                VaultFailureMessage.message(for: refusal, otherwise: fallback),
                "The account name is too long for Ferrum (255 characters at most)."
            )
        }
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
