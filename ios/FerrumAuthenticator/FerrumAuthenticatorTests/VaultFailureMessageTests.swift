//
//  VaultFailureMessageTests.swift
//  FerrumAuthenticatorTests
//
//  What a screen says when something it asked of the vault did not happen
//  (`VaultFailureMessage`, and the two mappers built on it,
//  `ExportFailureMessage` and `ImportFailureMessage`):
//
//  - a vault that locked under the call is shown as **nothing** — never
//    "couldn't open your vault", never a generic failure;
//  - nothing built from an error object's own description reaches a
//    screen, whatever the error is (I2);
//  - everything else is one of a fixed set of plain sentences.
//
//  These are the mappers every catch site in the shell goes through; the
//  catch sites themselves are one line each.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultFailureMessageTests: XCTestCase {

    /// Every mapper a screen calls, each with every fallback sentence it
    /// is called with somewhere in the shell.
    private static let everyMapper: [(String, @Sendable (Error) -> String?)] = {
        var mappers: [(String, @Sendable (Error) -> String?)] = [
            ("export", { ExportFailureMessage.message(for: $0) }),
            ("import", { ImportFailureMessage.message(for: $0) }),
            ("import a list", {
                ImportFailureMessage.message(for: $0, otherwise: ImportFailureMessage.couldNotImportList)
            }),
            ("import a scanned code", {
                ImportFailureMessage.message(for: $0, otherwise: ImportFailureMessage.couldNotReadScannedCode)
            }),
            ("show QR", {
                VaultFailureMessage.message(
                    for: $0,
                    notAuthenticated: VaultFailureMessage.qrCodeNotAuthenticated,
                    otherwise: VaultFailureMessage.couldNotShowQrCode
                )
            }),
            ("delete", {
                VaultFailureMessage.message(
                    for: $0,
                    notAuthenticated: VaultFailureMessage.deleteNotAuthenticated,
                    otherwise: VaultFailureMessage.couldNotDeleteAccount
                )
            }),
        ]
        let fallbacks = [
            VaultFailureMessage.couldNotSaveAccount, VaultFailureMessage.couldNotSaveChange,
            VaultFailureMessage.couldNotGenerateCode,
        ]
        for fallback in fallbacks {
            mappers.append((fallback, { VaultFailureMessage.message(for: $0, otherwise: fallback) }))
        }
        return mappers
    }()

    private static let everyFixedSentence: [String] = [
        VaultFailureMessage.couldNotSaveAccount, VaultFailureMessage.couldNotSaveChange,
        VaultFailureMessage.couldNotGenerateCode, VaultFailureMessage.couldNotShowQrCode,
        VaultFailureMessage.qrCodeNotAuthenticated, VaultFailureMessage.couldNotDeleteAccount,
        VaultFailureMessage.deleteNotAuthenticated, VaultFailureMessage.couldNotCheckDetails,
        VaultFailureMessage.couldNotReadCode, VaultFailureMessage.couldNotReadLink,
        ExportFailureMessage.notAuthenticated, ExportFailureMessage.unexpected, ExportFailureMessage.notSaved,
        ImportFailureMessage.couldNotOpenFile, ImportFailureMessage.couldNotReadFile,
        ImportFailureMessage.notReadableText, ImportFailureMessage.couldNotImportList,
        ImportFailureMessage.couldNotReadScannedCode, ImportSizeLimit.tooLargeMessage,
        ImportChoicesText.couldNotSaveVault, ImportChoicesText.interrupted,
    ]

    private static let marker = "RAW_ERROR_TEXT_MARKER"

    private static let everyOtherVaultError: [FfiVaultError] = [
        .Io(marker), .Malformed(marker), .UnsupportedFormat(marker), .UnsupportedVersion(99),
        .UnsupportedCipher(marker), .NoPassphraseSlot, .Tampered, .WrongPassphrase, .Kdf(marker),
        .InvalidKeyLength(16), .EntryNotFound, .CodeGeneration(marker), .NotApplicableForHotp,
        .NotApplicableForTotp, .PassphraseTooShort(min: 12, got: 5), .MigrationMalformed(marker),
        .MigrationWrongScheme(marker), .MigrationMissingData, .MigrationInvalidBase64(marker),
        .MigrationInvalidProtobuf(marker), .CxfMalformed(marker), .AegisMalformed(marker), .AegisEncrypted,
        .TwoFasMalformed(marker), .TwoFasEncrypted, .ProtonMalformed(marker), .ProtonUnsupportedVersion(99),
        .ProtonPasswordProtected,
    ]

    // MARK: Locked is shown as nothing

    func testAVaultThatLockedUnderTheCallIsShownAsNothingByEveryMapper() {
        let locked: [Error] = [VaultSessionError.notUnlocked, FfiVaultError.Locked]
        for error in locked {
            XCTAssertTrue(VaultFailureMessage.isLocked(error), "\(error)")
            for (name, mapper) in Self.everyMapper {
                XCTAssertNil(mapper(error), "\(name): \(error) must show nothing")
            }
        }
        XCTAssertNil(VaultFileErrorMessage.message(for: .Locked))
    }

    func testNothingElseIsTakenForLocked() {
        var others: [Error] = Self.everyOtherVaultError
        others += [
            VaultSessionError.authenticationFailed, VaultSessionError.unlockFailed,
            VaultSessionError.devicePasscodeNotSet, VaultSessionError.vaultStateUnknown,
            FfiParseError.MissingSecret, FfiOtpError.EmptySecret, ImportSizeLimit.TooLarge(),
            CancellationError(), NSError(domain: "Anything", code: 1),
        ]
        for error in others {
            XCTAssertFalse(VaultFailureMessage.isLocked(error), "\(error)")
            for (name, mapper) in Self.everyMapper {
                XCTAssertNotNil(mapper(error), "\(name): \(error) is a failure the user is told about")
            }
        }
    }

    // MARK: Nothing from an error object reaches a screen

    func testNoErrorsOwnDescriptionReachesAnyScreen() {
        let raw = NSError(
            domain: "RAW_DOMAIN_MARKER", code: 424_242,
            userInfo: [
                NSLocalizedDescriptionKey: Self.marker,
                NSLocalizedFailureReasonErrorKey: Self.marker,
                NSFilePathErrorKey: "/private/var/RAW_PATH_MARKER/secret.ferrumvault",
            ]
        )
        var errors: [Error] = Self.everyOtherVaultError
        errors += [
            raw,
            CocoaError(.fileReadNoPermission, userInfo: [NSFilePathErrorKey: "/private/var/RAW_PATH_MARKER/x.json"]),
            FfiParseError.Malformed(Self.marker), FfiParseError.WrongScheme(Self.marker),
            FfiParseError.InvalidSecret(Self.marker), FfiParseError.InvalidAlgorithm(Self.marker),
            FfiParseError.DigitsOutOfRange(100_000), FfiParseError.PeriodOutOfRange(100_000),
            FfiOtpError.InvalidSecret(Self.marker), FfiOtpError.InvalidDigits(got: 100_000),
            VaultKeyStoreError.keychainFailed(-25308), VaultKeyStoreError.unwrapRefused(-25293),
            VaultPathsError.applicationSupportDirectoryUnavailable,
            VaultSessionError.vaultFileError(Self.marker),
        ]
        let forbidden = [
            Self.marker, "RAW_DOMAIN_MARKER", "RAW_PATH_MARKER", "424242", "100000", "25308", "25293",
            "Error Domain", "keychainFailed", "unwrapRefused", "applicationSupportDirectoryUnavailable", "Optional(",
        ]
        for error in errors {
            for (name, mapper) in Self.everyMapper {
                guard let message = mapper(error) else {
                    XCTFail("\(name): \(error) must be told to the user")
                    continue
                }
                for fragment in forbidden {
                    XCTAssertFalse(message.contains(fragment), "\(name), \(error): \(message)")
                }
                XCTAssertFalse(
                    message.contains(error.localizedDescription),
                    "\(name), \(error): the error's own description must not be in \(message)"
                )
            }
        }
    }

    func testAnErrorNobodyRecognisesIsTheCallersOwnFixedSentence() {
        let raw = NSError(domain: "Anything", code: 77, userInfo: [NSLocalizedDescriptionKey: Self.marker])
        let unrecognised: [Error] = [
            raw, CancellationError(), VaultKeyStoreError.keychainFailed(-1), FfiOtpError.EmptySecret,
            VaultSessionError.unlockFailed,
        ]
        for error in unrecognised {
            XCTAssertEqual(
                VaultFailureMessage.message(for: error, otherwise: VaultFailureMessage.couldNotSaveAccount),
                VaultFailureMessage.couldNotSaveAccount
            )
            XCTAssertEqual(ExportFailureMessage.message(for: error), ExportFailureMessage.unexpected)
            XCTAssertEqual(ImportFailureMessage.message(for: error), ImportFailureMessage.couldNotReadFile)
            XCTAssertEqual(
                ImportFailureMessage.message(for: error, otherwise: ImportFailureMessage.couldNotImportList),
                ImportFailureMessage.couldNotImportList
            )
        }
    }

    // MARK: What each kind of failure is said as

    func testACoreErrorKeepsItsOwnFixedSentenceOnEveryScreen() {
        for error in Self.everyOtherVaultError {
            let expected = VaultFileErrorMessage.message(for: error)
            XCTAssertNotNil(expected, "\(error)")
            for (name, mapper) in Self.everyMapper {
                if case .Io = error, name.hasPrefix("import") {
                    // The one exception, and the import screens' own: see
                    // the test below.
                    continue
                }
                XCTAssertEqual(mapper(error), expected, "\(name): \(error)")
            }
        }
        let parseError = FfiParseError.MissingSecret
        XCTAssertEqual(
            VaultFailureMessage.message(for: parseError, otherwise: "x"),
            AddAccountErrorMessage.message(for: parseError)
        )
    }

    func testAnImportTheVaultCouldNotBeSavedAfterSaysSoOnEveryImportScreen() {
        // `Io` from an import call is never about the picked file: the
        // shell reads that itself and hands the core bytes or text. It is
        // the vault that could not be saved. Until 2026-12-12 every import
        // screen said "Ferrum couldn't read that file." for it.
        let importMappers = Self.everyMapper.filter { $0.0.hasPrefix("import") }
        XCTAssertEqual(importMappers.count, 3, "a file, a list, a scanned code")
        for (name, mapper) in importMappers {
            for error in [FfiVaultError.Io(Self.marker), .Io("")] {
                XCTAssertEqual(mapper(error), "Ferrum couldn't save your vault. Nothing was imported.", name)
            }
            // A file the shell itself could not read is still said as that.
            let unreadable = CocoaError(.fileReadNoPermission)
            XCTAssertNotEqual(mapper(unreadable), "Ferrum couldn't save your vault. Nothing was imported.", name)
            // And a file the core found wrong keeps its own sentence: on an
            // import call, `Malformed` is about the file.
            XCTAssertEqual(mapper(FfiVaultError.Malformed(Self.marker)), "This file's contents don't look right.", name)
        }
        XCTAssertEqual(
            ImportFailureMessage.message(for: CocoaError(.fileReadNoPermission)), ImportFailureMessage.couldNotReadFile
        )
        // Only the import screens: every other flow says `Io` as it did —
        // the general sentence, whatever that is.
        let general = VaultFileErrorMessage.message(for: .Io(""))
        XCTAssertNotEqual(general, "Ferrum couldn't save your vault. Nothing was imported.")
        XCTAssertEqual(ExportFailureMessage.message(for: FfiVaultError.Io("")), general)
        XCTAssertEqual(
            VaultFailureMessage.message(for: FfiVaultError.Io(""), otherwise: VaultFailureMessage.couldNotSaveChange),
            general
        )
    }

    func testAFileOverTheImportLimitKeepsItsOwnSentence() {
        XCTAssertEqual(ImportFailureMessage.message(for: ImportSizeLimit.TooLarge()), ImportSizeLimit.tooLargeMessage)
        XCTAssertEqual(
            ImportFailureMessage.message(
                for: ImportSizeLimit.TooLarge(), otherwise: ImportFailureMessage.couldNotImportList
            ),
            ImportSizeLimit.tooLargeMessage
        )
    }

    func testAFailedAuthenticationIsSaidInTheWordsOfWhatDidNotHappen() {
        let error = VaultSessionError.authenticationFailed

        XCTAssertEqual(ExportFailureMessage.message(for: error), ExportFailureMessage.notAuthenticated)
        XCTAssertEqual(
            VaultFailureMessage.message(
                for: error,
                notAuthenticated: VaultFailureMessage.deleteNotAuthenticated,
                otherwise: VaultFailureMessage.couldNotDeleteAccount
            ),
            VaultFailureMessage.deleteNotAuthenticated
        )
        XCTAssertEqual(
            VaultFailureMessage.message(
                for: error,
                notAuthenticated: VaultFailureMessage.qrCodeNotAuthenticated,
                otherwise: VaultFailureMessage.couldNotShowQrCode
            ),
            VaultFailureMessage.qrCodeNotAuthenticated
        )
        XCTAssertEqual(
            VaultFailureMessage.message(for: error, otherwise: "x"), VaultSessionError.authenticationFailed.message,
            "where a screen has no words of its own for it"
        )
        XCTAssertTrue(ExportFailureMessage.notAuthenticated.contains("nothing was exported"))
        XCTAssertTrue(VaultFailureMessage.deleteNotAuthenticated.contains("nothing was deleted"))
        XCTAssertTrue(VaultFailureMessage.qrCodeNotAuthenticated.contains("wasn't shown"))
    }

    // MARK: The sentences themselves

    func testEveryFixedSentenceIsPlainAndComplete() {
        XCTAssertEqual(Set(Self.everyFixedSentence).count, Self.everyFixedSentence.count, "each is its own")
        for sentence in Self.everyFixedSentence {
            XCTAssertFalse(sentence.isEmpty)
            XCTAssertTrue(sentence.hasSuffix("."), sentence)
            for oddity in ["(", ")", "''", "\"\"", "  ", "Optional"] {
                XCTAssertFalse(sentence.contains(oddity), sentence)
            }
        }
    }

    func testNoFailureOfACallIsWordedAsAVaultThatWouldNotOpen() {
        // "Ferrum couldn't open your vault" belongs to the Lock screen,
        // for an unlock that failed. No other screen says it — and a
        // locked vault, least of all.
        for sentence in Self.everyFixedSentence {
            XCTAssertFalse(sentence.localizedCaseInsensitiveContains("open your vault"), sentence)
        }
        var errors: [Error] = Self.everyOtherVaultError
        errors += [VaultSessionError.notUnlocked, FfiVaultError.Locked, NSError(domain: "Anything", code: 1)]
        for error in errors {
            for (name, mapper) in Self.everyMapper {
                XCTAssertNotEqual(
                    mapper(error)?.localizedCaseInsensitiveContains("open your vault"), true, "\(name): \(error)"
                )
            }
        }
    }
}
