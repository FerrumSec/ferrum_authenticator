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
                    forChange: $0,
                    notAuthenticated: VaultFailureMessage.deleteNotAuthenticated,
                    otherwise: VaultFailureMessage.couldNotDeleteAccount
                )
            }),
        ]
        // A change — add, edit, star, new order, next counter-based code.
        for fallback in changeFallbacks {
            mappers.append((fallback, { VaultFailureMessage.message(forChange: $0, otherwise: fallback) }))
        }
        // Reading a code, a link, or details typed by hand.
        let readingFallbacks = [
            VaultFailureMessage.couldNotCheckDetails, VaultFailureMessage.couldNotReadCode,
            VaultFailureMessage.couldNotReadLink,
        ]
        for fallback in readingFallbacks {
            mappers.append((fallback, { VaultFailureMessage.message(for: $0, otherwise: fallback) }))
        }
        return mappers
    }()

    private static let changeFallbacks = [
        VaultFailureMessage.couldNotSaveAccount, VaultFailureMessage.couldNotSaveChange,
        VaultFailureMessage.couldNotGenerateCode,
    ]

    /// The mappers of the seven places a change can fail (delete, and the
    /// three fallbacks the other six are called with).
    private static let changeMappers = everyMapper.filter { $0.0 == "delete" || changeFallbacks.contains($0.0) }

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
        VaultFailureMessage.brokeOff, VaultFailureMessage.couldNotSaveVault,
        VaultFailureMessage.couldNotMakeChange, ImportFailureMessage.couldNotFinishImport,
        ImportLimitRefusal.tooManyAccounts.message, ImportLimitRefusal.tooManyUnusable.message,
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
                if case .Io = error {
                    // The one exception: a write that failed is said in
                    // the words of the flow it happened in — pinned, for
                    // every mapper, in the test below.
                    continue
                }
                if case .Malformed = error, Self.changeMappers.contains(where: { $0.0 == name }) {
                    // And one more, in a change only: no file is involved
                    // there. See `testAChangeTheCoreRefuses…`.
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

    func testAWriteThatFailedIsSaidInTheWordsOfTheFlowItHappenedIn() {
        // `Io` has no sentence that is right everywhere, and the test
        // above skips it — so it is pinned here, flow by flow, for every
        // mapper a screen calls. The core answers with it only where it
        // saves the vault: a change, and an import. If it ever comes from
        // somewhere else, this is where it is seen what that screen would
        // say — and none but those two may say the vault could not be
        // saved.
        let notChanged = "Ferrum couldn't save your vault. Nothing was changed."
        let notImported = "Ferrum couldn't save your vault. Nothing was imported."
        let said: [String: String] = [
            // A change: add, edit, star, new order, next counter-based
            // code — and delete.
            VaultFailureMessage.couldNotSaveAccount: notChanged,
            VaultFailureMessage.couldNotSaveChange: notChanged,
            VaultFailureMessage.couldNotGenerateCode: notChanged,
            "delete": notChanged,
            // An import, whatever is being imported.
            "import": notImported,
            "import a list": notImported,
            "import a scanned code": notImported,
            // Nothing else saves the vault. Each says its own sentence for
            // something that did not work.
            "export": "Ferrum couldn't create the export. Try again.",
            "show QR": "Ferrum couldn't show the QR code. Try again.",
            VaultFailureMessage.couldNotCheckDetails: "Ferrum couldn't check those details. Try again.",
            VaultFailureMessage.couldNotReadCode: "Ferrum couldn't read that code. Try again.",
            VaultFailureMessage.couldNotReadLink: "Ferrum couldn't read that link.",
        ]
        XCTAssertEqual(Set(said.keys), Set(Self.everyMapper.map(\.0)), "every mapper a screen calls is pinned")
        for (name, mapper) in Self.everyMapper {
            for error in [FfiVaultError.Io(Self.marker), .Io("")] {
                XCTAssertEqual(mapper(error), said[name], name)
            }
        }
        // The two ways into an export, and the answer to an import's
        // questions.
        XCTAssertEqual(
            ExportFailureMessage.failure(for: FfiVaultError.Io(""), blockers: { [] }, entries: []),
            .message("Ferrum couldn't create the export. Try again.")
        )
        XCTAssertEqual(
            ImportChoicesText.failure(for: FfiVaultError.Io("")), .leave(message: notImported, stillWaits: false)
        )
        // Opening the vault is a read, and says so.
        XCTAssertEqual(VaultFileErrorMessage.message(for: .Io("")), "Ferrum couldn't read that file.")

        // The other failed save — what was sealed did not read back — is
        // a change's and an import's in the same way, and nobody else's.
        let notReadBack = FfiVaultError.Malformed(FailedSave.readBackCoreText)
        for (name, mapper) in Self.everyMapper {
            switch said[name] {
            case notChanged?:
                XCTAssertEqual(mapper(notReadBack), notChanged, name)
            case notImported?:
                XCTAssertEqual(mapper(notReadBack), notImported, name)
            default:
                XCTAssertFalse((mapper(notReadBack) ?? "").contains("couldn't save your vault"), name)
            }
        }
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
    }

    func testASaveThatFailsOutsideAnImportSaysThatNothingWasChanged() {
        // 2026-12-13, the same words as Android. Adding an account,
        // editing or deleting one, a star, a new order, the next
        // counter-based code: the core writes nothing and leaves its
        // memory as it was. These flows used to read "Ferrum couldn't
        // read that file." for it.
        let sentence = "Ferrum couldn't save your vault. Nothing was changed."
        XCTAssertEqual(VaultFailureMessage.couldNotSaveVault, sentence)
        let failedSaves: [FfiVaultError] = [
            .Io(Self.marker), .Io(""),
            // What was sealed did not read back: the core's one fixed text.
            .Malformed("the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged"),
        ]
        let fallbacks = [
            VaultFailureMessage.couldNotSaveAccount, VaultFailureMessage.couldNotSaveChange,
            VaultFailureMessage.couldNotGenerateCode, VaultFailureMessage.couldNotDeleteAccount,
        ]
        XCTAssertEqual(Self.changeMappers.count, 4, "delete, and the three fallbacks the other changes use")
        for error in failedSaves {
            XCTAssertTrue(FailedSave.isOne(error), "\(error)")
            for fallback in fallbacks {
                XCTAssertEqual(VaultFailureMessage.message(forChange: error, otherwise: fallback), sentence, "\(error)")
            }
            for (name, mapper) in Self.changeMappers {
                XCTAssertEqual(mapper(error), sentence, "\(name): \(error)")
            }
            // An import says its own: nothing was *imported*.
            XCTAssertEqual(
                ImportFailureMessage.message(for: error), "Ferrum couldn't save your vault. Nothing was imported.", "\(error)"
            )
            XCTAssertEqual(
                ImportFailureMessage.message(for: error, otherwise: ImportFailureMessage.couldNotImportList),
                "Ferrum couldn't save your vault. Nothing was imported."
            )
        }
        // Opening the vault is a read, and still says so.
        XCTAssertEqual(VaultFileErrorMessage.message(for: .Io("")), "Ferrum couldn't read that file.")
    }

    func testTheCoreRefusingWhatItWasGivenIsNotAFailedSave() {
        // Review, 2026-12-13: only a write that failed and the core's
        // fixed read-back failure are failed saves. A draft the core will
        // not take, a field over its length, a file that is not one of its
        // own — none of them may read "couldn't save".
        let refusals: [FfiVaultError] = [
            .Malformed(Self.marker), .Malformed(""), .Malformed("digits must be between 6 and 8, got 9"),
            // Almost the read-back text.
            .Malformed("the newly sealed vault did not read back correctly"),
            .Malformed("the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged."),
            .AegisMalformed("the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged"),
            .EntryNotFound, .Tampered, .WrongPassphrase, .CxfMalformed(Self.marker),
        ]
        for error in refusals {
            XCTAssertFalse(FailedSave.isOne(error), "\(error)")
            for (name, mapper) in Self.everyMapper {
                let said = mapper(error) ?? ""
                XCTAssertFalse(said.contains("couldn't save your vault"), "\(name), \(error): \(said)")
            }
        }
        // A file's contents the core found wrong keep their own sentence.
        XCTAssertEqual(
            VaultFailureMessage.message(for: FfiVaultError.Malformed(Self.marker), otherwise: "x"),
            "This file's contents don't look right."
        )
    }

    func testAChangeTheCoreRefusesForAReasonWithNoSentenceOfItsOwnSaysThatNothingWasChanged() {
        // 2026-12-13, the same words as Android. Adding an account,
        // editing or deleting one, a star, a new order, the next
        // counter-based code: a `Malformed` there that is not a failed
        // save and not a field over its length used to read "This file's
        // contents don't look right." — and no file is involved.
        let sentence = "Ferrum couldn't make that change. Nothing was changed."
        XCTAssertEqual(VaultFailureMessage.couldNotMakeChange, sentence)
        let refusals: [FfiVaultError] = [
            .Malformed(Self.marker), .Malformed(""), .Malformed("digits must be between 6 and 8, got 9"),
            // Almost a failed save, and almost a field over its length.
            .Malformed(FailedSave.readBackCoreText + "."), .Malformed("the issuer is longer than 255 characters."),
            .Malformed("The issuer is longer than 255 characters"),
        ]
        for refusal in refusals {
            for (name, mapper) in Self.changeMappers {
                XCTAssertEqual(mapper(refusal), sentence, "\(name): \(refusal)")
            }
        }

        // What keeps a sentence of its own in a change:
        for (name, mapper) in Self.changeMappers {
            // a save that failed;
            XCTAssertEqual(
                mapper(FfiVaultError.Malformed(FailedSave.readBackCoreText)),
                "Ferrum couldn't save your vault. Nothing was changed.", name
            )
            XCTAssertEqual(mapper(FfiVaultError.Io("")), "Ferrum couldn't save your vault. Nothing was changed.", name)
            // a field over its length, which is named;
            XCTAssertEqual(
                mapper(FfiVaultError.Malformed("the issuer is longer than 255 characters")),
                "The issuer is too long for Ferrum (255 characters at most).", name
            )
            XCTAssertEqual(
                mapper(FfiVaultError.Malformed("the account name is longer than 255 characters")),
                "The account name is too long for Ferrum (255 characters at most).", name
            )
            XCTAssertEqual(
                mapper(FfiVaultError.Malformed("the note is longer than 4,096 characters")),
                "The note is too long for Ferrum (4,096 characters at most).", name
            )
            XCTAssertEqual(
                mapper(FfiVaultError.Malformed("the secret is longer than 1,024 Base32 characters (640 bytes)")),
                "The secret key is too long for Ferrum (1,024 characters at most).", name
            )
            // an account that is gone, a call the core broke off, a vault
            // that locked;
            XCTAssertEqual(mapper(FfiVaultError.EntryNotFound), "That account couldn't be found.", name)
            XCTAssertEqual(mapper(CoreBrokeOff()), "Something went wrong. Try again.", name)
            XCTAssertNil(mapper(FfiVaultError.Locked), name)
            XCTAssertNil(mapper(VaultSessionError.notUnlocked), name)
            // and only the plain `Malformed` is a refused change: the
            // importers' own kinds are not raised by a change at all.
            XCTAssertEqual(
                mapper(FfiVaultError.AegisMalformed(Self.marker)),
                VaultFileErrorMessage.message(for: .AegisMalformed(Self.marker)), name
            )
        }
        XCTAssertEqual(
            VaultFailureMessage.message(
                forChange: VaultSessionError.authenticationFailed,
                notAuthenticated: VaultFailureMessage.deleteNotAuthenticated,
                otherwise: VaultFailureMessage.couldNotDeleteAccount
            ),
            VaultFailureMessage.deleteNotAuthenticated
        )
        XCTAssertEqual(
            VaultFailureMessage.message(forChange: CancellationError(), otherwise: VaultFailureMessage.couldNotSaveChange),
            VaultFailureMessage.couldNotSaveChange, "an error nobody recognises is still the caller's own sentence"
        )

        // Where it is not said: anywhere that is not a change. A file is
        // involved in an import; an export, a QR code and a code or link
        // being read change nothing.
        for (name, mapper) in Self.everyMapper where !Self.changeMappers.contains(where: { $0.0 == name }) {
            for refusal in refusals {
                XCTAssertNotEqual(mapper(refusal), sentence, "\(name): \(refusal)")
            }
        }
    }

    // MARK: A call the core broke off

    func testACallTheCoreBrokeOffHasOneSentenceOnEveryScreenAndImportsHaveTheirOwn() {
        // Owner's decision, 2026-12-13: "say so, and stay open". The same
        // words as Android.
        let brokeOff = CoreBrokeOff()
        XCTAssertFalse(VaultFailureMessage.isLocked(brokeOff), "the vault is not locked by it")
        for (name, mapper) in Self.everyMapper {
            let expected = name.hasPrefix("import")
                ? "Ferrum couldn't finish this import. Nothing was imported."
                : "Something went wrong. Try again."
            XCTAssertEqual(mapper(brokeOff), expected, name)
        }
        XCTAssertEqual(VaultFailureMessage.brokeOff, "Something went wrong. Try again.")
        XCTAssertEqual(
            ImportFailureMessage.couldNotFinishImport, "Ferrum couldn't finish this import. Nothing was imported."
        )
        // An answer that is broken off: the import's other sentence.
        XCTAssertEqual(
            ImportChoicesText.failure(for: brokeOff),
            .leave(message: "This import was interrupted. Import the file again.", stillWaits: true)
        )
        // It carries nothing, and says nothing of itself.
        for text in [String(describing: brokeOff), String(reflecting: brokeOff), brokeOff.localizedDescription] {
            XCTAssertFalse(text.contains(PlantedPanic.text), text)
            XCTAssertFalse(text.contains("JBSWY"), text)
        }
        XCTAssertEqual(CoreBrokeOff(), CoreBrokeOff())
    }

    // MARK: The three limits an import is held to

    func testAnImportOverALimitSaysWhichWhateverWasBeingImported() {
        // Each arrives as the importer's "this is not one of my files"
        // error, carrying one of the core's three fixed texts.
        let sentences: [(ImportLimitRefusal, String, String)] = [
            (.tooLarge, "the import is larger than the 8 MiB limit",
             "That is more than Ferrum will import at once (the limit is 8 MB), so nothing was imported."),
            (.tooManyAccounts, "the import holds more than the limit of 5,000 accounts",
             "That is more than Ferrum will import at once (the limit is 5,000 accounts), so nothing was imported."),
            (.tooManyUnusable, "the import holds more than 5,000 lines or records that could not be used",
             "That has more than 5,000 lines or records Ferrum can't use, so nothing was imported."),
        ]
        XCTAssertEqual(sentences.map(\.0), ImportLimitRefusal.allCases)
        for (limit, coreText, sentence) in sentences {
            XCTAssertEqual(limit.coreText, coreText)
            XCTAssertEqual(limit.message, sentence)
            let carriers: [FfiVaultError] = [
                .Malformed(coreText), .AegisMalformed(coreText), .TwoFasMalformed(coreText),
                .ProtonMalformed(coreText), .CxfMalformed(coreText), .MigrationMalformed(coreText),
            ]
            for error in carriers {
                XCTAssertEqual(ImportLimitRefusal(error), limit, "\(error)")
                XCTAssertEqual(ImportFailureMessage.message(for: error), sentence, "\(error)")
                XCTAssertEqual(
                    ImportFailureMessage.message(for: error, otherwise: ImportFailureMessage.couldNotReadScannedCode),
                    sentence
                )
            }
            // The text is compared whole, and only where a limit can be.
            XCTAssertNil(ImportLimitRefusal(.Malformed(coreText + ".")))
            XCTAssertNil(ImportLimitRefusal(.Malformed(String(coreText.dropLast()))))
            XCTAssertNil(ImportLimitRefusal(.Kdf(coreText)))
            XCTAssertNil(ImportLimitRefusal(.Io(coreText)))
        }
        // Anything else keeps the sentence it had.
        XCTAssertNil(ImportLimitRefusal(.AegisMalformed(Self.marker)))
        XCTAssertEqual(
            ImportFailureMessage.message(for: FfiVaultError.AegisMalformed(Self.marker)),
            VaultFileErrorMessage.message(for: .AegisMalformed(""))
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
            // (A bracket is allowed where a sentence names a limit: "(the
            // limit is 8 MB)".)
            let oddities = sentence.contains("(the limit is")
                ? ["''", "\"\"", "  ", "Optional"] : ["(", ")", "''", "\"\"", "  ", "Optional"]
            for oddity in oddities {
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
