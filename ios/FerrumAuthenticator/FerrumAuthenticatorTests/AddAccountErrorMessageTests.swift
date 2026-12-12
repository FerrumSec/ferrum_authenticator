//
//  AddAccountErrorMessageTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S3, FR-AC-1/FR-AC-2: proves every `FfiParseError` case maps to a
//  distinct, specific message (not one generic "couldn't read that" string)
//  and that several of those cases are reachable through the real
//  `parseOtpauth`/`validateManualEntry` calls this shell actually uses —
//  not just constructed by hand. Invariant I3: this test still never
//  parses an `otpauth://` URI itself; it only feeds strings to the real
//  core function and asserts on the structured error it throws.
//

import XCTest
@testable import FerrumAuthenticator

final class AddAccountErrorMessageTests: XCTestCase {

    // MARK: Every case produces its own distinct message

    func testEveryParseErrorCaseProducesADistinctMessage() {
        let allCases: [FfiParseError] = [
            .Malformed("bad uri"),
            .WrongScheme("https"),
            .UnsupportedType("foo"),
            .MissingLabel,
            .MissingSecret,
            .InvalidSecret("bad base32"),
            .EmptySecret,
            .InvalidAlgorithm("MD5"),
            .InvalidDigitsValue("abc"),
            .DigitsOutOfRange(9),
            .InvalidPeriodValue("abc"),
            .PeriodOutOfRange(301),
            .MissingCounter,
            .InvalidCounterValue("abc"),
        ]

        let messages = allCases.map(AddAccountErrorMessage.message(for:))

        XCTAssertEqual(
            Set(messages).count, allCases.count,
            "every FfiParseError case must produce its own distinct message, not collapse onto a shared generic one"
        )

        // None of them should be empty, and none should be the kind of
        // generic phrase FR-AC-1 explicitly rules out.
        for message in messages {
            XCTAssertFalse(message.isEmpty)
            XCTAssertNotEqual(message.lowercased(), "couldn't read that code")
        }
    }

    // MARK: I2 - no case ever echoes its own attacker/scanned-controlled detail

    func testNoDetailBearingCaseInterpolatesItsRawTextIntoTheMessage() {
        // Matches Android's `FfiErrorMessages.forParseError` discipline for
        // this identical exception type: every case is a fixed string, so
        // a crafted scheme/type/algorithm/secret-decode-detail value from a
        // scanned QR or typed entry can never ride into UI text.
        let marker = "ATTACKER_CONTROLLED_MARKER"
        let detailBearingCases: [FfiParseError] = [
            .Malformed(marker),
            .WrongScheme(marker),
            .UnsupportedType(marker),
            .InvalidSecret(marker),
            .InvalidAlgorithm(marker),
            .InvalidDigitsValue(marker),
            .InvalidPeriodValue(marker),
            .InvalidCounterValue(marker),
        ]

        for error in detailBearingCases {
            XCTAssertFalse(
                AddAccountErrorMessage.message(for: error).contains(marker),
                "\(error) must not interpolate its associated detail into the rendered message"
            )
        }
    }

    // MARK: A handful of cases reached through the real parser, not hand-constructed

    func testWrongSchemeIsReachableButItsRawSchemeNeverReachesTheMessage() throws {
        // I2: the scheme comes straight from the scanned/typed text, so
        // the rendered message must be a fixed string, not an echo of it.
        XCTAssertThrowsError(try parseOtpauth(uri: "https://example.com/foo")) { error in
            guard let parseError = error as? FfiParseError else {
                return XCTFail("expected FfiParseError, got \(error)")
            }
            guard case .WrongScheme(let scheme) = parseError else {
                return XCTFail("expected .WrongScheme, got \(parseError)")
            }
            // Core c4fd747: what the link had for a scheme is no longer
            // repeated in the error at all. The payload is always empty.
            XCTAssertEqual(scheme, "")
            XCTAssertFalse(AddAccountErrorMessage.message(for: parseError).contains("https"))
        }
    }

    func testMalformedIsReachableForAnUnparseableString() throws {
        XCTAssertThrowsError(try parseOtpauth(uri: "not a uri at all")) { error in
            guard let parseError = error as? FfiParseError else {
                return XCTFail("expected FfiParseError, got \(error)")
            }
            guard case .Malformed = parseError else {
                return XCTFail("expected .Malformed, got \(parseError)")
            }
        }
    }

    func testUnsupportedTypeIsReachableForANonTotpHotpHost() throws {
        XCTAssertThrowsError(
            try parseOtpauth(uri: "otpauth://foo/Label?secret=JBSWY3DPEHPK3PXP")
        ) { error in
            guard let parseError = error as? FfiParseError else {
                return XCTFail("expected FfiParseError, got \(error)")
            }
            guard case .UnsupportedType(let type) = parseError else {
                return XCTFail("expected .UnsupportedType, got \(parseError)")
            }
            XCTAssertEqual(type, "", "the core no longer repeats what the link had for a type")
        }
    }

    func testMissingLabelIsReachableForAnEmptyPath() throws {
        XCTAssertThrowsError(
            try parseOtpauth(uri: "otpauth://totp/?secret=JBSWY3DPEHPK3PXP")
        ) { error in
            guard let parseError = error as? FfiParseError, case .MissingLabel = parseError else {
                return XCTFail("expected .MissingLabel, got \(error)")
            }
        }
    }

    func testMissingSecretIsReachableWhenNoSecretParamIsPresent() throws {
        XCTAssertThrowsError(try parseOtpauth(uri: "otpauth://totp/GitHub:alex")) { error in
            guard let parseError = error as? FfiParseError, case .MissingSecret = parseError else {
                return XCTFail("expected .MissingSecret, got \(error)")
            }
        }
    }

    func testEmptySecretIsReachableWhenSecretParamIsPresentButEmpty() throws {
        XCTAssertThrowsError(try parseOtpauth(uri: "otpauth://totp/GitHub:alex?secret=")) { error in
            guard let parseError = error as? FfiParseError, case .EmptySecret = parseError else {
                return XCTFail("expected .EmptySecret, got \(error)")
            }
        }
    }

    func testMissingCounterIsReachableForHotpWithoutACounterParam() throws {
        XCTAssertThrowsError(
            try parseOtpauth(uri: "otpauth://hotp/GitHub:alex?secret=JBSWY3DPEHPK3PXP")
        ) { error in
            guard let parseError = error as? FfiParseError, case .MissingCounter = parseError else {
                return XCTFail("expected .MissingCounter, got \(error)")
            }
        }
    }

    func testDigitsOutOfRangeIsReachable() throws {
        XCTAssertThrowsError(
            try parseOtpauth(uri: "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP&digits=9")
        ) { error in
            guard let parseError = error as? FfiParseError, case .DigitsOutOfRange(let got) = parseError else {
                return XCTFail("expected .DigitsOutOfRange, got \(error)")
            }
            XCTAssertEqual(got, 9)
        }
    }

    func testPeriodOutOfRangeIsReachable() throws {
        XCTAssertThrowsError(
            try parseOtpauth(uri: "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP&period=301")
        ) { error in
            guard let parseError = error as? FfiParseError, case .PeriodOutOfRange(let got) = parseError else {
                return XCTFail("expected .PeriodOutOfRange, got \(error)")
            }
            XCTAssertEqual(got, 301)
        }
    }

    func testInvalidAlgorithmIsReachable() throws {
        XCTAssertThrowsError(
            try parseOtpauth(uri: "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")
        ) { error in
            guard let parseError = error as? FfiParseError, case .InvalidAlgorithm(let value) = parseError else {
                return XCTFail("expected .InvalidAlgorithm, got \(error)")
            }
            XCTAssertEqual(value, "", "the core no longer repeats what the link had for an algorithm")
        }
    }

    // MARK: Nothing from the input, and nothing that reads as if something were missing

    func testNoMessageShowsANumberTheLinkAskedFor() {
        // The core caps a number taken from input at 100000, meaning
        // "100000 or more" — a long run of digits can be a secret. So the
        // number is not shown at all: "100000 digits isn't supported" would
        // be odd, and untrue.
        for got in [UInt32(9), 100, 100_000] {
            let message = AddAccountErrorMessage.message(for: .DigitsOutOfRange(got))
            XCTAssertFalse(message.contains(String(got)), message)
            XCTAssertTrue(message.contains("6 to 8 digits"), message)
        }
        for got in [UInt64(7), 301, 100_000] {
            let message = AddAccountErrorMessage.message(for: .PeriodOutOfRange(got))
            XCTAssertFalse(message.contains(String(got)), message)
            XCTAssertTrue(message.contains("15 to 300 seconds"), message)
        }
    }

    func testAHugeNumberInALinkNeverReachesTheScreen() throws {
        let digits = "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP&digits=31415926"
        let period = "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP&period=27182818"
        for (link, number) in [(digits, "31415926"), (period, "27182818")] {
            XCTAssertThrowsError(try parseOtpauth(uri: link)) { error in
                guard let parseError = error as? FfiParseError else {
                    return XCTFail("expected FfiParseError, got \(error)")
                }
                let message = AddAccountErrorMessage.message(for: parseError)
                XCTAssertFalse(message.contains(number), message)
                XCTAssertFalse(message.contains("100000"), message)
                XCTAssertFalse(String(describing: parseError).contains(number), "the core itself must not carry it")
            }
        }
    }

    func testNoMessageReadsAsIfAValueWereMissingFromIt() {
        // These payloads are always empty now. A message built around one
        // would read "'' isn't supported"; none is, and none ever was.
        let emptied: [FfiParseError] = [
            .WrongScheme(""), .UnsupportedType(""), .InvalidAlgorithm(""),
            .InvalidDigitsValue(""), .InvalidPeriodValue(""), .InvalidCounterValue(""),
        ]
        for error in emptied {
            let message = AddAccountErrorMessage.message(for: error)
            for oddity in ["''", "\"\"", "()", "  ", " .", " ,", ": ."] {
                XCTAssertFalse(message.contains(oddity), "\(error): \(message)")
            }
            XCTAssertTrue(message.hasSuffix("."), message)
        }
    }

    // MARK: A field that is too long is said to be too long

    private static let lengthRefusals: [(text: String, sentence: String)] = [
        ("the issuer is longer than 255 characters",
         "This code's issuer name is too long for Ferrum (255 characters at most)."),
        ("the account name is longer than 255 characters",
         "This code's account name is too long for Ferrum (255 characters at most)."),
        ("the note is longer than 4,096 characters",
         "This code's note is too long for Ferrum (4,096 characters at most)."),
        ("the secret is longer than 1,024 Base32 characters (640 bytes)",
         "This code's secret key is too long for Ferrum (1,024 characters at most)."),
    ]

    func testEachOfTheCoresFourLengthTextsHasItsOwnSentence() {
        // (That the core really sends these four texts is
        // `EntryFieldLimitCoreTests`' to prove; this is the mapping.)
        let generic = AddAccountErrorMessage.message(for: .Malformed("bad uri"))
        for (text, sentence) in Self.lengthRefusals {
            let message = AddAccountErrorMessage.message(for: .Malformed(text))
            XCTAssertEqual(message, sentence)
            XCTAssertNotEqual(message, generic)
            XCTAssertFalse(message.contains(text), "the core's own text is compared, never shown")
        }
        XCTAssertEqual(generic, "That doesn't look like a valid link.")
    }

    func testOnlyTheWholeTextCountsAndNothingOfAnyOtherTextIsShown() {
        // A text that merely contains one of the four — a link could be
        // crafted to make the parser say something like it — gets the
        // generic sentence, and nothing of it reaches the screen.
        let generic = "That doesn't look like a valid link."
        let marker = "ATTACKER_CONTROLLED_MARKER"
        for (text, _) in Self.lengthRefusals {
            for other in ["\(text) \(marker)", "\(marker): \(text)", text + ".", text.uppercased(), " " + text] {
                let message = AddAccountErrorMessage.message(for: .Malformed(other))
                XCTAssertEqual(message, generic, other)
                XCTAssertFalse(message.contains(marker))
            }
        }
    }

    func testOnlyMalformedCarriesALengthRefusal() {
        // The same text in any other case's payload changes nothing.
        let text = "the account name is longer than 255 characters"
        XCTAssertEqual(
            AddAccountErrorMessage.message(for: .InvalidSecret(text)),
            AddAccountErrorMessage.message(for: .InvalidSecret(""))
        )
        XCTAssertEqual(
            AddAccountErrorMessage.message(for: .WrongScheme(text)),
            AddAccountErrorMessage.message(for: .WrongScheme(""))
        )
    }

    // MARK: validateManualEntry funnels through the same error type

    func testValidateManualEntryRejectsAnEmptySecretInline() {
        XCTAssertThrowsError(
            try validateManualEntry(
                otpType: .totp,
                issuer: "GitHub",
                account: "alex",
                secretBase32: "",
                algorithm: .sha1,
                digits: 6,
                periodSecs: 30,
                counter: nil
            )
        ) { error in
            guard let parseError = error as? FfiParseError, case .EmptySecret = parseError else {
                return XCTFail("expected .EmptySecret, got \(error)")
            }
            XCTAssertFalse(AddAccountErrorMessage.message(for: parseError).isEmpty)
        }
    }

    func testValidateManualEntryRejectsInvalidBase32Inline() {
        XCTAssertThrowsError(
            try validateManualEntry(
                otpType: .totp,
                issuer: "GitHub",
                account: "alex",
                secretBase32: "not-valid-base32!!!",
                algorithm: .sha1,
                digits: 6,
                periodSecs: 30,
                counter: nil
            )
        ) { error in
            guard let parseError = error as? FfiParseError, case .InvalidSecret = parseError else {
                return XCTFail("expected .InvalidSecret, got \(error)")
            }
        }
    }

    func testValidateManualEntryAcceptsASpacedLowercaseUnpaddedSecret() throws {
        // FR-AC-2: "Spaces, lower case and missing padding are accepted."
        let draft = try validateManualEntry(
            otpType: .totp,
            issuer: "GitHub",
            account: "alex",
            secretBase32: "jbsw y3dp ehpk 3pxp",
            algorithm: .sha1,
            digits: 6,
            periodSecs: 30,
            counter: nil
        )
        XCTAssertEqual(draft.secretBase32, "JBSWY3DPEHPK3PXP")
    }
}
