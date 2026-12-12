//
//  EntryFieldLimitTests.swift
//  FerrumAuthenticatorTests
//
//  The length limits as Enter setup key and Edit account apply them
//  (`EntryFieldLimit`), without the core: what a character is, what counts
//  in a secret key, when an edit is refused, what each form is told, and
//  which of the core's texts are recognised. That the counting *is* the
//  core's is `EntryFieldLimitCoreTests`' half, against the real core.
//

import XCTest
@testable import FerrumAuthenticator

final class EntryFieldLimitTests: XCTestCase {

    /// `count` scalar values, made of `unit` repeated and filled up with
    /// `a` where `unit` does not divide it.
    private func text(of count: Int, madeOf unit: String) -> String {
        let perUnit = unit.unicodeScalars.count
        let whole = String(repeating: unit, count: count / perUnit)
        return whole + String(repeating: "a", count: count % perUnit)
    }

    // MARK: The limits themselves

    func testTheLimitsAreTheOnesTheFormatGives() {
        XCTAssertEqual(EntryFieldLimit.issuer.maximum, 255)
        XCTAssertEqual(EntryFieldLimit.account.maximum, 255)
        XCTAssertEqual(EntryFieldLimit.note.maximum, 4_096)
        XCTAssertEqual(EntryFieldLimit.secretKey.maximum, 1_024)
        XCTAssertEqual(EntryFieldLimit.allCases, [.issuer, .account, .note, .secretKey])
    }

    // MARK: A character is one Unicode scalar value

    func testAFieldIsWithinItsLimitAtTheLimitAndOverItOneCharacterLater() {
        for field in [EntryFieldLimit.issuer, .account, .note] {
            let limit = field.maximum
            XCTAssertFalse(field.isTooLong(""))
            XCTAssertFalse(field.isTooLong(String(repeating: "a", count: limit)), "\(field)")
            XCTAssertTrue(field.isTooLong(String(repeating: "a", count: limit + 1)), "\(field)")
            XCTAssertEqual(field.count(of: String(repeating: "a", count: limit + 1)), limit + 1)
        }
    }

    func testWhatAPersonCallsOneLetterCanBeSeveralCharacters() {
        // `String.count` — grapheme clusters — is the wrong measure: each
        // of these is one "letter" on screen and more than one character
        // to the core.
        let flag = "\u{1F1EB}\u{1F1F7}"                         // 2 scalar values
        let accented = "e\u{301}"                               // 2
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}" // 7
        XCTAssertEqual([flag.count, accented.count, family.count], [1, 1, 1])
        XCTAssertEqual(EntryFieldLimit.issuer.count(of: flag), 2)
        XCTAssertEqual(EntryFieldLimit.issuer.count(of: accented), 2)
        XCTAssertEqual(EntryFieldLimit.issuer.count(of: family), 7)

        // 128 flags look like 128 letters and are 256 characters: over.
        let flags = String(repeating: flag, count: 128)
        XCTAssertEqual(flags.count, 128)
        XCTAssertTrue(EntryFieldLimit.issuer.isTooLong(flags))
        XCTAssertTrue(EntryFieldLimit.account.isTooLong(flags))
        // 37 families look like 37 letters and are 259 characters: over.
        XCTAssertTrue(EntryFieldLimit.account.isTooLong(String(repeating: family, count: 37)))
        XCTAssertFalse(EntryFieldLimit.account.isTooLong(String(repeating: family, count: 36)))

        for unit in [flag, accented, family] {
            XCTAssertFalse(EntryFieldLimit.issuer.isTooLong(text(of: 255, madeOf: unit)), unit)
            XCTAssertTrue(EntryFieldLimit.issuer.isTooLong(text(of: 256, madeOf: unit)), unit)
        }
    }

    func testACharacterIsNotAByteAndNotAUTF16Unit() {
        // One scalar value each, however many bytes or UTF-16 units.
        for one in ["\u{E9}", "\u{6771}", "\u{1F44D}"] {
            let atTheLimit = String(repeating: one, count: 255)
            XCTAssertGreaterThan(atTheLimit.utf8.count, 255)
            XCTAssertFalse(EntryFieldLimit.issuer.isTooLong(atTheLimit), one)
            XCTAssertTrue(EntryFieldLimit.issuer.isTooLong(atTheLimit + one), one)
        }
        let thumbs = String(repeating: "\u{1F44D}", count: 4_096)
        XCTAssertEqual(thumbs.utf16.count, 8_192)
        XCTAssertFalse(EntryFieldLimit.note.isTooLong(thumbs))
        XCTAssertTrue(EntryFieldLimit.note.isTooLong(thumbs + "!"))
    }

    func testNothingIsTrimmedOrNormalisedBeforeCounting() {
        let full = String(repeating: "a", count: 255)
        XCTAssertTrue(EntryFieldLimit.account.isTooLong(full + " "))
        XCTAssertTrue(EntryFieldLimit.account.isTooLong(" " + full))
        XCTAssertTrue(EntryFieldLimit.note.isTooLong(String(repeating: "n", count: 4_096) + "\n"))
        // `é` in one code point is one character; in two, two.
        XCTAssertFalse(EntryFieldLimit.issuer.isTooLong(String(repeating: "a", count: 254) + "\u{E9}"))
        XCTAssertTrue(EntryFieldLimit.issuer.isTooLong(String(repeating: "a", count: 254) + "e\u{301}"))
    }

    func testAnAbsentFieldIsNeverTooLong() {
        let absent: String? = nil
        for field in EntryFieldLimit.allCases {
            XCTAssertFalse(field.isTooLong(absent))
        }
        XCTAssertTrue(EntryFieldLimit.issuer.isTooLong(Optional(String(repeating: "a", count: 256))))
    }

    func testCountingStopsEarlyAndStillGivesTheSameAnswerOnAVeryLongText() {
        let megabyte = String(repeating: "a", count: 1_000_000)
        for field in EntryFieldLimit.allCases {
            XCTAssertTrue(field.isTooLong(megabyte))
        }
        XCTAssertFalse(EntryFieldLimit.secretKey.isTooLong(String(repeating: " ", count: 1_000_000)))
    }

    // MARK: The secret key: what counts is what is stored

    private let sixteen = "GEZDGNBVGY3TQOJQ"

    func testAKeyCountsTheCharactersThatAreNeitherWhitespaceNorPadding() {
        let stored = String(repeating: sixteen, count: 64)
        XCTAssertEqual(stored.count, 1_024)
        XCTAssertFalse(EntryFieldLimit.secretKey.isTooLong(stored))
        XCTAssertTrue(EntryFieldLimit.secretKey.isTooLong(stored + "GE"))
        XCTAssertTrue(EntryFieldLimit.secretKey.isTooLong(stored + "G"))

        // As a person types it: lower case, a space after every fourth
        // letter — 1,279 characters of field for 1,024 of key.
        var typed = ""
        for (index, letter) in stored.lowercased().enumerated() {
            if index > 0, index % 4 == 0 { typed.append(" ") }
            typed.append(letter)
        }
        XCTAssertEqual(typed.count, 1_279)
        XCTAssertEqual(EntryFieldLimit.secretKey.count(of: typed), 1_024)
        XCTAssertFalse(EntryFieldLimit.secretKey.isTooLong(typed))
        XCTAssertTrue(EntryFieldLimit.secretKey.isTooLong(typed + " ge"))

        // Padding is not stored either.
        let padded = String(repeating: sixteen, count: 63) + "GEZDGNBVGY3TQ==="
        XCTAssertEqual(EntryFieldLimit.secretKey.count(of: padded), 1_021)
        XCTAssertFalse(EntryFieldLimit.secretKey.isTooLong(stored + "======"))

        // Tabs, line breaks and the spaces a paste from a web page or a
        // PDF brings along.
        let pasted = "\t" + stored.prefix(512) + "\r\n" + stored.suffix(512) + "\u{A0}\u{2009}\u{3000}\n"
        XCTAssertFalse(EntryFieldLimit.secretKey.isTooLong(String(pasted)))
        XCTAssertEqual(EntryFieldLimit.secretKey.count(of: String(pasted)), 1_024)
    }

    func testAnythingElseInAKeyCountsEvenIfItIsNotALetterOfBase32() {
        // What is and is not Base32 is the core's to say (I3). Here a
        // character counts unless it is whitespace or `=`.
        let stored = String(repeating: sixteen, count: 64)
        for extra in ["-", "1", "\u{200B}", "\u{FEFF}", "\u{180E}", "\u{1F44D}", "\u{0}"] {
            XCTAssertTrue(EntryFieldLimit.secretKey.isTooLong(stored + extra), extra.unicodeScalars.map { String($0.value, radix: 16) }.joined())
        }
    }

    func testOnlyTheSecretKeyLeavesWhitespaceAndPaddingOut() {
        let spaces = String(repeating: " ", count: 256)
        let padding = String(repeating: "=", count: 256)
        XCTAssertTrue(EntryFieldLimit.issuer.isTooLong(spaces))
        XCTAssertTrue(EntryFieldLimit.account.isTooLong(padding))
        XCTAssertTrue(EntryFieldLimit.note.isTooLong(String(repeating: " ", count: 4_097)))
        XCTAssertFalse(EntryFieldLimit.secretKey.isTooLong(String(repeating: " =", count: 4_097)))
    }

    func testTheWhitespaceListIsUnicodesWhiteSpacePropertyAndNothingElse() {
        // The list is written out in `EntryFieldLimit`; this is the check
        // that it is the property, on the Unicode tables of the system
        // the tests run on. (That the core strips exactly these is in
        // `EntryFieldLimitCoreTests`.)
        var listed: [UInt32] = []
        for value in UInt32(0)...0x10FFFF {
            guard let scalar = Unicode.Scalar(value) else { continue }
            let inList = EntryFieldLimit.isWhitespaceToTheCore(scalar)
            if inList { listed.append(value) }
            if inList != scalar.properties.isWhitespace {
                XCTFail("U+\(String(value, radix: 16, uppercase: true)): listed \(inList), White_Space \(scalar.properties.isWhitespace)")
            }
        }
        XCTAssertEqual(listed, [
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680,
            0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A,
            0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
        ])
    }

    // MARK: An edit is refused only for a field it changes

    func testAFieldHandedBackAsStoredIsAcceptedHoweverLongItIs() {
        let long = String(repeating: "i", count: 300)
        XCTAssertTrue(EntryFieldLimit.issuer.allowsEdit(to: long, from: long))
        XCTAssertTrue(EntryFieldLimit.account.allowsEdit(to: long, from: long))
        let longNote = String(repeating: "n", count: 5_000)
        XCTAssertTrue(EntryFieldLimit.note.allowsEdit(to: longNote, from: longNote))
        XCTAssertTrue(EntryFieldLimit.note.allowsEdit(to: nil, from: nil))
    }

    func testAChangedFieldHasToBeWithinTheLimit() {
        let long = String(repeating: "i", count: 300)
        // Changed to another text that is too long: refused — also when
        // the new one is shorter than the old.
        XCTAssertFalse(EntryFieldLimit.issuer.allowsEdit(to: String(repeating: "j", count: 300), from: long))
        XCTAssertFalse(EntryFieldLimit.issuer.allowsEdit(to: String(long.dropLast(1)), from: long))
        XCTAssertFalse(EntryFieldLimit.issuer.allowsEdit(to: String(long.prefix(256)), from: long))
        XCTAssertFalse(EntryFieldLimit.issuer.allowsEdit(to: long + "!", from: long))
        // Shortened to the limit, or removed: accepted.
        XCTAssertTrue(EntryFieldLimit.issuer.allowsEdit(to: String(long.prefix(255)), from: long))
        XCTAssertTrue(EntryFieldLimit.issuer.allowsEdit(to: "Short", from: long))
        XCTAssertTrue(EntryFieldLimit.issuer.allowsEdit(to: nil, from: long))
        XCTAssertTrue(EntryFieldLimit.issuer.allowsEdit(to: "", from: long))
        // A field that was fine and is made too long: refused.
        XCTAssertFalse(EntryFieldLimit.account.allowsEdit(to: String(repeating: "a", count: 256), from: "alice"))
        XCTAssertFalse(EntryFieldLimit.note.allowsEdit(to: String(repeating: "n", count: 4_097), from: nil))
        XCTAssertTrue(EntryFieldLimit.note.allowsEdit(to: String(repeating: "n", count: 4_096), from: nil))
    }

    func testUnchangedMeansTheSameScalarValuesNotWhatSwiftCallsEqual() {
        // The core compares the stored text with the new one as they are.
        // Swift's `==` calls these two equal; they are not the same text,
        // and the core would measure — and refuse — the second.
        let stored = "\u{E9}" + String(repeating: "i", count: 255)
        let retyped = "e\u{301}" + String(repeating: "i", count: 255)
        XCTAssertTrue(stored == retyped, "the trap: equal to Swift")
        XCTAssertFalse(EntryFieldLimit.isSameText(stored, retyped))
        XCTAssertFalse(EntryFieldLimit.issuer.allowsEdit(to: retyped, from: stored))
        XCTAssertTrue(EntryFieldLimit.issuer.allowsEdit(to: stored, from: stored))

        XCTAssertTrue(EntryFieldLimit.isSameText(nil, nil))
        XCTAssertTrue(EntryFieldLimit.isSameText("", ""))
        XCTAssertFalse(EntryFieldLimit.isSameText(nil, ""), "an absent field and an empty one are different")
        XCTAssertFalse(EntryFieldLimit.isSameText("a", nil))
        XCTAssertFalse(EntryFieldLimit.isSameText("a", "a "))
    }

    // MARK: What the forms hand over, and what they are told

    func testAnOptionalFieldIsAbsentWhenBlankAndOtherwiseHandedOverWhole() {
        XCTAssertNil(EntryFieldLimit.optionalText(""))
        XCTAssertNil(EntryFieldLimit.optionalText("  \n\t "))
        XCTAssertEqual(EntryFieldLimit.optionalText(" GitHub "), " GitHub ", "nothing is trimmed off what is kept")
        XCTAssertEqual(EntryFieldLimit.optionalText("a"), "a")
    }

    func testEnterSetupKeyIsToldWhichFieldsAreOverInTheOrderItShowsThem() {
        let key = String(repeating: sixteen, count: 64)
        XCTAssertEqual(EntryFieldLimit.fieldsOverLimit(issuer: "", account: "", secretKey: ""), [])
        XCTAssertEqual(EntryFieldLimit.fieldsOverLimit(issuer: "GitHub", account: "alex", secretKey: "jbsw y3dp ehpk 3pxp"), [])
        XCTAssertEqual(
            EntryFieldLimit.fieldsOverLimit(
                issuer: String(repeating: "i", count: 255), account: String(repeating: "a", count: 255), secretKey: key
            ),
            []
        )
        XCTAssertEqual(
            EntryFieldLimit.fieldsOverLimit(issuer: String(repeating: "i", count: 256), account: "alex", secretKey: key),
            [.issuer]
        )
        XCTAssertEqual(
            EntryFieldLimit.fieldsOverLimit(issuer: "GitHub", account: String(repeating: "a", count: 256), secretKey: key),
            [.account]
        )
        XCTAssertEqual(
            EntryFieldLimit.fieldsOverLimit(issuer: "GitHub", account: "alex", secretKey: key + "GE"),
            [.secretKey]
        )
        XCTAssertEqual(
            EntryFieldLimit.fieldsOverLimit(
                issuer: String(repeating: "i", count: 300),
                account: String(repeating: "a", count: 300),
                secretKey: String(repeating: "A", count: 2_000)
            ),
            [.issuer, .account, .secretKey]
        )
    }

    func testAnIssuerOfNothingButSpacesIsHandedOverAsNoIssuerAndSoIsNotOver() {
        // The form hands a blank issuer to the core as "no issuer", which
        // the core takes: the limit is measured on what is handed over.
        let blank = String(repeating: " ", count: 300)
        XCTAssertNil(EntryFieldLimit.optionalText(blank))
        XCTAssertEqual(EntryFieldLimit.fieldsOverLimit(issuer: blank, account: "alex", secretKey: "MY"), [])
        // The account name is handed over as typed, and is measured as typed.
        XCTAssertEqual(EntryFieldLimit.fieldsOverLimit(issuer: "", account: blank, secretKey: "MY"), [.account])
    }

    func testEditAccountIsToldOnlyAboutFieldsTheEditWouldMakeTooLong() {
        let longIssuer = String(repeating: "i", count: 300)
        let longAccount = String(repeating: "a", count: 300)
        let longNote = String(repeating: "n", count: 5_000)
        func refused(_ issuer: String, _ account: String, _ note: String) -> [EntryFieldLimit] {
            EntryFieldLimit.fieldsRefused(
                issuer: issuer, account: account, note: note,
                storedIssuer: longIssuer, storedAccount: longAccount, storedNote: longNote
            )
        }
        // Nothing touched: every field is over its limit, none is refused.
        XCTAssertEqual(refused(longIssuer, longAccount, longNote), [])
        // Another field changed, the long ones left alone.
        XCTAssertEqual(refused(longIssuer, "renamed", longNote), [])
        // A long one changed to another long one.
        XCTAssertEqual(refused(longIssuer + "!", longAccount, longNote), [.issuer])
        XCTAssertEqual(refused(longIssuer, longAccount, String(longNote.dropLast())), [.note])
        XCTAssertEqual(refused("x" + longIssuer, "x" + longAccount, "x" + longNote), [.issuer, .account, .note])
        // Shortened, or cleared.
        XCTAssertEqual(refused("Issuer", "renamed", "a short note"), [])
        XCTAssertEqual(refused("", "renamed", ""), [])

        // An ordinary account: only a field that is made too long.
        XCTAssertEqual(
            EntryFieldLimit.fieldsRefused(
                issuer: "", account: "alex", note: String(repeating: "n", count: 4_097),
                storedIssuer: nil, storedAccount: "alex", storedNote: nil
            ),
            [.note]
        )
        XCTAssertEqual(
            EntryFieldLimit.fieldsRefused(
                issuer: "", account: "alex", note: "",
                storedIssuer: nil, storedAccount: "alex", storedNote: nil
            ),
            []
        )
    }

    // MARK: The sentence under a field

    func testEachFieldHasItsOwnPlainSentence() {
        XCTAssertEqual(EntryFieldLimit.issuer.tooLongMessage, "Issuer can be at most 255 characters.")
        XCTAssertEqual(EntryFieldLimit.account.tooLongMessage, "Account name can be at most 255 characters.")
        XCTAssertEqual(EntryFieldLimit.note.tooLongMessage, "Note can be at most 4,096 characters.")
        XCTAssertEqual(
            EntryFieldLimit.secretKey.tooLongMessage,
            "This key is too long. A setup key has at most 1,024 characters."
        )
    }

    // MARK: The core's refusals are recognised whole, or not at all

    func testTheFourFixedTextsAreRecognised() {
        XCTAssertEqual(EntryFieldLimit.named(inCoreRefusal: "the issuer is longer than 255 characters"), .issuer)
        XCTAssertEqual(EntryFieldLimit.named(inCoreRefusal: "the account name is longer than 255 characters"), .account)
        XCTAssertEqual(EntryFieldLimit.named(inCoreRefusal: "the note is longer than 4,096 characters"), .note)
        XCTAssertEqual(
            EntryFieldLimit.named(inCoreRefusal: "the secret is longer than 1,024 Base32 characters (640 bytes)"),
            .secretKey
        )
    }

    func testAnythingButTheWholeTextIsNotRecognised() {
        let nearMisses = [
            "",
            "the issuer is longer than 255 characters.",
            " the issuer is longer than 255 characters",
            "The issuer is longer than 255 characters",
            "the issuer is longer than 256 characters",
            "the issuer is longer than 255 characters\n",
            "line 3: the account name is longer than 255 characters",
            "the account name is longer than 255 characters (alice@example.com)",
            "the note is longer than 4096 characters",
            "the secret is longer than 1,024 Base32 characters",
            "the secret is longer than 1,024 Base32 characters (640 bytes) JBSWY3DPEHPK3PXP",
            "bad uri",
            "the import is larger than the 8 MiB limit",
        ]
        for text in nearMisses {
            XCTAssertNil(EntryFieldLimit.named(inCoreRefusal: text), text)
        }
    }
}
