//
//  EntryFieldLimitCoreTests.swift
//  FerrumAuthenticatorTests
//
//  `EntryFieldLimit` against the real core, through the same bindings the
//  app calls. Three things are held here:
//
//  1. **The four texts.** The core refuses an over-long field with one of
//     four fixed texts, and the shell tells them apart by comparing the
//     whole text. Each is got out of the real core below — a 256-character
//     issuer through `validateManualEntry`, and so on — so a change of
//     wording in the core fails here instead of quietly turning "the
//     account name is too long" back into "that doesn't look like a valid
//     link".
//  2. **The same count.** A form must not refuse what the core would take,
//     nor let through what the core refuses. For names made of every kind
//     of character, and keys typed every way a key is typed, the form's
//     verdict and the core's are compared one below, at and one above the
//     limit.
//  3. **An edit.** On a vault from before the limits
//     (`OverLimitVaultFixture`), the form's verdict on an edit is compared
//     with what `updateEntry` really does with it.
//
//  Invariant I3 holds in the tests too: nothing here decodes a key or reads
//  a link. Strings go to the core, and what comes back is compared.
//

import XCTest
@testable import FerrumAuthenticator

final class EntryFieldLimitCoreTests: XCTestCase {

    private var temporaryDirectories: [URL] = []

    override func tearDownWithError() throws {
        for directory in temporaryDirectories {
            try? FileManager.default.removeItem(at: directory)
        }
        temporaryDirectories = []
        try super.tearDownWithError()
    }

    // MARK: Helpers

    /// 640 bytes of key in its stored spelling: 1,024 characters.
    private let longestKey = String(repeating: "GEZDGNBVGY3TQOJQ", count: 64)

    private func typed(issuer: String? = "Example", account: String = "alice", secretKey: String = "JBSWY3DPEHPK3PXP") -> Result<FfiEntryDraft, Error> {
        Result {
            try validateManualEntry(
                otpType: .totp, issuer: issuer, account: account, secretBase32: secretKey,
                algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
            )
        }
    }

    /// The field the core named when it refused `result` for length, or
    /// `nil` if it took it or refused it for some other reason.
    private func fieldRefusedForLength<Value>(_ result: Result<Value, Error>) -> EntryFieldLimit? {
        guard case .failure(let error) = result else { return nil }
        if case .Malformed(let text)? = error as? FfiParseError {
            return EntryFieldLimit.named(inCoreRefusal: text)
        }
        if case .Malformed(let text)? = error as? FfiVaultError {
            return EntryFieldLimit.named(inCoreRefusal: text)
        }
        return nil
    }

    private func isTaken<Value>(_ result: Result<Value, Error>) -> Bool {
        if case .success = result { return true }
        return false
    }

    /// `count` scalar values, made of `unit` repeated and filled up with
    /// `a` where `unit` does not divide it.
    private func text(of count: Int, madeOf unit: String) -> String {
        let perUnit = unit.unicodeScalars.count
        return String(repeating: unit, count: count / perUnit) + String(repeating: "a", count: count % perUnit)
    }

    private func newVault() throws -> VaultHandle {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("EntryFieldLimitCoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        temporaryDirectories.append(directory)
        return try VaultHandle(
            path: directory.appendingPathComponent("vault.ferrumvault").path,
            vaultKey: OverLimitVaultFixture.vaultKey
        )
    }

    private func openFixture() throws -> VaultHandle {
        let (handle, directory) = try OverLimitVaultFixture.openInTemporaryDirectory()
        temporaryDirectories.append(directory)
        return handle
    }

    // MARK: 1. The four texts, out of the real core

    func testATypedEntryOverALimitIsRefusedWithTheTextThisShellRecognises() {
        // The exact texts, written out once more here on purpose: this is
        // the test that fails if the core's wording moves.
        XCTAssertThrowsError(try typed(issuer: String(repeating: "i", count: 256)).get()) { error in
            XCTAssertEqual(error as? FfiParseError, .Malformed("the issuer is longer than 255 characters"))
        }
        XCTAssertThrowsError(try typed(account: String(repeating: "a", count: 256)).get()) { error in
            XCTAssertEqual(error as? FfiParseError, .Malformed("the account name is longer than 255 characters"))
        }
        XCTAssertThrowsError(try typed(secretKey: longestKey + "GE").get()) { error in
            XCTAssertEqual(
                error as? FfiParseError,
                .Malformed("the secret is longer than 1,024 Base32 characters (640 bytes)")
            )
        }

        XCTAssertEqual(fieldRefusedForLength(typed(issuer: String(repeating: "i", count: 256))), .issuer)
        XCTAssertEqual(fieldRefusedForLength(typed(account: String(repeating: "a", count: 256))), .account)
        XCTAssertEqual(fieldRefusedForLength(typed(secretKey: longestKey + "GE")), .secretKey)
        // At the limits all three are taken, together.
        XCTAssertTrue(isTaken(typed(
            issuer: String(repeating: "i", count: 255), account: String(repeating: "a", count: 255), secretKey: longestKey
        )))
    }

    func testAScannedCodeOrALinkOverALimitIsRefusedWithTheSameTexts() {
        func scanned(label: String, more: String = "", secretKey: String = "JBSWY3DPEHPK3PXP") -> Result<FfiEntryDraft, Error> {
            Result { try parseOtpauth(uri: "otpauth://totp/\(label)?secret=\(secretKey)\(more)") }
        }
        let over = String(repeating: "a", count: 256)
        let atTheLimit = String(repeating: "a", count: 255)

        XCTAssertEqual(fieldRefusedForLength(scanned(label: over)), .account)
        XCTAssertEqual(fieldRefusedForLength(scanned(label: "alice", more: "&issuer=\(over)")), .issuer)
        XCTAssertEqual(fieldRefusedForLength(scanned(label: "\(over):alice")), .issuer)
        XCTAssertEqual(fieldRefusedForLength(scanned(label: "alice", secretKey: longestKey + "GE")), .secretKey)

        XCTAssertTrue(isTaken(scanned(label: atTheLimit)))
        XCTAssertTrue(isTaken(scanned(label: "alice", more: "&issuer=\(atTheLimit)")))
        XCTAssertTrue(isTaken(scanned(label: "alice", secretKey: longestKey)))

        // And what the Add account screen and a tapped link then say.
        XCTAssertThrowsError(try scanned(label: over).get()) { error in
            guard let parseError = error as? FfiParseError else { return XCTFail("\(error)") }
            XCTAssertEqual(
                AddAccountErrorMessage.message(for: parseError),
                "This code's account name is too long for Ferrum (255 characters at most)."
            )
        }
    }

    func testSavingAnAccountOrAnEditOverALimitIsRefusedWithTheSameTexts() throws {
        let vault = try newVault()
        func draft(issuer: String?, account: String, secretKey: String = "JBSWY3DPEHPK3PXP") -> FfiEntryDraft {
            FfiEntryDraft(
                otpType: .totp, issuer: issuer, account: account, secretBase32: secretKey,
                algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
            )
        }
        func added(_ draft: FfiEntryDraft) -> Result<FfiEntry, Error> { Result { try vault.addEntry(draft: draft) } }

        // Both shells only ever save a draft the core itself made, which
        // has passed all of this already. Whatever is passed, it holds.
        XCTAssertEqual(fieldRefusedForLength(added(draft(issuer: String(repeating: "i", count: 256), account: "a"))), .issuer)
        XCTAssertEqual(fieldRefusedForLength(added(draft(issuer: nil, account: String(repeating: "a", count: 256)))), .account)
        XCTAssertEqual(fieldRefusedForLength(added(draft(issuer: nil, account: "a", secretKey: longestKey + "GE"))), .secretKey)
        XCTAssertEqual(try vault.listEntries().count, 0, "nothing was saved by a refused add")

        let entry = try vault.addEntry(draft: draft(issuer: "Example", account: "alice"))
        func edited(issuer: String?, account: String, note: String?) -> Result<FfiEntry, Error> {
            Result { try vault.updateEntry(id: entry.id, issuer: issuer, account: account, note: note) }
        }
        XCTAssertThrowsError(try edited(issuer: "Example", account: "alice", note: String(repeating: "n", count: 4_097)).get()) { error in
            XCTAssertEqual(error as? FfiVaultError, .Malformed("the note is longer than 4,096 characters"))
            XCTAssertEqual(
                VaultFailureMessage.message(for: error, otherwise: VaultFailureMessage.couldNotSaveChange),
                "The note is too long for Ferrum (4,096 characters at most)."
            )
        }
        XCTAssertThrowsError(try edited(issuer: String(repeating: "i", count: 256), account: "alice", note: nil).get()) { error in
            XCTAssertEqual(error as? FfiVaultError, .Malformed("the issuer is longer than 255 characters"))
        }
        XCTAssertThrowsError(try edited(issuer: "Example", account: String(repeating: "a", count: 256), note: nil).get()) { error in
            XCTAssertEqual(error as? FfiVaultError, .Malformed("the account name is longer than 255 characters"))
        }
        XCTAssertEqual(try vault.listEntries(), [entry], "nothing was changed by a refused edit")

        // At the limits, counted in characters of four bytes each.
        let saved = try edited(
            issuer: String(repeating: "\u{1F44D}", count: 255),
            account: String(repeating: "\u{6771}", count: 255),
            note: String(repeating: "\u{1F44D}", count: 4_096)
        ).get()
        XCTAssertEqual(saved.note?.unicodeScalars.count, 4_096)
    }

    // MARK: 2. The same count

    func testANameIsOverTheLimitForTheFormExactlyWhenTheCoreRefusesIt() {
        // One scalar value, two, seven — and each is one "letter" to
        // `String.count`, which is why that is not the measure.
        let units = [
            "a", "\u{E9}", "e\u{301}", "\u{6771}", "\u{1F44D}", "\u{1F1EB}\u{1F1F7}",
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}", " ", "=", "\u{A0}",
        ]
        for unit in units {
            for length in [254, 255, 256, 257] {
                // (A name has to have something in it besides spaces.)
                let name = "x" + text(of: length - 1, madeOf: unit)
                XCTAssertEqual(name.unicodeScalars.count, length)
                let label = "\(unit.unicodeScalars.map { String($0.value, radix: 16) }) × \(length)"

                let asIssuer = typed(issuer: name)
                XCTAssertEqual(
                    EntryFieldLimit.fieldsOverLimit(issuer: name, account: "alice", secretKey: "JBSWY3DPEHPK3PXP"),
                    fieldRefusedForLength(asIssuer).map { [$0] } ?? [],
                    "issuer \(label)"
                )
                XCTAssertEqual(isTaken(asIssuer), length <= 255, "issuer \(label)")

                let asAccount = typed(account: name)
                XCTAssertEqual(
                    EntryFieldLimit.fieldsOverLimit(issuer: "Example", account: name, secretKey: "JBSWY3DPEHPK3PXP"),
                    fieldRefusedForLength(asAccount).map { [$0] } ?? [],
                    "account \(label)"
                )
                XCTAssertEqual(isTaken(asAccount), length <= 255, "account \(label)")
            }
        }
    }

    func testABlankIssuerOfAnyLengthIsHandedOverAsNoIssuerAndTaken() throws {
        // 300 spaces in the issuer field: the form hands the core "no
        // issuer", the core takes it, and the form shows no message.
        let blank = String(repeating: " ", count: 300)
        XCTAssertEqual(EntryFieldLimit.fieldsOverLimit(issuer: blank, account: "alice", secretKey: "MY"), [])
        let draft = try typed(issuer: EntryFieldLimit.optionalText(blank)).get()
        XCTAssertNil(draft.issuer)
    }

    func testAKeyIsOverTheLimitForTheFormExactlyWhenTheCoreRefusesIt() {
        func grouped(_ key: String, by separator: String) -> String {
            var out = ""
            for (index, letter) in key.enumerated() {
                if index > 0, index % 4 == 0 { out += separator }
                out.append(letter)
            }
            return out
        }
        // 635, 640, 641 and 645 bytes of key: 1,016, 1,024, 1,026 and
        // 1,032 characters as stored.
        let keys: [(stored: String, taken: Bool)] = [
            (String(longestKey.dropLast(8)), true),
            (longestKey, true),
            (longestKey + "GE", false),
            (longestKey + "GEZDGNBV", false),
        ]
        for (stored, taken) in keys {
            let padding = String(repeating: "=", count: (8 - stored.count % 8) % 8)
            let spellings = [
                stored,
                stored.lowercased(),
                grouped(stored, by: " "),
                grouped(stored.lowercased(), by: " "),
                grouped(stored, by: "\n"),
                grouped(stored, by: "\t"),
                grouped(stored, by: "\u{A0}"),
                grouped(stored, by: "\u{2009}"),
                grouped(stored, by: "\u{3000}"),
                "  \(stored)\r\n",
                stored + padding,
                grouped(stored.lowercased(), by: "  ") + padding + " ",
            ]
            for (index, spelling) in spellings.enumerated() {
                let label = "\(stored.count) characters, spelling \(index)"
                let result = typed(secretKey: spelling)
                XCTAssertEqual(isTaken(result), taken, label)
                XCTAssertEqual(
                    EntryFieldLimit.fieldsOverLimit(issuer: "Example", account: "alice", secretKey: spelling),
                    taken ? [] : [.secretKey],
                    label
                )
                XCTAssertEqual(fieldRefusedForLength(result), taken ? nil : .secretKey, label)
                if case .success(let draft) = result {
                    XCTAssertEqual(draft.secretBase32, stored, "what is stored is the key without the spelling")
                }
            }
        }
    }

    func testEveryCharacterTheCoreStripsFromAKeyIsOneTheFieldDoesNotCount() {
        // A key with one more character in the middle is still the same
        // key to the core exactly when that character is whitespace to it.
        // Every code point up to U+30FF — which takes in all twenty-five
        // the list has — and a few beyond that look like candidates.
        func coreStrips(_ scalar: Unicode.Scalar) -> Bool {
            var key = "JBSWY3DP"
            key.unicodeScalars.append(scalar)
            key += "EHPK3PXP"
            guard case .success(let draft) = typed(secretKey: key) else { return false }
            return draft.secretBase32 == "JBSWY3DPEHPK3PXP"
        }
        var stripped = 0
        let beyond: [UInt32] = [0xFEFF, 0xFFA0, 0x1D159, 0xE0020, 0xE0001]
        for value in Array(UInt32(0)...0x30FF) + beyond {
            guard let scalar = Unicode.Scalar(value) else { continue }
            let strips = coreStrips(scalar)
            if strips { stripped += 1 }
            if strips != EntryFieldLimit.isWhitespaceToTheCore(scalar) {
                XCTFail("U+\(String(value, radix: 16, uppercase: true)): the core strips it: \(strips)")
            }
        }
        XCTAssertEqual(stripped, 25)
        // And padding, which the field also leaves out, is not something
        // the core counts toward the 640 bytes either.
        XCTAssertTrue(isTaken(typed(secretKey: "MZXW6===")))
    }

    func testKnownDifferenceAKeySpelledAsManyPaddedBlocksIsTakenByTheCoreAndRefusedByTheField() {
        // The one place the field is stricter than the core, kept here so
        // that it is known rather than found. Padded Base32 blocks written
        // one after another decode block by block: 513 × "MY======" is
        // 1,026 letters and 513 bytes, and the core takes it. The field
        // counts 1,026 letters and says the key is too long. Telling the
        // two apart needs the key decoded — the core's job (I3) — and no
        // setup key is ever written this way. If this test fails, one side
        // has changed; decide again which is right.
        let blocks = String(repeating: "MY======", count: 513)
        XCTAssertTrue(isTaken(typed(secretKey: blocks)), "the core takes it")
        XCTAssertEqual(
            EntryFieldLimit.fieldsOverLimit(issuer: "", account: "alice", secretKey: blocks),
            [.secretKey],
            "the field does not"
        )
        // The other way round never happens: within the field's limit, the
        // core never refuses for length.
        let within = String(repeating: "MY======", count: 512)
        XCTAssertEqual(EntryFieldLimit.fieldsOverLimit(issuer: "", account: "alice", secretKey: within), [])
        XCTAssertTrue(isTaken(typed(secretKey: within)))
    }

    // MARK: 3. An edit, on a vault from before the limits

    func testAVaultFromBeforeTheLimitsOpensWithItsLongFieldsWhole() throws {
        let vault = try openFixture()
        let entries = try vault.listEntries()
        XCTAssertEqual(entries.count, 2)
        let long = try XCTUnwrap(entries.first { $0.id == OverLimitVaultFixture.overLimitEntryID })
        XCTAssertTrue(EntryFieldLimit.isSameText(long.issuer, OverLimitVaultFixture.storedIssuer))
        XCTAssertTrue(EntryFieldLimit.isSameText(long.account, OverLimitVaultFixture.storedAccount))
        XCTAssertTrue(EntryFieldLimit.isSameText(long.note, OverLimitVaultFixture.storedNote))
        XCTAssertTrue(EntryFieldLimit.issuer.isTooLong(long.issuer))
        XCTAssertTrue(EntryFieldLimit.account.isTooLong(long.account))
        XCTAssertTrue(EntryFieldLimit.note.isTooLong(long.note))
        XCTAssertNoThrow(try vault.currentCode(entryId: long.id))
    }

    func testAnEditIsRefusedByTheFormExactlyWhenTheCoreRefusesIt() throws {
        let storedIssuer = OverLimitVaultFixture.storedIssuer
        let storedAccount = OverLimitVaultFixture.storedAccount
        let storedNote = OverLimitVaultFixture.storedNote

        // What is typed into the three fields of Edit account. The first
        // of each list is the field left as it was.
        let issuers = [
            storedIssuer,
            "e\u{301}" + storedIssuer.dropFirst(),          // equal to Swift's `==`, a different text
            String(storedIssuer.dropLast()),                // shortened to 255
            storedIssuer + "!",
            String(repeating: "x", count: 256),
            String(repeating: "\u{1F44D}", count: 255),
            "Short",
            "",
            "   ",
        ]
        let accounts = [
            storedAccount,
            String(repeating: "b", count: 256),
            String(storedAccount.dropLast()),
            String(repeating: "\u{1F1EB}\u{1F1F7}", count: 128),    // 128 flags: 256 characters
            "renamed",
        ]
        let notes = [
            storedNote,
            String(repeating: "m", count: 4_097),
            String(storedNote.dropLast()),
            storedNote + "\n",
            String(repeating: "\u{1F44D}", count: 4_096),
            "a short note",
            "",
        ]
        struct Edit {
            let issuer: String
            let account: String
            let note: String
        }
        var edits: [Edit] = []
        edits += issuers.map { Edit(issuer: $0, account: storedAccount, note: storedNote) }
        edits += accounts.map { Edit(issuer: storedIssuer, account: $0, note: storedNote) }
        edits += notes.map { Edit(issuer: storedIssuer, account: storedAccount, note: $0) }
        edits += [
            Edit(issuer: "Short", account: "renamed", note: "a short note"),
            Edit(issuer: issuers[4], account: accounts[1], note: notes[1]),
            Edit(issuer: storedIssuer, account: accounts[1], note: notes[1]),
            Edit(issuer: "Short", account: "renamed", note: notes[1]),
        ]

        var accepted = 0
        var refused = 0
        for edit in edits {
            // A fresh copy of the vault for every edit: each is judged
            // against the account as the file holds it.
            let vault = try openFixture()
            let expected = EntryFieldLimit.fieldsRefused(
                issuer: edit.issuer, account: edit.account, note: edit.note,
                storedIssuer: storedIssuer, storedAccount: storedAccount, storedNote: storedNote
            )
            let issuer = EntryFieldLimit.optionalText(edit.issuer)
            let note = EntryFieldLimit.optionalText(edit.note)
            let result = Result {
                try vault.updateEntry(
                    id: OverLimitVaultFixture.overLimitEntryID, issuer: issuer, account: edit.account, note: note
                )
            }
            let label = "issuer \(edit.issuer.unicodeScalars.count), account \(edit.account.unicodeScalars.count), "
                + "note \(edit.note.unicodeScalars.count) characters"

            switch result {
            case .success(let saved):
                accepted += 1
                XCTAssertEqual(expected, [], "the core took an edit the form would refuse: \(label)")
                XCTAssertTrue(EntryFieldLimit.isSameText(saved.issuer, issuer), label)
                XCTAssertTrue(EntryFieldLimit.isSameText(saved.account, edit.account), label)
                XCTAssertTrue(EntryFieldLimit.isSameText(saved.note, note), label)
            case .failure:
                refused += 1
                // The core names the first field it refuses, in the order
                // the form lists them.
                XCTAssertEqual(fieldRefusedForLength(result), expected.first, "the form would have let through: \(label)")
                XCTAssertFalse(expected.isEmpty, label)
            }
        }
        // Both happened, or the comparison compared nothing.
        XCTAssertGreaterThanOrEqual(accepted, 10)
        XCTAssertGreaterThanOrEqual(refused, 10)
    }

    func testOtherFieldsOfAnAccountWithLongFieldsCanBeEditedAndALongFieldShortened() throws {
        // The owner's requirement in one walk, on one vault.
        let vault = try openFixture()
        let id = OverLimitVaultFixture.overLimitEntryID
        let storedIssuer = OverLimitVaultFixture.storedIssuer
        let storedNote = OverLimitVaultFixture.storedNote

        // Rename it; the long issuer and note go back as they are.
        var entry = try vault.updateEntry(id: id, issuer: storedIssuer, account: "renamed", note: storedNote)
        XCTAssertEqual(entry.account, "renamed")
        XCTAssertEqual(entry.note?.unicodeScalars.count, 4_097, "nothing was cut")

        // The note cannot be changed to another note that is too long…
        XCTAssertThrowsError(
            try vault.updateEntry(id: id, issuer: storedIssuer, account: "renamed", note: String(storedNote.dropLast()) + "!")
        ) { error in
            XCTAssertEqual(error as? FfiVaultError, .Malformed("the note is longer than 4,096 characters"))
        }
        // …but it can be shortened, and then so can the issuer.
        entry = try vault.updateEntry(id: id, issuer: storedIssuer, account: "renamed", note: "a short note")
        entry = try vault.updateEntry(id: id, issuer: "Issuer", account: "renamed", note: "a short note")
        XCTAssertEqual([entry.issuer, entry.note], ["Issuer", "a short note"])
    }
}
