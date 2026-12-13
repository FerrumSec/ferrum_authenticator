//
//  ImportChoicesTests.swift
//  FerrumAuthenticatorTests
//
//  Everything about "Choose which to keep" that is not drawing
//  (`ImportChoices.swift`), without the core: the choices and their
//  defaults, the rows — built from what the core says differs and from
//  nothing else — every sentence the screen shows, and what a resolve that
//  failed turns into. What the real core does with the choices is
//  `ImportChoicesCoreTests`' half.
//

import XCTest
@testable import FerrumAuthenticator

final class ImportChoicesTests: XCTestCase {

    // MARK: Helpers

    private func settings(
        _ type: FfiOtpType = .totp,
        _ algorithm: FfiAlgorithm = .sha1,
        digits: UInt32 = 6,
        period: UInt64? = 30,
        counter: UInt64? = nil
    ) -> FfiConflictSettings {
        FfiConflictSettings(otpType: type, algorithm: algorithm, digits: digits, periodSecs: period, counter: counter)
    }

    private func conflict(
        issuer: String? = "Demo Cloud",
        account: String = "alex-dev",
        onPhone: FfiConflictSettings,
        inFile: FfiConflictSettings,
        differs: [FfiConflictField],
        fileNote: String? = nil
    ) -> FfiImportConflict {
        FfiImportConflict(
            entryId: "entry-1", issuer: issuer, account: account,
            onPhone: onPhone, inFile: inFile, differs: differs, fileNote: fileNote
        )
    }

    private func forecast(_ add: UInt32, _ skip: UInt32) -> FfiImportForecast {
        FfiImportForecast(toAdd: add, toSkip: skip)
    }

    /// The phone's entry a conflict is about, as the list holds it.
    private func phone(
        issuer: String? = "Demo Cloud", account: String = "alex-dev", note: String? = nil, id: String = "entry-1"
    ) -> FfiEntry {
        FfiEntry(
            id: id, otpType: .totp, issuer: issuer, account: account, algorithm: .sha1, digits: 6,
            periodSecs: 30, counter: nil, note: note, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
        )
    }

    // MARK: The choices

    func testEveryAccountStartsOnThisIPhone() {
        let selection = ImportChoiceSelection(questions: 4)
        XCTAssertEqual(selection.choices, [.keepPhone, .keepPhone, .keepPhone, .keepPhone])
        XCTAssertEqual(ImportChoiceSelection(questions: 0).choices, [])
        for index in 0..<4 {
            XCTAssertEqual(selection.choice(at: index), .keepPhone)
        }
    }

    func testAChoiceIsSetForOneAccountAndTheOthersStay() {
        var selection = ImportChoiceSelection(questions: 3)
        selection.choose(.keepBoth, at: 1)
        XCTAssertEqual(selection.choices, [.keepPhone, .keepBoth, .keepPhone])
        selection.choose(.useFile, at: 2)
        selection.choose(.useFile, at: 1)
        XCTAssertEqual(selection.choices, [.keepPhone, .useFile, .useFile])
        selection.choose(.keepPhone, at: 2)
        XCTAssertEqual(selection.choices, [.keepPhone, .useFile, .keepPhone])
    }

    func testAChoiceForAnAccountThatIsNotThereChangesNothing() {
        var selection = ImportChoiceSelection(questions: 2)
        selection.choose(.keepBoth, at: 2)
        selection.choose(.keepBoth, at: -1)
        XCTAssertEqual(selection.choices, [.keepPhone, .keepPhone], "still one choice per question")
        XCTAssertEqual(selection.choice(at: 7), .keepPhone)
    }

    func testSetAllSetsEveryAccountAndAnAccountCanStillBeChangedAfterwards() {
        var selection = ImportChoiceSelection(questions: 3)
        selection.choose(.useFile, at: 0)
        for choice in [FfiConflictChoice.keepBoth, .useFile, .keepPhone] {
            selection.setAll(choice)
            XCTAssertEqual(selection.choices, [choice, choice, choice])
        }
        selection.setAll(.keepBoth)
        selection.choose(.keepPhone, at: 1)
        XCTAssertEqual(selection.choices, [.keepBoth, .keepPhone, .keepBoth])
        XCTAssertEqual(selection.choices.count, 3, "set all never changes how many choices are sent")
    }

    func testTheThreeChoicesAreOfferedInTheDesignsOrderAndWords() {
        XCTAssertEqual(ImportChoicesText.choicesInOrder, [.keepPhone, .useFile, .keepBoth])
        XCTAssertEqual(
            ImportChoicesText.choicesInOrder.map(ImportChoicesText.label(for:)),
            ["This iPhone", "The file", "Keep both"]
        )
    }

    // MARK: The rows: what `differs` names, and nothing else

    func testOnlyTheFieldsTheCoreNamesBecomeRowsInTheOrderGiven() {
        // Everything differs between the two sides; the core named two.
        let both = conflict(
            onPhone: settings(.totp, .sha1, digits: 6, period: 30),
            inFile: settings(.totp, .sha512, digits: 8, period: 60),
            differs: [.digits, .algorithm]
        )
        let rows = ImportChoicesText.rows(for: both, onPhone: phone(note: "a note on the phone"))
        XCTAssertEqual(rows.map(\.label), ["Digits", "Algorithm"])
        XCTAssertEqual(rows.map(\.onPhone), ["6", "SHA-1"])
        XCTAssertEqual(rows.map(\.inFile), ["8", "SHA-512"])
        XCTAssertFalse(rows.contains { $0.kind == .period }, "the period differs too, and was not named")
        XCTAssertFalse(rows.contains { $0.kind == .note })
    }

    func testACounterInTheFileThatIsBehindIsNotARow() {
        // The two counters are not the same number. A counter that is
        // behind is not on offer — nothing winds a counter back — so the
        // core does not name it, and this screen must not find it itself.
        let behind = conflict(
            onPhone: settings(.hotp, digits: 6, period: nil, counter: 5),
            inFile: settings(.hotp, digits: 8, period: nil, counter: 2),
            differs: [.digits]
        )
        let rows = ImportChoicesText.rows(for: behind, onPhone: phone())
        XCTAssertEqual(rows.map(\.label), ["Digits"])
        XCTAssertFalse(rows.contains { $0.onPhone == "5" || $0.inFile == "2" })

        // Ahead, it is named, and shown as two numbers.
        let ahead = conflict(
            onPhone: settings(.hotp, digits: 6, period: nil, counter: 5),
            inFile: settings(.hotp, digits: 6, period: nil, counter: 12),
            differs: [.counter]
        )
        XCTAssertEqual(
            ImportChoicesText.rows(for: ahead, onPhone: phone()),
            [ImportConflictRow(.counter, onPhone: "5", inFile: "12")]
        )
    }

    func testATypeChangeShowsADashOnTheSideThatHasNoPeriodOrNoCounter() {
        let typeChange = conflict(
            onPhone: settings(.totp, digits: 6, period: 30, counter: nil),
            inFile: settings(.hotp, digits: 6, period: nil, counter: 3),
            differs: [.otpType, .period, .counter]
        )
        let rows = ImportChoicesText.rows(for: typeChange, onPhone: phone())
        XCTAssertEqual(rows.map(\.label), ["Type", "Period", "Counter"])
        XCTAssertEqual(rows.map(\.onPhone), ["Time-based (TOTP)", "30 s", "\u{2014}"])
        XCTAssertEqual(rows.map(\.inFile), ["Counter-based (HOTP)", "\u{2014}", "3"])

        // And the other way round.
        let reversed = conflict(
            onPhone: settings(.hotp, digits: 6, period: nil, counter: 0),
            inFile: settings(.totp, digits: 6, period: 60, counter: nil),
            differs: [.otpType, .period, .counter]
        )
        let reversedRows = ImportChoicesText.rows(for: reversed, onPhone: phone())
        XCTAssertEqual(reversedRows.map(\.onPhone), ["Counter-based (HOTP)", "\u{2014}", "0"])
        XCTAssertEqual(reversedRows.map(\.inFile), ["Time-based (TOTP)", "60 s", "\u{2014}"])
    }

    func testTheNoteRowShowsThePhonesNoteFromTheListAndNoneWhenThereIsNone() {
        let noted = conflict(
            onPhone: settings(), inFile: settings(), differs: [.note], fileNote: "Work VPN"
        )
        // The conflict does not carry the phone's note: it comes from the
        // entry the list already holds.
        for nothing in [nil, ""] as [String?] {
            let row = ImportChoicesText.rows(for: noted, onPhone: phone(note: nothing))[0]
            XCTAssertEqual(row.label, "Note")
            XCTAssertEqual(row.onPhone, "None")
            XCTAssertTrue(row.phoneIsEmpty)
            XCTAssertEqual(row.inFile, "Work VPN")
            XCTAssertFalse(row.fileIsEmpty)
            XCTAssertEqual(row.maxLines, 3, "a note is held to three lines")
        }
        let replaced = ImportChoicesText.rows(for: noted, onPhone: phone(note: "Personal"))[0]
        XCTAssertEqual(replaced.onPhone, "Personal")
        XCTAssertFalse(replaced.phoneIsEmpty)
        XCTAssertEqual(replaced.inFile, "Work VPN")

        // An entry the list does not hold has no note to show.
        XCTAssertEqual(ImportChoicesText.rows(for: noted, onPhone: nil)[0].onPhone, "None")
    }

    func testTheCoreNamingTheNamesGivesTheTwoRowsFirstWithThePhonesNamesFromTheList() {
        // An entry the import knows by its id, renamed on one of the
        // phones: the conflict carries the file's names, the phone's are
        // on the phone's entry — and the card is headed by the phone's.
        let renamed = conflict(
            issuer: "Demo Cloud Ltd", account: "alex@example.com",
            onPhone: settings(), inFile: settings(digits: 8),
            differs: [.issuer, .account, .digits]
        )
        let entry = phone(issuer: "Demo Cloud", account: "alex-dev")
        XCTAssertEqual(
            ImportChoicesText.rows(for: renamed, onPhone: entry),
            [
                ImportConflictRow(.issuer, onPhone: "Demo Cloud", inFile: "Demo Cloud Ltd"),
                ImportConflictRow(.account, onPhone: "alex-dev", inFile: "alex@example.com"),
                ImportConflictRow(.digits, onPhone: "6", inFile: "8"),
            ]
        )
        let header = ImportChoicesText.header(for: renamed, onPhone: entry)
        XCTAssertEqual(header.issuer, "Demo Cloud")
        XCTAssertEqual(header.account, "alex-dev")
        XCTAssertEqual(
            ImportChoicesText.spokenSummary(
                for: renamed, onPhone: entry, rows: ImportChoicesText.rows(for: renamed, onPhone: entry)
            ),
            "Demo Cloud, alex-dev. Issuer: this iPhone Demo Cloud, the file Demo Cloud Ltd. "
                + "Account: this iPhone alex-dev, the file alex@example.com. Digits: this iPhone 6, the file 8."
        )

        // Only the one the core names is a row: the other name is not
        // compared here.
        let onlyTheIssuer = conflict(
            issuer: "Demo Cloud Ltd", account: "alex@example.com",
            onPhone: settings(), inFile: settings(), differs: [.issuer]
        )
        XCTAssertEqual(ImportChoicesText.rows(for: onlyTheIssuer, onPhone: entry).map(\.label), ["Issuer"])
        let onlyTheAccount = conflict(
            issuer: "Demo Cloud Ltd", account: "alex@example.com",
            onPhone: settings(), inFile: settings(), differs: [.account]
        )
        XCTAssertEqual(
            ImportChoicesText.rows(for: onlyTheAccount, onPhone: entry),
            [ImportConflictRow(.account, onPhone: "alex-dev", inFile: "alex@example.com")]
        )

        // The phone's entry has no issuer; the file's has one.
        let issuerAdded = ImportChoicesText.rows(for: onlyTheIssuer, onPhone: phone(issuer: nil))
        XCTAssertEqual(
            issuerAdded, [ImportConflictRow(.issuer, onPhone: "None", inFile: "Demo Cloud Ltd", phoneIsEmpty: true)]
        )
    }

    func testEveryFieldTheCoreCanNameHasARowOfItsOwnKind() {
        // One of each, in the core's order. (The switch that builds them
        // has no default, so a field the core adds does not compile; this
        // holds each to its own label.)
        let fields: [FfiConflictField] = [.issuer, .account, .otpType, .algorithm, .digits, .period, .counter, .note]
        let everything = conflict(
            issuer: "File issuer", account: "file-account",
            onPhone: settings(.totp, .sha1, digits: 6, period: 30),
            inFile: settings(.hotp, .sha256, digits: 8, period: nil, counter: 1),
            differs: fields, fileNote: "n"
        )
        let rows = ImportChoicesText.rows(for: everything, onPhone: phone())
        XCTAssertEqual(rows.map(\.kind), ImportConflictRow.Kind.allCases)
        XCTAssertEqual(rows.map(\.label), ["Issuer", "Account", "Type", "Algorithm", "Digits", "Period", "Counter", "Note"])
        XCTAssertEqual(Set(rows.map(\.id)).count, fields.count)
    }

    func testANameRowShowsThePhonesNameFromTheListAndTheFilesFromTheConflict() {
        // An account renamed on one of the phones. The phone's name is on
        // the phone's entry, the file's is what the conflict carries.
        let issuer = ImportChoicesText.textRow(.issuer, phone: "Demo Cloud", file: "Demo Cloud Ltd")
        XCTAssertEqual(issuer, ImportConflictRow(.issuer, onPhone: "Demo Cloud", inFile: "Demo Cloud Ltd"))
        XCTAssertEqual(issuer.label, "Issuer", "as Edit account labels it")

        let account = ImportChoicesText.textRow(.account, phone: "alex-dev", file: "alex@example.com")
        XCTAssertEqual(account.label, "Account")
        XCTAssertEqual(account.onPhone, "alex-dev")
        XCTAssertEqual(account.inFile, "alex@example.com")

        // An absent issuer — on either side, absent or empty — is "None".
        for nothing in [nil, ""] as [String?] {
            let added = ImportChoicesText.textRow(.issuer, phone: nothing, file: "Demo Cloud")
            XCTAssertEqual(added.onPhone, "None")
            XCTAssertTrue(added.phoneIsEmpty)
            XCTAssertFalse(added.fileIsEmpty)
            let removed = ImportChoicesText.textRow(.issuer, phone: "Demo Cloud", file: nothing)
            XCTAssertEqual(removed.inFile, "None")
            XCTAssertTrue(removed.fileIsEmpty)
            XCTAssertFalse(removed.phoneIsEmpty)
        }

        // A name can be 255 characters: three lines of it are shown.
        XCTAssertEqual(issuer.maxLines, 3)
        XCTAssertEqual(account.maxLines, 3)
        for kind in [ImportConflictRow.Kind.otpType, .algorithm, .digits, .period, .counter] {
            XCTAssertNil(ImportConflictRow(kind, onPhone: "a", inFile: "b").maxLines, "\(kind)")
        }
    }

    func testANoteTheCoreDidNotNameIsNotShownEvenWhenTheFileHasOne() {
        // `fileNote` is present exactly when the note is named; a shell
        // that showed it anyway would show a row nothing will be done
        // about.
        let unnamed = conflict(onPhone: settings(), inFile: settings(digits: 8), differs: [.digits], fileNote: nil)
        XCTAssertEqual(ImportChoicesText.rows(for: unnamed, onPhone: phone(note: "Personal")).map(\.label), ["Digits"])
    }

    func testEveryFieldHasItsLabelAndEveryValueItsWords() {
        XCTAssertEqual(
            ImportConflictRow.Kind.allCases.map(\.label),
            ["Issuer", "Account", "Type", "Algorithm", "Digits", "Period", "Counter", "Note"]
        )
        // The words Enter setup key uses.
        XCTAssertEqual(ImportChoicesText.typeName(.totp), "Time-based (TOTP)")
        XCTAssertEqual(ImportChoicesText.typeName(.hotp), "Counter-based (HOTP)")
        XCTAssertEqual(
            [FfiAlgorithm.sha1, .sha256, .sha512].map(ImportChoicesText.algorithmName),
            ["SHA-1", "SHA-256", "SHA-512"]
        )
        let all = conflict(
            onPhone: settings(.totp, .sha1, digits: 6, period: 30),
            inFile: settings(.totp, .sha256, digits: 7, period: 15),
            differs: [.algorithm, .digits, .period]
        )
        XCTAssertEqual(ImportChoicesText.rows(for: all, onPhone: phone()).map(\.inFile), ["SHA-256", "7", "15 s"])
    }

    func testRowsOfOneAccountHaveDifferentIdentities() {
        let all = conflict(
            onPhone: settings(.totp, .sha1, digits: 6, period: 30),
            inFile: settings(.hotp, .sha256, digits: 8, period: nil, counter: 1),
            differs: [.otpType, .algorithm, .digits, .period, .counter, .note],
            fileNote: "n"
        )
        let rows = ImportChoicesText.rows(for: all, onPhone: phone())
        XCTAssertEqual(rows.count, 6)
        XCTAssertEqual(Set(rows.map(\.id)).count, 6)
    }

    // MARK: The sentences

    func testTheSubtitleCountsTheAccountsAskedAbout() {
        XCTAssertEqual(
            ImportChoicesText.subtitle(questions: 1),
            "1 account in this file is already on this iPhone, with different settings."
        )
        XCTAssertEqual(
            ImportChoicesText.subtitle(questions: 2),
            "2 accounts in this file are already on this iPhone, with different settings."
        )
        XCTAssertEqual(
            ImportChoicesText.subtitle(questions: 140),
            "140 accounts in this file are already on this iPhone, with different settings."
        )
    }

    func testTheForecastSentenceInAllItsForms() {
        let cases: [(UInt32, UInt32, String?)] = [
            // Neither: no first line.
            (0, 0, nil),
            // Only additions.
            (1, 0, "1 other account in this file will be added."),
            (9, 0, "9 other accounts in this file will be added."),
            // Only accounts the phone already has.
            (0, 1, "1 other account in this file will be skipped."),
            (0, 3, "3 other accounts in this file will be skipped."),
            // Both.
            (5, 3, "Other accounts in this file: 5 will be added, 3 skipped."),
            (1, 1, "Other accounts in this file: 1 will be added, 1 skipped."),
            (300, 1, "Other accounts in this file: 300 will be added, 1 skipped."),
        ]
        for (toAdd, toSkip, expected) in cases {
            XCTAssertEqual(ImportChoicesText.otherAccountsLine(toAdd: toAdd, toSkip: toSkip), expected, "\(toAdd), \(toSkip)")
            // And through the core's forecast, as the screen is given it.
            XCTAssertEqual(ImportChoicesText.otherAccountsLine(rest: forecast(toAdd, toSkip)), expected)
        }
    }

    func testNothingChangesUntilYouImportIsAlwaysTheLastLine() {
        XCTAssertEqual(ImportChoicesText.footerLines(rest: forecast(0, 0)), ["Nothing changes until you import."])
        XCTAssertEqual(
            ImportChoicesText.footerLines(rest: forecast(9, 0)),
            ["9 other accounts in this file will be added.", "Nothing changes until you import."]
        )
        XCTAssertEqual(
            ImportChoicesText.footerLines(rest: forecast(0, 2)),
            ["2 other accounts in this file will be skipped.", "Nothing changes until you import."]
        )
        XCTAssertEqual(
            ImportChoicesText.footerLines(rest: forecast(4, 2)),
            ["Other accounts in this file: 4 will be added, 2 skipped.", "Nothing changes until you import."]
        )
    }

    func testTheFixedWordsOfTheScreen() {
        XCTAssertEqual(ImportChoicesText.title, "Choose which to keep")
        XCTAssertEqual(ImportChoicesText.setAll, "Set all")
        XCTAssertEqual(ImportChoicesText.thisPhone, "This iPhone")
        XCTAssertEqual(ImportChoicesText.theFile, "The file")
        XCTAssertEqual(ImportChoicesText.keepBoth, "Keep both")
        XCTAssertEqual(ImportChoicesText.importButton, "Import")
        XCTAssertEqual(ImportChoicesText.none, "None")
        XCTAssertEqual(ImportChoicesText.interrupted, "This import was interrupted. Import the file again.")
        XCTAssertEqual(ImportChoicesText.couldNotSaveVault, "Ferrum couldn't save your vault. Nothing was imported.")
    }

    // MARK: The account a card is about

    func testACardIsHeadedByTheIPhonesEntryNotByTheNamesTheConflictCarries() {
        // The conflict's names are the file's. For an entry the import
        // recognises by its id they can differ from the phone's — the
        // account was renamed on one of the phones — and the card is still
        // about the account as the code list shows it.
        let renamedInTheFile = conflict(
            issuer: "Demo Cloud Ltd", account: "alex@example.com",
            onPhone: settings(), inFile: settings(digits: 8), differs: [.digits]
        )
        let onThePhone = phone(issuer: "Demo Cloud", account: "alex-dev")

        let header = ImportChoicesText.header(for: renamedInTheFile, onPhone: onThePhone)
        XCTAssertEqual(header.issuer, "Demo Cloud")
        XCTAssertEqual(header.account, "alex-dev")
        XCTAssertEqual(
            ImportChoicesText.choiceGroupLabel(for: renamedInTheFile, onPhone: onThePhone), "Which to keep for Demo Cloud"
        )
        let rows = ImportChoicesText.rows(for: renamedInTheFile, onPhone: onThePhone)
        XCTAssertEqual(
            ImportChoicesText.spokenSummary(for: renamedInTheFile, onPhone: onThePhone, rows: rows),
            "Demo Cloud, alex-dev. Digits: this iPhone 6, the file 8."
        )

        // A phone entry with no issuer is headed by its account name, even
        // if the file's has one.
        let bare = ImportChoicesText.header(for: renamedInTheFile, onPhone: phone(issuer: nil, account: "alex-dev"))
        XCTAssertNil(bare.issuer)
        XCTAssertEqual(ImportChoicesText.accountTitle(issuer: bare.issuer, account: bare.account), "alex-dev")
    }

    func testOnlyAnEntryTheListDoesNotHoldFallsBackToTheConflictsNames() {
        let demo = conflict(onPhone: settings(), inFile: settings(digits: 8), differs: [.digits])
        let header = ImportChoicesText.header(for: demo, onPhone: nil)
        XCTAssertEqual(header.issuer, "Demo Cloud")
        XCTAssertEqual(header.account, "alex-dev")
        XCTAssertEqual(ImportChoicesText.choiceGroupLabel(for: demo, onPhone: nil), "Which to keep for Demo Cloud")
    }

    func testTheEntryACardIsAboutIsFoundByTheConflictsEntryIdInOnePlace() {
        let entries = [
            phone(issuer: "First", account: "a", id: "id-1"),
            phone(issuer: "Second", account: "b", note: "Personal", id: "entry-1"),
            phone(issuer: "Third", account: "c", id: "id-3"),
        ]
        let found = PhoneEntries(entries)
        let demo = conflict(onPhone: settings(), inFile: settings(), differs: [.note], fileNote: "Work VPN")
        XCTAssertEqual(demo.entryId, "entry-1")
        XCTAssertEqual(found.entry(for: demo), entries[1])
        XCTAssertEqual(ImportChoicesText.rows(for: demo, onPhone: found.entry(for: demo)).first?.onPhone, "Personal")
        XCTAssertEqual(ImportChoicesText.header(for: demo, onPhone: found.entry(for: demo)).issuer, "Second")

        XCTAssertNil(PhoneEntries([]).entry(for: demo))
        XCTAssertNil(PhoneEntries([entries[0], entries[2]]).entry(for: demo))
    }

    // MARK: Hundreds of questions

    func testAFewHundredQuestionsAreChosenLookedUpAndDescribedWithoutASearchEach() {
        // An old backup imported onto the phone it was made on asks about
        // every account that has changed since. Five hundred accounts
        // asked about, on a phone that holds five thousand.
        let entries = (0..<5_000).map { phone(issuer: "Issuer \($0)", account: "account-\($0)", id: "id-\($0)") }
        let conflicts = (0..<500).map { index in
            FfiImportConflict(
                entryId: "id-\(index * 7)", issuer: "Issuer \(index * 7)", account: "account-\(index * 7)",
                onPhone: settings(digits: 6), inFile: settings(digits: 8), differs: [.digits, .note], fileNote: "note \(index)"
            )
        }
        let started = Date()

        let found = PhoneEntries(entries)
        var selection = ImportChoiceSelection(questions: conflicts.count)
        selection.setAll(.keepBoth)
        selection.choose(.useFile, at: 499)
        for (index, conflict) in conflicts.enumerated() {
            let entry = found.entry(for: conflict)
            XCTAssertEqual(entry?.id, "id-\(index * 7)")
            let rows = ImportChoicesText.rows(for: conflict, onPhone: entry)
            XCTAssertEqual(rows.map(\.label), ["Digits", "Note"])
            XCTAssertEqual(ImportChoicesText.header(for: conflict, onPhone: entry).issuer, "Issuer \(index * 7)")
            XCTAssertFalse(ImportChoicesText.spokenSummary(for: conflict, onPhone: entry, rows: rows).isEmpty)
        }

        XCTAssertEqual(selection.choices.count, 500)
        XCTAssertEqual(selection.choices.filter { $0 == .keepBoth }.count, 499)
        XCTAssertEqual(selection.choice(at: 499), .useFile)
        XCTAssertEqual(ImportChoicesText.subtitle(questions: 500), "500 accounts in this file are already on this iPhone, with different settings.")
        // Loosely: building everything every card needs, for all of them
        // at once, is nowhere near a frame's worth of work per card.
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
    }

    // MARK: What VoiceOver is told

    func testAnAccountAndItsRowsAreHeardAsOneThing() {
        let demo = conflict(
            onPhone: settings(digits: 6), inFile: settings(digits: 8), differs: [.digits, .note], fileNote: "Work VPN"
        )
        let rows = ImportChoicesText.rows(for: demo, onPhone: phone())
        XCTAssertEqual(
            ImportChoicesText.spokenSummary(for: demo, onPhone: phone(), rows: rows),
            "Demo Cloud, alex-dev. Digits: this iPhone 6, the file 8. Note: this iPhone None, the file Work VPN."
        )
        XCTAssertEqual(ImportChoicesText.choiceGroupLabel(for: demo, onPhone: phone()), "Which to keep for Demo Cloud")
    }

    func testAnAccountWithNoIssuerIsNamedByItsAccountNameOnce() {
        for issuer in [nil, ""] as [String?] {
            let bare = conflict(
                issuer: issuer, account: "alex-dev",
                onPhone: settings(.totp, period: 30), inFile: settings(.hotp, period: nil, counter: 3),
                differs: [.otpType, .period, .counter]
            )
            let entry = phone(issuer: issuer, account: "alex-dev")
            let spoken = ImportChoicesText.spokenSummary(
                for: bare, onPhone: entry, rows: ImportChoicesText.rows(for: bare, onPhone: entry)
            )
            XCTAssertTrue(spoken.hasPrefix("alex-dev. Type: this iPhone Time-based (TOTP), the file Counter-based (HOTP)."), spoken)
            // The dash is said as "none".
            XCTAssertTrue(spoken.contains("Period: this iPhone 30 s, the file none."), spoken)
            XCTAssertTrue(spoken.hasSuffix("Counter: this iPhone none, the file 3."), spoken)
            XCTAssertEqual(ImportChoicesText.accountTitle(issuer: issuer, account: "alex-dev"), "alex-dev")
            XCTAssertEqual(ImportChoicesText.choiceGroupLabel(for: bare, onPhone: entry), "Which to keep for alex-dev")
        }
    }

    func testALongNameIsSpokenWhole() {
        // The card shows one line of it; VoiceOver is given all of it.
        let long = String(repeating: "n", count: 255)
        let named = conflict(issuer: long, account: long, onPhone: settings(), inFile: settings(digits: 8), differs: [.digits])
        let entry = phone(issuer: long, account: long)
        let spoken = ImportChoicesText.spokenSummary(
            for: named, onPhone: entry, rows: ImportChoicesText.rows(for: named, onPhone: entry)
        )
        XCTAssertTrue(spoken.hasPrefix(long + ", " + long + "."))
    }

    func testANoteOrANameInARowIsReadOutInAboutTheMeasureItIsShownIn() {
        // A card is heard as one thing. Two notes of 4,096 characters
        // each would be minutes of speech with no way past them; the row
        // shows three lines, and about that much is read.
        let longest = String(repeating: "recovery codes and other things ", count: 128)
        XCTAssertEqual(longest.count, 4_096)
        let noted = conflict(onPhone: settings(), inFile: settings(), differs: [.note], fileNote: longest)
        let entry = phone(note: longest)
        let spoken = ImportChoicesText.spokenSummary(
            for: noted, onPhone: entry, rows: ImportChoicesText.rows(for: noted, onPhone: entry)
        )
        let start = String(longest.prefix(120)).trimmingCharacters(in: .whitespaces)
        XCTAssertEqual(
            spoken,
            "Demo Cloud, alex-dev. Note: this iPhone \(start), and more, the file \(start), and more."
        )
        XCTAssertLessThan(spoken.count, 320, "from more than eight thousand characters")
        // What is shown is not cut by this: the row has all of it.
        XCTAssertEqual(ImportChoicesText.rows(for: noted, onPhone: entry)[0].inFile, longest)

        // Up to the measure it is read whole, and not called cut short.
        let exactly = String(repeating: "x", count: ImportChoicesText.mostCharactersSpoken)
        XCTAssertEqual(ImportChoicesText.spoken(exactly, capped: true), exactly)
        XCTAssertEqual(ImportChoicesText.spoken(exactly + "y", capped: true), exactly + ", and more")
        XCTAssertEqual(ImportChoicesText.spoken("Work VPN", capped: true), "Work VPN")
        XCTAssertEqual(ImportChoicesText.spoken("None", capped: true), "None")
        // A character is a character as a person counts them: a flag is
        // not split in two.
        let flags = String(repeating: "\u{1F1EB}\u{1F1F7}", count: 200)
        XCTAssertEqual(
            ImportChoicesText.spoken(flags, capped: true),
            String(repeating: "\u{1F1EB}\u{1F1F7}", count: 120) + ", and more"
        )

        // The two names are rows of the same kind, and are held to the
        // same; the settings never are, and the dash is still "none".
        let long = String(repeating: "Long name ", count: 25) + "end!!"
        let renamed = conflict(
            issuer: long, account: "alex-dev", onPhone: settings(), inFile: settings(), differs: [.issuer]
        )
        let rows = ImportChoicesText.rows(for: renamed, onPhone: phone())
        XCTAssertEqual(rows.map(\.maxLines), [3])
        let spokenNames = ImportChoicesText.spokenSummary(for: renamed, onPhone: phone(), rows: rows)
        XCTAssertTrue(spokenNames.hasSuffix("Issuer: this iPhone Demo Cloud, the file " + String(long.prefix(119)) + ", and more."), spokenNames)
        XCTAssertEqual(ImportChoicesText.spoken(longest, capped: false), longest)
        XCTAssertEqual(ImportChoicesText.spoken("\u{2014}", capped: true), "none")
        XCTAssertEqual(ImportChoicesText.spoken("\u{2014}", capped: false), "none")
    }

    // MARK: A resolve that failed

    func testALockedVaultSaysAndDoesNothing() {
        XCTAssertEqual(ImportChoicesText.failure(for: VaultSessionError.notUnlocked), .locked)
        XCTAssertEqual(ImportChoicesText.failure(for: FfiVaultError.Locked), .locked)
    }

    func testAnImportThatIsNoLongerThereIsInterrupted() {
        // Something else changed the vault, or another import started,
        // while the screen was up.
        XCTAssertEqual(
            ImportChoicesText.failure(for: FfiVaultError.NoImportWaiting),
            .leave(message: "This import was interrupted. Import the file again.", stillWaits: true)
        )
        // The one case in which the core still holds the import: it is
        // dropped on the way out.
        XCTAssertEqual(
            ImportChoicesText.failure(for: FfiVaultError.WrongNumberOfChoices(expected: 2, got: 1)),
            .leave(message: "This import was interrupted. Import the file again.", stillWaits: true)
        )
    }

    func testAFailedSaveSaysThatTheVaultCouldNotBeSavedAndNothingAboutAFile() {
        // A write that failed (`Io`), and a save whose sealed bytes did
        // not read back (`Malformed` with the core's one fixed text for
        // it), mean the vault could not be saved. They used to read
        // "Ferrum couldn't read that file." and "This file's contents
        // don't look right." — sentences about a file nothing is wrong
        // with.
        for failure in [
            FfiVaultError.Io("ATTACKER_CONTROLLED_MARKER"), .Io(""), .Malformed(FailedSave.readBackCoreText),
        ] {
            XCTAssertEqual(
                ImportChoicesText.failure(for: failure),
                .leave(message: "Ferrum couldn't save your vault. Nothing was imported.", stillWaits: false),
                "\(failure)"
            )
        }
        XCTAssertEqual(
            FailedSave.readBackCoreText,
            "the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged"
        )
    }

    func testOnlyAFailedSaveIsSaidAsOneWhenAnAnswerIsRefused() {
        // Review, 2026-12-13: the core refusing something is not a failed
        // save and must not read "couldn't save". Whatever else comes back
        // from an answer ends the import as interrupted — and the core is
        // asked to drop it, in case it is still holding it.
        for refusal in [
            FfiVaultError.Malformed("ATTACKER_CONTROLLED_MARKER"), .Malformed(""), .Malformed("issuer is too long"),
            .Malformed(FailedSave.readBackCoreText + "."), .AegisMalformed(FailedSave.readBackCoreText),
        ] {
            XCTAssertEqual(
                ImportChoicesText.failure(for: refusal),
                .leave(message: "This import was interrupted. Import the file again.", stillWaits: true),
                "\(refusal)"
            )
        }
    }

    func testAnythingElseIsInterruptedAndNeverTheErrorsOwnText() {
        struct Unexpected: LocalizedError {
            var errorDescription: String? { "RAW_ERROR_TEXT" }
        }
        let others: [Error] = [
            Unexpected(), FfiVaultError.EntryNotFound, FfiVaultError.Kdf("RAW_ERROR_TEXT"),
            VaultSessionError.authenticationFailed,
        ]
        for error in others {
            XCTAssertEqual(
                ImportChoicesText.failure(for: error),
                .leave(message: "This import was interrupted. Import the file again.", stillWaits: true),
                "\(error)"
            )
        }
    }

    func testTheTwoNewCoreErrorsHaveTheSameSentenceAtEveryCatchSite() {
        // Through the mapper every screen uses, with any fallback.
        for error in [FfiVaultError.NoImportWaiting, .WrongNumberOfChoices(expected: 31415926, got: 27182818)] {
            let message = VaultFailureMessage.message(for: error, otherwise: "GENERIC FAILURE")
            XCTAssertEqual(message, "This import was interrupted. Import the file again.")
            XCTAssertEqual(ImportFailureMessage.message(for: error), message)
            XCTAssertNil(message?.rangeOfCharacter(from: .decimalDigits), "the core's two counts are not shown")
        }
    }

    // MARK: Coming and going — decided by the holder, from two facts

    /// What an import's two sides were told: the screen that started it,
    /// and the core.
    @MainActor
    private final class Told {
        var ends: [ImportChoicesEnd] = []
        var coreDrops = 0
    }

    /// An import held in `waiting`, as an import screen holds one: with
    /// the way to tell the core to drop it.
    @MainActor
    private func hold(in waiting: WaitingImports, importId: UInt64 = 7) -> (token: SecretToken, told: Told) {
        let told = Told()
        let demo = conflict(onPhone: settings(), inFile: settings(digits: 8), differs: [.digits])
        let token = waiting.hold(
            WaitingImport(importId: importId, conflicts: [demo], rest: forecast(0, 0), onEnd: { told.ends.append($0) }),
            dropInCore: { told.coreDrops += 1 }
        )
        return (token, told)
    }

    @MainActor
    func testBackDropsTheImportInTheCoreAndTellsTheStartingScreenItWasCancelled() {
        // The button, the swipe, a pop past the screen: its route leaves
        // the path while it is still on screen, and then it disappears.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        XCTAssertEqual(waiting.appeared(token, place: .onTop), .nothing)
        XCTAssertEqual(told.coreDrops, 0, "the core holds it while the user chooses")
        XCTAssertTrue(waiting.coreIsStillToBeTold(token))

        // The path changes first.
        XCTAssertEqual(waiting.settle(token, place: .absent), .nothing)
        XCTAssertEqual(told.coreDrops, 1, "the core is told at once")
        XCTAssertEqual(told.ends, [], "the screen is still sliding away")
        XCTAssertNotNil(waiting.value(for: token), "and is not blanked on the way")

        // Then it has gone.
        XCTAssertEqual(waiting.disappeared(token, place: .absent), .nothing)
        XCTAssertEqual(told.ends, [.cancelled], "nothing imported, nothing said")
        XCTAssertNil(waiting.value(for: token))
        XCTAssertEqual(waiting.count, 0)
        XCTAssertEqual(told.coreDrops, 1, "once")

        // Whatever else is heard of it afterwards does nothing.
        XCTAssertEqual(waiting.disappeared(token, place: .absent), .nothing)
        XCTAssertEqual(waiting.settle(token, place: .onTop), .nothing)
        waiting.end(token, with: .failed("x"))
        waiting.release(token)
        XCTAssertEqual(told.ends, [.cancelled])
        XCTAssertEqual(told.coreDrops, 1)
    }

    @MainActor
    func testGoingOffScreenWithItsRouteStillOnTopCancelsTheImportAndTheScreenGoesIfItIsSeenAgain() {
        // The sheet the screen is in is dismissed: it disappears, and the
        // path is as it was.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)

        XCTAssertEqual(waiting.disappeared(token, place: .onTop), .removeOwnRoute)
        XCTAssertEqual(told.coreDrops, 1)
        XCTAssertEqual(told.ends, [.cancelled])
        XCTAssertEqual(waiting.phase(of: token), .ended)
        // If it is there after all, it leaves — it does not sit there with
        // an import that is gone.
        XCTAssertEqual(waiting.appeared(token, place: .onTop), .removeOwnRoute)
        XCTAssertFalse(waiting.beginResolve(token), "and Import does nothing")
        // Its route gone, and the screen with it: nothing is left.
        XCTAssertEqual(waiting.settle(token, place: .absent), .nothing)
        XCTAssertEqual(waiting.disappeared(token, place: .absent), .nothing)
        XCTAssertNil(waiting.value(for: token))
        XCTAssertEqual(told.ends, [.cancelled], "told once")
        XCTAssertEqual(told.coreDrops, 1)
    }

    @MainActor
    func testAScreenThatWasPushedAndNeverShownIsDroppedInTheCoreAllTheSame() {
        // Review, 2026-12-12: every cancel used to hang off the screen
        // appearing or disappearing. A route appended and covered in the
        // same breath — or removed before its screen appeared — got
        // neither, and the core kept the file's seeds with nobody to
        // answer or cancel.

        // Covered at once (a link opened from another app landed on
        // Confirm entry in the same update), then the path is reset.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (covered, told) = hold(in: waiting)
        XCTAssertEqual(waiting.settle(covered, place: .covered), .nothing)
        XCTAssertEqual(told.coreDrops, 1, "dropped in the core without ever having appeared")
        XCTAssertFalse(waiting.coreIsStillToBeTold(covered))
        XCTAssertEqual(told.ends, [])
        XCTAssertEqual(waiting.settle(covered, place: .absent), .nothing)
        XCTAssertEqual(told.ends, [.cancelled])
        XCTAssertEqual(waiting.count, 0, "and what the shell held of it is gone too")
        XCTAssertEqual(told.coreDrops, 1)

        // Removed before anything else was heard of it.
        let (removed, toldToo) = hold(in: waiting)
        XCTAssertEqual(waiting.settle(removed, place: .absent), .nothing)
        XCTAssertEqual(toldToo.coreDrops, 1)
        XCTAssertEqual(toldToo.ends, [.cancelled])
        XCTAssertEqual(waiting.count, 0)

        // And one that is simply waiting on top, not yet shown, is left
        // alone: that is every import, for a moment.
        let (onTop, toldLast) = hold(in: waiting)
        XCTAssertEqual(waiting.settle(onTop, place: .onTop), .nothing)
        XCTAssertEqual(toldLast.coreDrops, 0)
        XCTAssertEqual(toldLast.ends, [])
        XCTAssertEqual(waiting.phase(of: onTop), .choosing)
    }

    @MainActor
    func testSettlingEveryImportHeldReachesTheOnesWithoutAScreen() {
        // What `ImportView` does whenever the path changes.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        var asked: [SecretToken] = []
        waiting.settleAll { asked.append($0); return .onTop }
        XCTAssertEqual(asked, [token])
        XCTAssertEqual(told.coreDrops, 0)

        waiting.settleAll { _ in .covered }
        XCTAssertEqual(told.coreDrops, 1)
        waiting.settleAll { _ in .absent }
        XCTAssertEqual(told.ends, [.cancelled])
        XCTAssertEqual(waiting.count, 0)
        // Nothing held: nothing asked.
        waiting.settleAll { _ in XCTFail("nothing is held"); return .absent }
    }

    @MainActor
    func testAnotherScreenPushedOverItDropsTheImportAtOnceAndComingBackEndsItAsInterrupted() {
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)

        // A link opened from another app: Confirm entry is pushed on top.
        // The path changes while this screen is still on screen.
        XCTAssertEqual(waiting.settle(token, place: .covered), .nothing)
        XCTAssertEqual(told.coreDrops, 1, "dropped as soon as it is covered, not when it has slid away")
        XCTAssertEqual(waiting.phase(of: token), .dropped)
        XCTAssertEqual(waiting.disappeared(token, place: .covered), .nothing)
        XCTAssertEqual(told.ends, [], "the screen is still in the stack; nobody has been told")
        XCTAssertNotNil(waiting.value(for: token))
        XCTAssertFalse(waiting.beginResolve(token), "there is nothing left to carry out")

        // Back from Confirm entry: there is nothing left to choose.
        XCTAssertEqual(waiting.appeared(token, place: .onTop), .removeOwnRoute)
        XCTAssertEqual(told.ends, [.failed("This import was interrupted. Import the file again.")])
        XCTAssertEqual(waiting.appeared(token, place: .onTop), .removeOwnRoute, "it still goes")
        XCTAssertEqual(told.ends.count, 1, "and is told once")
        // Its route off the path, and then the screen gone.
        XCTAssertEqual(waiting.settle(token, place: .absent), .nothing)
        XCTAssertNotNil(waiting.value(for: token), "not blanked while it slides away")
        XCTAssertEqual(waiting.disappeared(token, place: .absent), .nothing)
        XCTAssertNil(waiting.value(for: token))
        XCTAssertEqual(told.coreDrops, 1)
    }

    @MainActor
    func testASwipeBackThatHasOnlyBegunDoesNotEndTheImportOrPopAnything() {
        // Review, 2026-12-12 (trigger A): Confirm entry is over the
        // choices; the user starts to swipe back. The choices screen
        // appears — with Confirm entry still in the path — and the swipe
        // may yet be let go of. It used to end as interrupted there and
        // then, and pop both screens.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)
        _ = waiting.settle(token, place: .covered)
        _ = waiting.disappeared(token, place: .covered)

        // The swipe begins, and is let go of.
        XCTAssertEqual(waiting.appeared(token, place: .covered), .nothing)
        XCTAssertEqual(told.ends, [])
        XCTAssertEqual(waiting.disappeared(token, place: .covered), .nothing)
        XCTAssertEqual(told.ends, [])
        XCTAssertEqual(waiting.phase(of: token), .dropped)

        // Again, and this time it is carried through: the path loses
        // Confirm entry while the choices screen is already on screen.
        XCTAssertEqual(waiting.appeared(token, place: .covered), .nothing)
        XCTAssertEqual(waiting.settle(token, place: .onTop), .removeOwnRoute)
        XCTAssertEqual(told.ends, [.failed("This import was interrupted. Import the file again.")])
        XCTAssertEqual(told.coreDrops, 1)
    }

    @MainActor
    func testUncoveredBeforeItIsOnScreenItWaitsUntilItIs() {
        // The screen over it is popped by something other than a swipe:
        // the path changes first, the screen appears after.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)
        _ = waiting.settle(token, place: .covered)
        _ = waiting.disappeared(token, place: .covered)

        XCTAssertEqual(waiting.settle(token, place: .onTop), .nothing, "not on screen yet")
        XCTAssertEqual(told.ends, [])
        XCTAssertEqual(waiting.appeared(token, place: .onTop), .removeOwnRoute)
        XCTAssertEqual(told.ends, [.failed("This import was interrupted. Import the file again.")])
    }

    @MainActor
    func testCoveredAndThenThePathIsResetNothingIsLeftBehind() {
        // Confirm entry's Save and Cancel both reset the whole path. The
        // choices screen under it hears nothing more of its own; the
        // holder is settled against the path all the same.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)
        _ = waiting.settle(token, place: .covered)
        _ = waiting.disappeared(token, place: .covered)

        waiting.settleAll { _ in .absent }
        XCTAssertEqual(waiting.count, 0, "the names and notes it was drawn from are gone")
        XCTAssertEqual(told.ends, [.cancelled])
        XCTAssertEqual(told.coreDrops, 1)
    }

    @MainActor
    func testALockWipesWhatIsHeldAndAsksNothingOfTheCore() {
        // The lock wipes the core's half itself, with the handle. The
        // screen is torn down; nobody is told anything.
        let registry = SecretHolderRegistry()
        let waiting = WaitingImports(registry: registry)
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)

        registry.wipeAll()

        XCTAssertNil(waiting.value(for: token))
        XCTAssertNil(waiting.phase(of: token))
        XCTAssertFalse(waiting.coreIsStillToBeTold(token))
        XCTAssertEqual(told.coreDrops, 0, "a vault that is locking is asked nothing")
        XCTAssertEqual(told.ends, [])
        // And nothing that is heard of the screen afterwards changes that.
        XCTAssertEqual(waiting.disappeared(token, place: .onTop), .nothing)
        XCTAssertEqual(waiting.disappeared(token, place: .absent), .nothing)
        XCTAssertEqual(waiting.settle(token, place: .absent), .nothing)
        waiting.settleAll { _ in .absent }
        waiting.release(token)
        waiting.dropInCore(token)
        waiting.resolved(token, .success(FfiMergeReport(added: 1, updated: 0, skipped: 0)))
        XCTAssertFalse(waiting.beginResolve(token))
        XCTAssertEqual(told.coreDrops, 0)
        XCTAssertEqual(told.ends, [])
    }

    @MainActor
    func testWhileAResolveIsRunningTheImportIsNotDroppedAndASecondTapIsNotASecondResolve() {
        // The resolve uses the import up itself; dropping it under the
        // resolve would turn an import that was confirmed into one that
        // was interrupted.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)

        XCTAssertTrue(waiting.beginResolve(token))
        XCTAssertEqual(waiting.phase(of: token), .importing)
        XCTAssertFalse(waiting.beginResolve(token), "the second tap")

        for place in [ImportRoutePlace.onTop, .covered, .absent] {
            XCTAssertEqual(waiting.settle(token, place: place), .nothing, "\(place)")
            XCTAssertEqual(waiting.disappeared(token, place: place), .nothing, "\(place)")
            XCTAssertEqual(waiting.appeared(token, place: place), .nothing, "\(place)")
        }
        waiting.settleAll { _ in .absent }
        XCTAssertEqual(told.coreDrops, 0)
        XCTAssertEqual(told.ends, [])
        XCTAssertNotNil(waiting.value(for: token))
    }

    @MainActor
    func testAnImportThatWasCarriedOutTellsTheStartingScreenAndAsksNothingMoreOfTheCore() {
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)
        XCTAssertTrue(waiting.beginResolve(token))
        let report = FfiMergeReport(added: 1, updated: 2, skipped: 3)

        waiting.resolved(token, .success(report))

        XCTAssertEqual(told.ends, [.imported(report)])
        XCTAssertEqual(told.coreDrops, 0, "the core has used it up: there is nothing to drop")
        XCTAssertFalse(waiting.coreIsStillToBeTold(token))
        // On top: the screen goes, by its own route, and is let go of once
        // it has gone.
        XCTAssertEqual(waiting.settle(token, place: .onTop), .removeOwnRoute)
        XCTAssertEqual(waiting.settle(token, place: .absent), .nothing)
        XCTAssertNotNil(waiting.value(for: token))
        XCTAssertEqual(waiting.disappeared(token, place: .absent), .nothing)
        XCTAssertNil(waiting.value(for: token))
        XCTAssertEqual(told.coreDrops, 0, "nothing is cancelled as it goes")
        XCTAssertEqual(told.ends.count, 1)
        // A report that arrives twice is said once.
        waiting.resolved(token, .success(report))
        XCTAssertEqual(told.ends.count, 1)
    }

    @MainActor
    func testAnImportThatEndsWhileItsScreenIsCoveredPopsNothingUntilTheScreenIsOnTopAgain() {
        // Review, 2026-12-12 (trigger B): Confirm entry is pushed over
        // the choices while the resolve runs. The resolve comes back; the
        // screen used to pop "back to where it was", taking Confirm entry
        // with it.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        _ = waiting.appeared(token, place: .onTop)
        XCTAssertTrue(waiting.beginResolve(token))
        _ = waiting.settle(token, place: .covered)
        _ = waiting.disappeared(token, place: .covered)
        let report = FfiMergeReport(added: 1, updated: 0, skipped: 0)

        waiting.resolved(token, .success(report))

        XCTAssertEqual(told.ends, [.imported(report)], "the starting screen is told")
        XCTAssertEqual(waiting.settle(token, place: .covered), .nothing, "and nothing is popped")
        XCTAssertNotNil(waiting.value(for: token))
        // Back from Confirm entry: the choices screen has nothing to ask,
        // and goes.
        XCTAssertEqual(waiting.appeared(token, place: .covered), .nothing, "not while the swipe has only begun")
        XCTAssertEqual(waiting.settle(token, place: .onTop), .removeOwnRoute)
        // Or the path was reset instead: it is let go of.
        let (other, toldOther) = hold(in: waiting)
        XCTAssertNil(waiting.value(for: token), "an import that is held when another arrives is over")
        _ = waiting.appeared(other, place: .onTop)
        XCTAssertTrue(waiting.beginResolve(other))
        _ = waiting.disappeared(other, place: .covered)
        waiting.resolved(other, .success(report))
        waiting.settleAll { _ in .absent }
        XCTAssertEqual(waiting.count, 0)
        XCTAssertEqual(toldOther.ends, [.imported(report)])
        XCTAssertEqual(toldOther.coreDrops, 0)
    }

    @MainActor
    func testAResolveThatFailsEndsTheImportAndTheCoreIsToldOnlyIfItCouldStillBeHoldingIt() {
        let cases: [(Error, ImportChoicesEnd, Int)] = [
            // The save failed: the import went with it.
            (FfiVaultError.Io("x"), .failed("Ferrum couldn't save your vault. Nothing was imported."), 0),
            (
                FfiVaultError.Malformed(FailedSave.readBackCoreText),
                .failed("Ferrum couldn't save your vault. Nothing was imported."), 0
            ),
            // The core refusing something else: not a failed save.
            (FfiVaultError.Malformed("x"), .failed("This import was interrupted. Import the file again."), 1),
            // The wrong number of choices leaves it waiting: dropped.
            (
                FfiVaultError.WrongNumberOfChoices(expected: 2, got: 1),
                .failed("This import was interrupted. Import the file again."), 1
            ),
            // Gone already — asked either way, which does nothing there.
            (FfiVaultError.NoImportWaiting, .failed("This import was interrupted. Import the file again."), 1),
        ]
        for (error, end, drops) in cases {
            let waiting = WaitingImports(registry: SecretHolderRegistry())
            let (token, told) = hold(in: waiting)
            _ = waiting.appeared(token, place: .onTop)
            XCTAssertTrue(waiting.beginResolve(token))

            waiting.resolved(token, .failure(error))

            XCTAssertEqual(told.ends, [end], "\(error)")
            XCTAssertEqual(told.coreDrops, drops, "\(error)")
            XCTAssertEqual(waiting.settle(token, place: .onTop), .removeOwnRoute, "\(error)")
            XCTAssertEqual(waiting.phase(of: token), .ended)
        }
    }

    @MainActor
    func testAResolveThatComesBackToALockedVaultSaysNothing() {
        // The usual case: the lock has wiped the holder, and the result
        // finds nothing to end.
        let registry = SecretHolderRegistry()
        let waiting = WaitingImports(registry: registry)
        let (token, told) = hold(in: waiting)
        XCTAssertTrue(waiting.beginResolve(token))
        registry.wipeAll()
        waiting.resolved(token, .failure(VaultSessionError.notUnlocked))
        waiting.resolved(token, .success(FfiMergeReport(added: 1, updated: 0, skipped: 0)))
        XCTAssertEqual(told.ends, [])
        XCTAssertEqual(told.coreDrops, 0)

        // And should "locked" ever arrive with the import still held:
        // nothing is said, and it can be chosen about again.
        let (held, toldHeld) = hold(in: waiting)
        XCTAssertTrue(waiting.beginResolve(held))
        waiting.resolved(held, .failure(FfiVaultError.Locked))
        XCTAssertEqual(toldHeld.ends, [])
        XCTAssertEqual(waiting.phase(of: held), .choosing)
    }

    @MainActor
    func testAnImportThatIsReleasedOrReplacedHasBeenDroppedInTheCore() {
        // "The shell no longer holds it" implies "the core was told".
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (released, toldReleased) = hold(in: waiting)
        waiting.release(released)
        XCTAssertNil(waiting.value(for: released))
        XCTAssertEqual(toldReleased.coreDrops, 1)
        XCTAssertEqual(toldReleased.ends, [], "letting go says nothing by itself")
        waiting.release(released)
        XCTAssertEqual(toldReleased.coreDrops, 1, "once")

        // Another import arrives while one is held: the call that
        // produced it ended the first in the core.
        let (first, toldFirst) = hold(in: waiting, importId: 1)
        let (second, toldSecond) = hold(in: waiting, importId: 2)
        XCTAssertNil(waiting.value(for: first))
        XCTAssertEqual(toldFirst.coreDrops, 1)
        XCTAssertEqual(toldFirst.ends, [.cancelled], "its starting screen is not left waiting")
        XCTAssertEqual(waiting.value(for: second)?.importId, 2)
        XCTAssertEqual(toldSecond.coreDrops, 0)
        XCTAssertEqual(waiting.count, 1)
    }

    @MainActor
    func testTheStartingScreenIsToldOnceHoweverOftenAndByWhomeverTheImportIsEnded() {
        // The screen, the path watcher and a late result can all come to
        // the same conclusion. `onEnd` is given once.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let (token, told) = hold(in: waiting)
        let report = FfiMergeReport(added: 1, updated: 2, skipped: 3)

        waiting.end(token, with: .imported(report))
        waiting.end(token, with: .failed("why"))
        waiting.end(token, with: .cancelled)
        XCTAssertEqual(waiting.disappeared(token, place: .onTop), .removeOwnRoute)
        waiting.settleAll { _ in .covered }
        XCTAssertTrue(waiting.beginResolve(token) == false)
        waiting.resolved(token, .failure(FfiVaultError.NoImportWaiting))

        XCTAssertEqual(told.ends, [.imported(report)])
        // Ending it also made sure the core was not left holding it.
        XCTAssertEqual(told.coreDrops, 1)
        XCTAssertEqual(waiting.phase(of: token), .ended)
    }

    @MainActor
    func testWhenTheHolderItselfGoesTheCoreIsToldToDropWhatWasStillHeld() async {
        // `ImportView` owns the holder; when that screen goes — the path
        // was reset, the sheet it is in was dismissed — nothing is left
        // that could answer or cancel. The holder's last act is the drop.
        let told = await withHolder { waiting -> [Told] in
            let (waitingOne, toldWaiting) = self.hold(in: waiting, importId: 1)
            _ = waitingOne
            return [toldWaiting]
        }
        await settled { told[0].coreDrops == 1 }
        XCTAssertEqual(told[0].coreDrops, 1)
        XCTAssertEqual(told[0].ends, [], "there is nobody left to tell")

        // One that was dropped already, one a resolve used up and one a
        // lock wiped are not told about again when their holders go.
        //
        // "Nothing happened" has to be told apart from "nothing has
        // happened yet". So after those three holders, a fourth is let go
        // that *is* owed a drop — a control. Whatever the holders hand to
        // the main actor as they go is run in the order it was handed
        // over; once the control's drop has been seen, anything the three
        // before it had handed over has run as well.
        let registry = SecretHolderRegistry()
        let quiet = await withHolder(registry: registry) { waiting -> [Told] in
            let (dropped, toldDropped) = self.hold(in: waiting)
            waiting.dropInCore(dropped)
            return [toldDropped]
        }
        let usedUp = await withHolder { waiting -> [Told] in
            let (token, toldUsedUp) = self.hold(in: waiting)
            XCTAssertTrue(waiting.beginResolve(token))
            waiting.resolved(token, .success(FfiMergeReport(added: 0, updated: 0, skipped: 0)))
            return [toldUsedUp]
        }
        let locked = await withHolder(registry: registry) { waiting -> [Told] in
            let (_, toldLocked) = self.hold(in: waiting)
            registry.wipeAll()
            return [toldLocked]
        }
        let control = await withHolder { waiting -> [Told] in
            let (_, toldControl) = self.hold(in: waiting)
            return [toldControl]
        }
        await settled { control[0].coreDrops == 1 }
        XCTAssertEqual(control[0].coreDrops, 1, "the wait was long enough for a drop that was owed")
        XCTAssertEqual(quiet[0].coreDrops, 1, "dropped once, before its holder went — and not again")
        XCTAssertEqual(usedUp[0].coreDrops, 0)
        XCTAssertEqual(locked[0].coreDrops, 0)
    }

    @MainActor
    func testAHolderIsGoneAsSoonAsNothingHoldsItWhateverItWasHolding() {
        // The drops above are made by the holder's `deinit`. This is that
        // it runs when the screen that owns the holder lets go of it — the
        // holder is kept alive by nothing it holds: not by an import's
        // `onEnd`, not by the way to tell the core, not by the registry.
        weak var gone: WaitingImports?
        let registry = SecretHolderRegistry()
        do {
            let waiting = WaitingImports(registry: registry)
            gone = waiting
            let (token, _) = hold(in: waiting)
            _ = waiting.appeared(token, place: .onTop)
            XCTAssertNotNil(gone)
            XCTAssertEqual(registry.liveHolderCount, 1)
        }
        XCTAssertNil(gone)
        XCTAssertEqual(registry.liveHolderCount, 0)
    }

    /// Makes a holder, lets `body` use it, and lets go of it.
    @MainActor
    private func withHolder<T>(
        registry: SecretHolderRegistry = SecretHolderRegistry(), _ body: (WaitingImports) -> T
    ) async -> T {
        let waiting = WaitingImports(registry: registry)
        return body(waiting)
    }

    /// Gives the main actor's other work a chance to run until `done`.
    @MainActor
    private func settled(_ done: () -> Bool) async {
        for _ in 0..<200 where !done() {
            await Task.yield()
        }
    }

    @MainActor
    func testWhatIsDecidedDependsOnlyOnThePhaseThePlaceAndWhetherTheScreenIsShown() {
        // Every combination, held to what must be true of all of them.
        let phases: [WaitingImports.Phase] = [.choosing, .importing, .dropped, .ended]
        let places: [ImportRoutePlace] = [.onTop, .covered, .absent]
        for phase in phases {
            for place in places {
                for shown in [false, true] {
                    let what = "\(phase), \(place), shown: \(shown)"
                    let waiting = WaitingImports(registry: SecretHolderRegistry())
                    let (token, told) = hold(in: waiting)
                    if shown {
                        _ = waiting.appeared(token, place: .onTop)
                    }
                    switch phase {
                    case .choosing:
                        break
                    case .importing:
                        XCTAssertTrue(waiting.beginResolve(token))
                    case .dropped:
                        waiting.dropInCore(token)
                    case .ended:
                        waiting.end(token, with: .cancelled)
                    }
                    XCTAssertEqual(waiting.phase(of: token), phase, what)
                    let endsBefore = told.ends.count

                    let settle = waiting.settle(token, place: place)

                    // 1. A screen is only ever told to go when its route
                    //    is the last thing in the path.
                    if settle == .removeOwnRoute {
                        XCTAssertEqual(place, .onTop, what)
                    }
                    // 2. A resolve that is running is left entirely alone.
                    if phase == .importing {
                        XCTAssertEqual(settle, .nothing, what)
                        XCTAssertEqual(told.coreDrops, 0, what)
                        XCTAssertEqual(waiting.phase(of: token), .importing, what)
                    }
                    // 3. Covered, or gone from the path, and not being
                    //    carried out: the core is not holding it.
                    if phase != .importing, place != .onTop {
                        XCTAssertFalse(waiting.coreIsStillToBeTold(token), what)
                        XCTAssertEqual(told.coreDrops, 1, what)
                    }
                    // 4. Gone from the path and not on screen: nothing of
                    //    it is held, and its starting screen has been told.
                    if phase != .importing, place == .absent, !shown {
                        XCTAssertNil(waiting.value(for: token), what)
                        XCTAssertEqual(told.ends.count, 1, what)
                    }
                    // 5. On screen, it is never blanked by a settle.
                    if shown {
                        XCTAssertNotNil(waiting.value(for: token), what)
                    }
                    // 6. The starting screen is told at most once, and
                    //    "interrupted" only by a screen that is really
                    //    back: on screen, and on top.
                    XCTAssertLessThanOrEqual(told.ends.count, 1, what)
                    if told.ends.count > endsBefore, case .failed = told.ends[0] {
                        XCTAssertTrue(phase == .dropped && place == .onTop && shown, what)
                    }
                    // 7. Asked again, the answer is the same and nothing
                    //    more happens.
                    let dropsAfter = told.coreDrops
                    let endsAfter = told.ends
                    XCTAssertEqual(waiting.settle(token, place: place), settle, what)
                    XCTAssertEqual(told.coreDrops, dropsAfter, what)
                    XCTAssertEqual(told.ends, endsAfter, what)
                }
            }
        }
    }

    // MARK: Several questions about one account

    func testTwoConflictsThatNameTheSameEntryAreTwoQuestionsChosenByPosition() {
        // The file holds the account twice, with different settings; both
        // conflicts carry the phone entry's id. It is not an identity for
        // a row: the choices are by place in the list.
        let first = conflict(onPhone: settings(digits: 6), inFile: settings(digits: 8), differs: [.digits])
        let second = conflict(onPhone: settings(digits: 6), inFile: settings(digits: 7), differs: [.digits])
        XCTAssertEqual(first.entryId, second.entryId)
        let conflicts = [first, second]

        var selection = ImportChoiceSelection(questions: conflicts.count)
        selection.choose(.useFile, at: 1)
        XCTAssertEqual(selection.choices, [.keepPhone, .useFile], "the second, not 'the one with that id'")
        selection.choose(.keepBoth, at: 0)
        XCTAssertEqual(selection.choices, [.keepBoth, .useFile])

        // And each has its own rows.
        XCTAssertEqual(conflicts.map { ImportChoicesText.rows(for: $0, onPhone: phone()).map(\.inFile) }, [["8"], ["7"]])
    }

    // MARK: Names and notes are shown, and go nowhere else

    func testWhatHoldsNamesAndNotesDescribesItselfWithoutThem() {
        let marker = "RECOVERY-CODE-1234"
        let noted = conflict(
            issuer: "Issuer \(marker)", account: "account \(marker)",
            onPhone: settings(), inFile: settings(), differs: [.note], fileNote: "note \(marker)"
        )
        let waiting = WaitingImport(importId: 7, conflicts: [noted], rest: forecast(0, 0), onEnd: { _ in })
        let rows = ImportChoicesText.rows(for: noted, onPhone: phone(note: "phone \(marker)"))
        XCTAssertEqual(rows.first?.inFile, "note \(marker)", "shown")
        XCTAssertEqual(rows.first?.onPhone, "phone \(marker)", "shown")

        var described: [String] = [
            String(describing: waiting), String(reflecting: waiting), "\(waiting)",
            String(describing: rows), String(reflecting: rows), "\(rows[0])",
        ]
        var dumped = ""
        dump(waiting, to: &dumped)
        dump(rows, to: &dumped)
        described.append(dumped)
        for text in described {
            XCTAssertFalse(text.contains(marker), text)
            XCTAssertFalse(text.contains("RECOVERY"), text)
        }
        XCTAssertEqual(String(describing: waiting), "WaitingImport(1 asked about)")
        XCTAssertEqual(String(describing: rows[0]), "ImportConflictRow(Note)")
    }

    @MainActor
    func testTheHolderDescribesItselfWithoutAnythingItHolds() {
        // The holder is what keeps the names and the notes while an
        // import waits — in every phase an import can be in.
        let marker = "RECOVERY-CODE-1234"
        let noted = conflict(
            issuer: "Issuer \(marker)", account: "account \(marker)",
            onPhone: settings(), inFile: settings(), differs: [.note], fileNote: "note \(marker)"
        )
        let holder = WaitingImports(registry: SecretHolderRegistry())
        let token = holder.hold(
            WaitingImport(importId: 31_415_926, conflicts: [noted], rest: forecast(0, 0), onEnd: { _ in }),
            dropInCore: {}
        )
        XCTAssertEqual(holder.value(for: token)?.conflicts.first?.fileNote, "note \(marker)", "held")

        func described() -> [String] {
            var dumped = ""
            dump(holder, to: &dumped)
            dump(holder.contents, to: &dumped)
            return [
                String(describing: holder), String(reflecting: holder), "\(holder)", dumped,
                String(describing: holder.contents), String(reflecting: holder.contents),
                String(describing: holder.phase(of: token) as Any),
            ]
        }
        var everything = described()
        _ = holder.appeared(token, place: .onTop)
        everything += described()
        XCTAssertTrue(holder.beginResolve(token))
        everything += described()
        holder.resolved(token, .failure(FfiVaultError.Io("x")))
        everything += described()

        for text in everything {
            XCTAssertFalse(text.contains(marker), text)
            XCTAssertFalse(text.contains("RECOVERY"), text)
            XCTAssertFalse(text.contains("31415926"), "nor the import's id: \(text)")
        }
        XCTAssertEqual(String(describing: holder), "WaitingImports")
        XCTAssertTrue(Mirror(reflecting: holder).children.isEmpty, "nothing for a debugger to walk into")
    }

    @MainActor
    func testTheHoldersContentsAreDifferentWheneverWhatItHoldsIs() {
        // What `ImportView` watches, next to the path: it settles the
        // holder whenever this changes. Every way an import can be taken
        // in, moved on or let go of has to show in it — otherwise there is
        // a change nothing is told of.
        let registry = SecretHolderRegistry()
        let holder = WaitingImports(registry: registry)
        var seen: [WaitingImports.Contents] = [holder.contents]
        func changed(_ what: String, file: StaticString = #filePath, line: UInt = #line) {
            let now = holder.contents
            XCTAssertNotEqual(now, seen.last, what, file: file, line: line)
            seen.append(now)
        }
        XCTAssertTrue(holder.contents.isEmpty)

        let (token, _) = hold(in: holder)
        changed("an import was taken in")
        XCTAssertFalse(holder.contents.isEmpty)
        _ = holder.appeared(token, place: .onTop)
        changed("its screen came on screen")
        _ = holder.settle(token, place: .covered)
        changed("it was dropped under another screen")
        _ = holder.disappeared(token, place: .covered)
        changed("its screen went off screen")
        _ = holder.appeared(token, place: .onTop)
        changed("it was come back to, and ended")
        holder.release(token)
        changed("it was let go of")
        XCTAssertTrue(holder.contents.isEmpty)

        let (second, _) = hold(in: holder)
        changed("another was taken in")
        XCTAssertTrue(holder.beginResolve(second))
        changed("it is being carried out")
        holder.resolved(second, .success(FfiMergeReport(added: 1, updated: 0, skipped: 0)))
        changed("it was carried out")
        registry.wipeAll()
        changed("the vault locked")
        XCTAssertTrue(holder.contents.isEmpty)

        // And it is the same when nothing has changed.
        XCTAssertEqual(holder.contents, holder.contents)
        let (third, _) = hold(in: holder)
        let before = holder.contents
        XCTAssertEqual(holder.settle(third, place: .onTop), .nothing)
        XCTAssertEqual(holder.contents, before, "settling an import that is where it should be changes nothing")
    }

    @MainActor
    func testAnImportHeldWithNoScreenInThePathIsEndedWhenTheHolderIsNextSettledWhateverLeftItSo() {
        // Review, 2026-12-13: the Google scanner's "Done" took the choices
        // screen's route off the path before the screen had been drawn.
        // The path was then exactly as it had been before the push — a
        // watcher of the path alone is told of nothing — and no hook of
        // the screen ran, since there never was one. What did change is
        // the holder; settling it on that is what finds the import.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let empty = waiting.contents
        let (token, told) = hold(in: waiting)
        XCTAssertNotEqual(waiting.contents, empty, "the change that is noticed")

        // …settled against a path its route is not in.
        waiting.settleAll { _ in .absent }

        XCTAssertEqual(told.coreDrops, 1, "the core is told to drop it")
        XCTAssertEqual(told.ends, [.cancelled], "the screen that started it is told: its gate opens again")
        XCTAssertNil(waiting.value(for: token))
        XCTAssertTrue(waiting.contents.isEmpty)
    }

    func testNoFailureOfAResolveCarriesANameOrANote() {
        // Every sentence a failed resolve can end in is one of a fixed
        // few: nothing of the import is in any of them.
        let errors: [Error] = [
            FfiVaultError.NoImportWaiting, FfiVaultError.WrongNumberOfChoices(expected: 1, got: 0),
            FfiVaultError.Io("x"), FfiVaultError.Malformed("x"), FfiVaultError.Malformed(FailedSave.readBackCoreText),
            FfiVaultError.EntryNotFound, CoreBrokeOff(),
        ]
        let allowed: Set<String> = [
            "This import was interrupted. Import the file again.",
            "Ferrum couldn't save your vault. Nothing was imported.",
        ]
        for error in errors {
            guard case .leave(let message, _) = ImportChoicesText.failure(for: error) else {
                return XCTFail("\(error)")
            }
            XCTAssertTrue(allowed.contains(message), message)
        }
    }

    func testNothingOfAWaitingImportCanBeWrittenOut() {
        // An import id means something only to the process that was given
        // it, and the accounts asked about are the user's own: neither is
        // something that can be encoded, so neither can be put into scene
        // storage, app storage, a file or a restorable navigation path.
        let demo = conflict(onPhone: settings(), inFile: settings(digits: 8), differs: [.digits])
        let waiting = WaitingImport(importId: 7, conflicts: [demo], rest: forecast(0, 0), onEnd: { _ in })
        XCTAssertFalse((waiting as Any) is Encodable)
        XCTAssertFalse((ImportChoiceSelection(questions: 1) as Any) is Encodable)
        XCTAssertFalse((ImportChoicesEnd.cancelled as Any) is Encodable)
        XCTAssertFalse((ImportChoicesText.rows(for: demo, onPhone: phone())[0] as Any) is Encodable)
    }

    @MainActor
    func testTheNavigationPathCarriesATokenThatCannotBeRestored() {
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        let demo = conflict(onPhone: settings(), inFile: settings(digits: 8), differs: [.digits])
        let route = ImportChoicesRoute(
            token: waiting.hold(
                WaitingImport(importId: 7, conflicts: [demo], rest: forecast(0, 0), onEnd: { _ in }),
                dropInCore: {}
            )
        )
        // The route is all a navigation path holds of the import. It is
        // not codable, so a path with it in it has nothing to save; and
        // its description gives away nothing of the import.
        XCTAssertFalse((route as Any) is Encodable)
        XCTAssertFalse((route.token as Any) is Encodable)
        for text in [String(describing: route), String(reflecting: route)] {
            XCTAssertFalse(text.contains("Demo Cloud"), text)
            XCTAssertFalse(text.contains("alex-dev"), text)
        }
    }

    // MARK: What the shell holds, and the lock

    @MainActor
    func testAWaitingImportIsHeldByTokenAndDroppedByTheLocksWipe() {
        let registry = SecretHolderRegistry()
        let waiting = WaitingImports(registry: registry)
        let demo = conflict(onPhone: settings(), inFile: settings(digits: 8), differs: [.digits])
        let token = waiting.hold(
            WaitingImport(importId: 7, conflicts: [demo], rest: forecast(9, 0), onEnd: { _ in }),
            dropInCore: {}
        )
        XCTAssertEqual(waiting.value(for: token)?.importId, 7)
        XCTAssertEqual(waiting.value(for: token)?.conflicts, [demo])
        XCTAssertEqual(ImportChoicesRoute(token: token), ImportChoicesRoute(token: token))

        // What `VaultSession.lock()` does first of all.
        registry.wipeAll()

        XCTAssertNil(waiting.value(for: token), "the accounts, the notes and the import's id are gone")
        XCTAssertEqual(waiting.count, 0)
    }
}
