//
//  LongNameLayoutTests.swift
//  FerrumAuthenticatorTests
//
//  An issuer or an account name may be 255 characters long (`FORMAT.md`
//  §3a). Three places that show a name are laid out here, off screen, and
//  measured: the code-list row, a card on "Choose which to keep", and the
//  box that names the accounts keeping a vault from being exported. In
//  each, a name is one line — so a very long name must leave the view
//  exactly as tall as a short one does. (Before 2026-12-12 a code-list row
//  with a 255-character issuer was more than twice as tall as its
//  neighbours.) VoiceOver is still given the whole name; that is in the
//  text tests, not here.
//
//  One place shows more of a name than a line: the "Issuer" and "Account"
//  rows of a card, where the phone's name and the file's are what is being
//  chosen between. There a name is held to three lines, as a note is — on
//  either side, with or without spaces to break at, and in the layout for
//  the accessibility text sizes too.
//
//  What is not here because it cannot be measured this way: the Entry
//  detail title, which is a navigation-bar item, and the QR sheet. Those
//  are checks on a device.
//

import SwiftUI
import XCTest
@testable import FerrumAuthenticator

#if canImport(UIKit)
import UIKit
#else
import AppKit
#endif

final class LongNameLayoutTests: XCTestCase {

    private let width: CGFloat = 358
    /// 255 characters, in words, so that it would wrap if it were allowed
    /// to.
    private let long = String(repeating: "Long name ", count: 25) + "end!!"

    @MainActor
    private func height<Content: View>(of view: Content, width: CGFloat? = nil) -> CGFloat {
        let width = width ?? self.width
        let sized = view.frame(width: width)
        #if canImport(UIKit)
        let host = UIHostingController(rootView: sized)
        #else
        let host = NSHostingController(rootView: sized)
        #endif
        return host.sizeThatFits(in: CGSize(width: width, height: 100_000)).height
    }

    /// How wide a view would be if nothing held it in.
    @MainActor
    private func idealWidth<Content: View>(of view: Content) -> CGFloat {
        let free = view.fixedSize()
        #if canImport(UIKit)
        let host = UIHostingController(rootView: free)
        #else
        let host = NSHostingController(rootView: free)
        #endif
        return host.sizeThatFits(in: CGSize(width: 100_000, height: 100_000)).width
    }

    // MARK: The code list

    @MainActor
    private func row(issuer: String?, account: String) -> some View {
        CodeRowView(
            entry: FfiEntry(
                id: "x", otpType: .totp, issuer: issuer, account: account, algorithm: .sha1, digits: 6,
                periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
            ),
            code: FfiCode(code: "123456", validUntil: 30),
            secondsRemaining: 18,
            periodSecs: 30,
            hideUntilTapped: false,
            onCopy: {},
            onShowDetail: {}
        )
    }

    @MainActor
    func testACodeListRowIsAsTallWithA255CharacterNameAsWithAShortOne() {
        XCTAssertEqual(long.count, 255)
        let short = height(of: row(issuer: "GitHub", account: "alex-dev"))
        XCTAssertGreaterThan(short, 0)
        XCTAssertEqual(height(of: row(issuer: long, account: "alex-dev")), short, "a long issuer is one line")
        XCTAssertEqual(height(of: row(issuer: "GitHub", account: long)), short, "a long account name is one line")
        XCTAssertEqual(height(of: row(issuer: long, account: long)), short)

        // With no issuer the account name is the row's title: one line too.
        let bare = height(of: row(issuer: nil, account: "alex-dev"))
        XCTAssertEqual(height(of: row(issuer: nil, account: long)), bare)
        XCTAssertLessThan(bare, short, "the measuring measures: one line of name fewer is a shorter row")
    }

    // MARK: Choose which to keep

    private func conflict(issuer: String?, account: String, note: String? = nil) -> FfiImportConflict {
        let phone = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
        let file = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 8, periodSecs: 30, counter: nil)
        return FfiImportConflict(
            entryId: "x", issuer: issuer, account: account, onPhone: phone, inFile: file,
            differs: note == nil ? [.digits] : [.digits, .note], fileNote: note
        )
    }

    @MainActor
    private func card(_ conflict: FfiImportConflict, stacked: Bool = false) -> some View {
        // Headed by the phone's entry, as on the screen — which has the
        // same names as the conflict here.
        ImportConflictCard(
            position: 0,
            conflict: conflict,
            onPhone: FfiEntry(
                id: conflict.entryId, otpType: .totp, issuer: conflict.issuer, account: conflict.account,
                algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0,
                createdAt: 0, updatedAt: 0
            ),
            choice: .keepPhone,
            stacked: stacked,
            onChoose: { _ in }
        )
    }

    @MainActor
    func testAChoicesCardIsAsTallWithA255CharacterNameAsWithAShortOne() {
        for stacked in [false, true] {
            let short = height(of: card(conflict(issuer: "Demo Cloud", account: "alex-dev"), stacked: stacked))
            XCTAssertGreaterThan(short, 0)
            XCTAssertEqual(
                height(of: card(conflict(issuer: long, account: long), stacked: stacked)), short, "stacked: \(stacked)"
            )
            XCTAssertEqual(
                height(of: card(conflict(issuer: nil, account: long), stacked: stacked)),
                height(of: card(conflict(issuer: nil, account: "alex-dev"), stacked: stacked)),
                "stacked: \(stacked)"
            )
        }
    }

    @MainActor
    func testANoteOnAChoicesCardIsShownOnAtMostThreeLines() {
        let oneLine = height(of: card(conflict(issuer: "Demo Cloud", account: "alex-dev", note: "VPN")))
        let aParagraph = String(repeating: "recovery codes and other things ", count: 12)
        let theLongestNote = String(repeating: "recovery codes and other things ", count: 128)
        XCTAssertEqual(theLongestNote.count, 4_096)

        let three = height(of: card(conflict(issuer: "Demo Cloud", account: "alex-dev", note: aParagraph)))
        XCTAssertGreaterThan(three, oneLine, "a longer note takes more lines")
        XCTAssertEqual(
            height(of: card(conflict(issuer: "Demo Cloud", account: "alex-dev", note: theLongestNote))), three,
            "but never more than three"
        )
    }

    @MainActor
    func testACardIsHeadedByThePhonesEntryHoweverLongTheFilesNamesAre() {
        // The conflict's own names are the file's. The header does not
        // show them — so their length cannot change the card's height —
        // and the phone's own long name is one line.
        let short = conflict(issuer: "Demo Cloud", account: "alex-dev")
        let filesNamesAreLong = conflict(issuer: long, account: long)
        func card(_ conflict: FfiImportConflict, issuer: String?, account: String) -> some View {
            ImportConflictCard(
                position: 0,
                conflict: conflict,
                onPhone: FfiEntry(
                    id: conflict.entryId, otpType: .totp, issuer: issuer, account: account, algorithm: .sha1,
                    digits: 6, periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0, createdAt: 0,
                    updatedAt: 0
                ),
                choice: .keepPhone,
                stacked: false,
                onChoose: { _ in }
            )
        }
        let reference = height(of: card(short, issuer: "Demo Cloud", account: "alex-dev"))
        XCTAssertEqual(height(of: card(filesNamesAreLong, issuer: "Demo Cloud", account: "alex-dev")), reference)
        XCTAssertEqual(height(of: card(short, issuer: long, account: long)), reference)

        // And it is the phone's entry in what the header shows, which a
        // height cannot tell (a name is one line either way). The width
        // the card would take if nothing held it in can: it is as wide as
        // the name it is headed by.
        let headedByShortNames = idealWidth(of: card(short, issuer: "Demo Cloud", account: "alex-dev"))
        XCTAssertEqual(
            idealWidth(of: card(filesNamesAreLong, issuer: "Demo Cloud", account: "alex-dev")), headedByShortNames,
            "the file's names are not in the header"
        )
        XCTAssertGreaterThan(
            idealWidth(of: card(short, issuer: long, account: long)), headedByShortNames + 500,
            "the phone's are"
        )
    }

    @MainActor
    func testEveryRowTheCoreNamesAddsToTheCard() {
        // The measuring measures: a card with two rows is taller than a
        // card with one.
        let one = height(of: card(conflict(issuer: "Demo Cloud", account: "alex-dev")))
        let two = height(of: card(conflict(issuer: "Demo Cloud", account: "alex-dev", note: "VPN")))
        XCTAssertGreaterThan(two, one)
    }

    // MARK: Choose which to keep: the two name rows

    /// A card for an entry the import found by its id, whose names the
    /// file has differently: `differs` names them, the conflict carries
    /// the file's, the phone's entry has the phone's.
    @MainActor
    private func renamedCard(
        phoneIssuer: String? = "Demo Cloud", phoneAccount: String = "alex-dev",
        fileIssuer: String? = "Demo Cloud Ltd", fileAccount: String = "alex@example.com",
        differs: [FfiConflictField], stacked: Bool = false, choice: FfiConflictChoice = .keepPhone
    ) -> some View {
        let settings = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
        return ImportConflictCard(
            position: 0,
            conflict: FfiImportConflict(
                entryId: "x", issuer: fileIssuer, account: fileAccount, onPhone: settings, inFile: settings,
                differs: differs, fileNote: differs.contains(.note) ? "n" : nil
            ),
            onPhone: FfiEntry(
                id: "x", otpType: .totp, issuer: phoneIssuer, account: phoneAccount, algorithm: .sha1, digits: 6,
                periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
            ),
            choice: choice,
            stacked: stacked,
            onChoose: { _ in }
        )
    }

    /// 255 characters with nowhere to break.
    private let unbroken = String(repeating: "W", count: 255)
    /// Longer than a name may now be: only a vault from before the limits
    /// holds one.
    private let overTheLimit = String(repeating: "Long name ", count: 100)

    @MainActor
    func testAnAccountRowHoldsALongNameToThreeLinesOnEitherSide() {
        XCTAssertEqual(unbroken.count, 255)
        XCTAssertEqual(overTheLimit.count, 1_000)
        for stacked in [false, true] {
            let short = height(of: renamedCard(differs: [.account], stacked: stacked))
            XCTAssertGreaterThan(short, 0)

            // The file's name is long. (The header is the phone's entry
            // and stays as it was.)
            let fileLong = height(of: renamedCard(fileAccount: long, differs: [.account], stacked: stacked))
            XCTAssertGreaterThan(fileLong, short, "more of a long name is shown than one line; stacked: \(stacked)")
            XCTAssertEqual(
                height(of: renamedCard(fileAccount: overTheLimit, differs: [.account], stacked: stacked)), fileLong,
                "but no more however long it is; stacked: \(stacked)"
            )
            XCTAssertEqual(
                height(of: renamedCard(fileAccount: unbroken, differs: [.account], stacked: stacked)), fileLong,
                "a name with nowhere to break is held to the same; stacked: \(stacked)"
            )

            // The phone's name is long: three lines of it in the row, and
            // still one line of it in the header above.
            XCTAssertEqual(
                height(of: renamedCard(phoneAccount: long, differs: [.account], stacked: stacked)), fileLong,
                "stacked: \(stacked)"
            )
            XCTAssertEqual(
                height(of: renamedCard(phoneAccount: unbroken, differs: [.account], stacked: stacked)), fileLong,
                "stacked: \(stacked)"
            )
            // Both.
            let bothLong = height(
                of: renamedCard(phoneAccount: long, fileAccount: long, differs: [.account], stacked: stacked)
            )
            if stacked {
                // Each side is on lines of its own there.
                XCTAssertGreaterThan(bothLong, fileLong)
                XCTAssertEqual(
                    height(of: renamedCard(
                        phoneAccount: overTheLimit, fileAccount: unbroken, differs: [.account], stacked: true
                    )),
                    bothLong
                )
            } else {
                XCTAssertEqual(bothLong, fileLong, "side by side: the row is as tall as its taller side")
            }
        }
    }

    @MainActor
    func testAnIssuerRowHoldsALongNameToThreeLinesAsANoteRowDoes() {
        for stacked in [false, true] {
            let short = height(of: renamedCard(differs: [.issuer], stacked: stacked))
            let phoneLong = height(of: renamedCard(phoneIssuer: long, differs: [.issuer], stacked: stacked))
            let fileLong = height(of: renamedCard(fileIssuer: long, differs: [.issuer], stacked: stacked))
            XCTAssertGreaterThan(fileLong, short, "stacked: \(stacked)")
            XCTAssertEqual(phoneLong, fileLong, "stacked: \(stacked)")
            XCTAssertEqual(
                height(of: renamedCard(fileIssuer: overTheLimit, differs: [.issuer], stacked: stacked)), fileLong,
                "stacked: \(stacked)"
            )
            XCTAssertEqual(
                height(of: renamedCard(phoneIssuer: unbroken, differs: [.issuer], stacked: stacked)), fileLong,
                "stacked: \(stacked)"
            )
            // An absent issuer is "None": one line, as a one-word name is.
            // Measured against a name that is one line in any font. The
            // helper's own "Demo Cloud Ltd" is not: side by side, in the
            // app's font on iOS, it takes two lines of the file's column
            // (the owner's Simulator run of 2026-12-13: 213 against 193),
            // though it takes one with the Mac's font, where this test was
            // first run. That is the row doing what it should; `short`
            // was the wrong yardstick for "one line".
            let oneLine = height(of: renamedCard(fileIssuer: "Demo", differs: [.issuer], stacked: stacked))
            XCTAssertLessThanOrEqual(oneLine, short, "stacked: \(stacked)")
            XCTAssertEqual(
                height(of: renamedCard(fileIssuer: nil, differs: [.issuer], stacked: stacked)), oneLine,
                "stacked: \(stacked)"
            )
        }

        // Three lines, which is what a note is held to: a card whose one
        // row is a name far longer than three lines is exactly as tall as
        // a card whose one row is a note far longer than three lines.
        let theLongestNote = String(repeating: "recovery codes and other things ", count: 128)
        let noted = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
        let noteCard = ImportConflictCard(
            position: 0,
            conflict: FfiImportConflict(
                entryId: "x", issuer: "Demo Cloud", account: "alex-dev", onPhone: noted, inFile: noted,
                differs: [.note], fileNote: theLongestNote
            ),
            onPhone: FfiEntry(
                id: "x", otpType: .totp, issuer: "Demo Cloud", account: "alex-dev", algorithm: .sha1, digits: 6,
                periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
            ),
            choice: .keepPhone,
            stacked: false,
            onChoose: { _ in }
        )
        XCTAssertEqual(
            height(of: renamedCard(fileIssuer: overTheLimit, differs: [.issuer])), height(of: noteCard),
            "a name row and a note row are held to the same number of lines"
        )
    }

    @MainActor
    func testBothNameRowsLongAreTwoRowsOfThreeLinesAndTheChoiceInForceDoesNotChangeTheLayout() {
        let oneRow = height(of: renamedCard(fileIssuer: long, differs: [.issuer]))
        let twoRows = height(of: renamedCard(fileIssuer: long, fileAccount: long, differs: [.issuer, .account]))
        XCTAssertGreaterThan(twoRows, oneRow)
        XCTAssertEqual(
            height(of: renamedCard(
                phoneIssuer: unbroken, phoneAccount: overTheLimit, fileIssuer: overTheLimit, fileAccount: unbroken,
                differs: [.issuer, .account]
            )),
            twoRows,
            "every side of both rows as long as can be"
        )
        // Dimming a column is a colour: no choice makes a card taller.
        for choice in [FfiConflictChoice.keepPhone, .useFile, .keepBoth] {
            XCTAssertEqual(
                height(of: renamedCard(
                    fileIssuer: long, fileAccount: long, differs: [.issuer, .account], choice: choice
                )),
                twoRows, "\(choice)"
            )
        }
        // And a long name in a row leaves the card as wide as it is given:
        // it does not push the three choices or the other column out.
        let narrow = height(
            of: renamedCard(fileIssuer: unbroken, fileAccount: unbroken, differs: [.issuer, .account]), width: 320
        )
        XCTAssertEqual(
            narrow,
            height(of: renamedCard(fileIssuer: long, fileAccount: long, differs: [.issuer, .account]), width: 320),
            "at the narrowest iPhone width too"
        )
    }

    // MARK: The accounts that keep a vault from being exported

    @MainActor
    func testAnExportBlockerIsNamedOnOneLineHoweverLongItsNameIs() throws {
        func box(named name: String) throws -> some View {
            let entry = FfiEntry(
                id: "a", otpType: .totp, issuer: name, account: "a", algorithm: .sha1, digits: 6,
                periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
            )
            let notice = try XCTUnwrap(ExportBlockersNotice(
                blockers: [FfiExportBlocker(entryId: "a", reasons: [.issuerTooLong])], entries: [entry]
            ))
            return ExportBlockersBox(notice: notice)
        }
        // These are the names that are too long: that is why they are
        // listed.
        let tooLong = String(repeating: "Long name ", count: 30)
        let short = height(of: try box(named: "Demo Cloud"))
        XCTAssertGreaterThan(short, 0)
        XCTAssertEqual(height(of: try box(named: tooLong)), short)
    }

    @MainActor
    func testTheSentencesAroundALongBlockerNameAreShownWhole() throws {
        // The name is held to one line; the sentences above and below it
        // are not. Beside a name far wider than the box they were once
        // laid out on one line as well, and cut off (seen in a render).
        // Whole means: in a narrow box they take more lines than in a
        // wide one.
        let entry = FfiEntry(
            id: "a", otpType: .totp, issuer: String(repeating: "Long name ", count: 30), account: "a",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0,
            createdAt: 0, updatedAt: 0
        )
        let notice = try XCTUnwrap(ExportBlockersNotice(
            blockers: [FfiExportBlocker(
                entryId: "a", reasons: [.issuerTooLong, .accountTooLong, .noteTooLong, .secretTooLong, .tooMuchUnknownData]
            )],
            entries: [entry]
        ))
        let narrow = height(of: ExportBlockersBox(notice: notice), width: 220)
        let wide = height(of: ExportBlockersBox(notice: notice), width: 2_000)
        XCTAssertGreaterThan(narrow, wide + 30, "the headline and the reasons wrap instead of being cut off")
    }
}
