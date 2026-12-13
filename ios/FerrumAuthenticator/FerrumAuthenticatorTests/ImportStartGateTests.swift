//
//  ImportStartGateTests.swift
//  FerrumAuthenticatorTests
//
//  Whether an import may be started from a screen right now
//  (`ImportStartGate`): what every import screen asks in its button's own
//  action, instead of relying on the button having been drawn disabled.
//
//  The case it was made for (review, 2026-12-12): the pasted-list screen
//  calls the core synchronously, so a second tap made during a long import
//  is delivered the moment the call returns. The first tap's list has
//  asked which accounts to keep and the field has been emptied; the second
//  tap used to import the empty field, which ended the import that was
//  waiting. What that does in the real core is in `ImportChoicesCoreTests`
//  (`testAnEmptyImportEndsTheOneThatIsWaiting…`); here, that the gate
//  refuses it.
//
//  The whole decision is the gate's — in flight, waiting, and whether
//  there is anything to import from — and is tested here as the one call a
//  screen makes (`begin(with:)`) and the one question its button is
//  disabled by (`canBegin(with:)`). Nothing of it is restated in a test.
//  What no test here can see is that each screen does make that call:
//  that is six lines, read.
//

import XCTest
@testable import FerrumAuthenticator

final class ImportStartGateTests: XCTestCase {

    private let list = "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8"

    func testNothingIsInFlightAndNothingWaitsAtFirst() {
        let gate = ImportStartGate()
        XCTAssertFalse(gate.isImporting)
        XCTAssertFalse(gate.isAwaitingChoices)
        XCTAssertFalse(gate.isBusy)
        XCTAssertTrue(gate.canBegin(with: .pickedFile))
    }

    func testASecondImportIsNotStartedWhileOneIsInFlight() {
        var gate = ImportStartGate()
        XCTAssertTrue(gate.begin(with: .pickedFile))
        XCTAssertTrue(gate.isImporting)
        XCTAssertTrue(gate.isBusy)
        // The second tap — and the third — whatever they would import from.
        for source in [ImportStartGate.Source.pickedFile, .scannedCode, .pastedList(list), .passphrase("a passphrase")] {
            XCTAssertFalse(gate.canBegin(with: source), "\(source)")
            XCTAssertFalse(gate.begin(with: source), "\(source)")
        }
        XCTAssertTrue(gate.isImporting, "a refused start changes nothing")
        XCTAssertFalse(gate.isAwaitingChoices)
    }

    func testAnImportThatCameBackWithAReportOrFailedLeavesTheScreenFreeToStartAnother() {
        var gate = ImportStartGate()
        XCTAssertTrue(gate.begin(with: .passphrase("the wrong passphrase")))
        gate.failed(FfiVaultError.WrongPassphrase)
        XCTAssertFalse(gate.isBusy)
        XCTAssertTrue(gate.begin(with: .passphrase("the right one")), "a wrong passphrase is corrected and tried again")
        gate.imported()
        XCTAssertFalse(gate.isImporting)
        // And a file that could not be read, or a screen that was left
        // while the call ran, frees it as well.
        XCTAssertTrue(gate.begin(with: .pickedFile))
        gate.stopped()
        XCTAssertFalse(gate.isBusy)
    }

    func testNoImportIsStartedWhileOneIsWaitingForTheUsersChoices() {
        // The tap that arrives as the first call returns: the call is
        // over, so "in flight" alone would let it through. Starting any
        // import ends the one that waits.
        var gate = ImportStartGate()
        XCTAssertTrue(gate.begin(with: .pickedFile))
        gate.asked()
        XCTAssertFalse(gate.isImporting, "the spinner stops")
        XCTAssertTrue(gate.isAwaitingChoices)
        XCTAssertTrue(gate.isBusy)
        for source in [ImportStartGate.Source.pickedFile, .scannedCode, .pastedList(list), .passphrase("a passphrase")] {
            XCTAssertFalse(gate.canBegin(with: source), "\(source)")
            XCTAssertFalse(gate.begin(with: source), "the queued tap: \(source)")
        }
        XCTAssertTrue(gate.isAwaitingChoices, "a refused start does not end the wait")
        XCTAssertFalse(gate.isImporting)

        // The choices ended — imported, failed or backed out of.
        for end in [ImportChoicesEnd.imported(FfiMergeReport(added: 1, updated: 0, skipped: 0)), .failed("x"), .cancelled] {
            var ending = gate
            ending.choicesEnded(end)
            XCTAssertFalse(ending.isBusy, "\(end)")
            XCTAssertTrue(ending.begin(with: .pickedFile), "\(end)")
        }
    }

    func testTheWaitEndsOnlyWhenTheChoicesDo() {
        var gate = ImportStartGate()
        XCTAssertTrue(gate.begin(with: .scannedCode))
        gate.asked()
        // Nothing else is "finished" while it waits: there is no call in
        // flight for any of these to end.
        let waiting = gate
        gate.imported()
        gate.failed(FfiVaultError.Io("x"))
        gate.stopped()
        XCTAssertEqual(gate, waiting)
        XCTAssertTrue(gate.isAwaitingChoices)
        XCTAssertFalse(gate.begin(with: .scannedCode))
        gate.choicesEnded(.cancelled)
        gate.choicesEnded(.cancelled)
        XCTAssertEqual(gate, ImportStartGate(), "back to where it began")
        // And an end that nothing was waiting for leaves nothing behind.
        gate.choicesEnded(.failed("x"))
        XCTAssertEqual(gate, ImportStartGate())
    }

    func testAFieldWithNothingInItIsNothingToStartOn() {
        // What the first tap leaves behind in the pasted-list field —
        // spaces and line breaks count as nothing — and a passphrase that
        // has not been typed.
        var gate = ImportStartGate()
        for nothing in ["", " ", "\n", " \n\t  \r\n"] {
            XCTAssertFalse(gate.canBegin(with: .pastedList(nothing)), "\(nothing.count) characters of nothing")
            XCTAssertFalse(gate.begin(with: .pastedList(nothing)), "\(nothing.count) characters of nothing")
        }
        XCTAssertFalse(gate.canBegin(with: .passphrase("")))
        XCTAssertFalse(gate.begin(with: .passphrase("")))
        XCTAssertEqual(gate, ImportStartGate(), "a start that was refused for want of anything to import changed nothing")

        // Something — what it is, is the core's to say. A passphrase of
        // spaces is a passphrase.
        XCTAssertTrue(gate.canBegin(with: .pastedList("\n  not a link\n")))
        XCTAssertTrue(gate.canBegin(with: .pastedList(list)))
        XCTAssertTrue(gate.canBegin(with: .passphrase(" ")))
        XCTAssertTrue(gate.canBegin(with: .pickedFile))
        XCTAssertTrue(gate.canBegin(with: .scannedCode))
        XCTAssertEqual(gate, ImportStartGate(), "asking starts nothing")
    }

    func testWhatAButtonIsDisabledByIsExactlyWhatItsActionIsRefusedFor() {
        // In every state, for every source: `canBegin` and `begin` agree.
        let sources: [ImportStartGate.Source] = [
            .pickedFile, .scannedCode, .pastedList(list), .pastedList("  \n"), .passphrase("p"), .passphrase(""),
        ]
        var inFlight = ImportStartGate()
        XCTAssertTrue(inFlight.begin(with: .pickedFile))
        var waiting = ImportStartGate()
        XCTAssertTrue(waiting.begin(with: .pickedFile))
        waiting.asked()
        for (name, state) in [("free", ImportStartGate()), ("in flight", inFlight), ("waiting", waiting)] {
            for source in sources {
                var gate = state
                let could = gate.canBegin(with: source)
                XCTAssertEqual(gate.begin(with: source), could, "\(name), \(source)")
                XCTAssertEqual(gate.isImporting, could || state.isImporting, "\(name), \(source)")
            }
        }
    }

    func testTheSecondTapOnThePastedListScreenIsRefusedEitherWay() {
        // The screen's action is this one call, with the field as it is
        // at that moment — for the two things the first tap can have left:
        // an import that asked, and one that was carried out. Either way
        // the field has been emptied.
        var gate = ImportStartGate()
        var field = list

        XCTAssertTrue(gate.begin(with: .pastedList(field)))
        field = ""
        gate.asked()
        XCTAssertFalse(gate.begin(with: .pastedList(field)), "the queued tap")
        XCTAssertFalse(gate.begin(with: .pastedList(list)), "refused for the wait alone, too")
        XCTAssertFalse(gate.isImporting, "and the refused tap did not start anything")

        gate.choicesEnded(.cancelled)
        XCTAssertFalse(gate.begin(with: .pastedList(field)), "back from the choices with an empty field: nothing to import")

        field = list
        XCTAssertTrue(gate.begin(with: .pastedList(field)))
        field = ""
        gate.imported()
        XCTAssertFalse(gate.begin(with: .pastedList(field)), "carried out, the field emptied: the queued tap again")
    }

    func testASourceDoesNotDescribeItselfByWhatWasTyped() {
        // It carries a list of setup links, or a passphrase, for the
        // length of one call.
        let marker = "SECRET-JBSWY3DPEHPK3PXP"
        for source in [ImportStartGate.Source.pastedList(marker), .passphrase(marker)] {
            var dumped = ""
            dump(source, to: &dumped)
            for text in [String(describing: source), String(reflecting: source), "\(source)", dumped] {
                XCTAssertFalse(text.contains(marker), text)
                XCTAssertFalse(text.contains("JBSWY"), text)
            }
        }
        XCTAssertEqual(String(describing: ImportStartGate.Source.pastedList(marker)), "pastedList")
        XCTAssertEqual(String(describing: ImportStartGate.Source.passphrase(marker)), "passphrase")
        XCTAssertEqual(String(describing: ImportStartGate.Source.pickedFile), "pickedFile")
        XCTAssertEqual(String(describing: ImportStartGate.Source.scannedCode), "scannedCode")
    }
}
