//
//  MigrationScanTests.swift
//  FerrumAuthenticatorTests
//
//  What the Google Authenticator import keeps count of while its camera is
//  open (`MigrationScan.swift`): which scanned codes it has dealt with —
//  including a code whose import did not happen, because the user backed
//  out of the choices or the import failed — and what the codes imported
//  so far add up to.
//
//  The last part is `MigrationScan`, the two together with the rule that
//  no code is taken while another is being imported or is waiting for the
//  user's choices: everything the scanner decides about a code, as the
//  screen asks it. Among it, what review found missing on 2026-12-12: a
//  code whose import fails outright can be scanned again.
//

import XCTest
@testable import FerrumAuthenticator

final class MigrationScanTests: XCTestCase {

    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func at(_ seconds: TimeInterval) -> Date {
        start.addingTimeInterval(seconds)
    }

    // MARK: A code is imported once

    func testACodeIsImportedOnceHoweverOftenTheCameraReportsIt() {
        var ledger = MigrationScanLedger()
        XCTAssertTrue(ledger.shouldImport(111, at: at(0)))
        // Many times a second, for as long as it is in view — and again
        // an hour later.
        for moment in [0.03, 0.06, 1, 2, 5, 3_600] {
            XCTAssertFalse(ledger.shouldImport(111, at: at(moment)), "\(moment)")
        }
    }

    func testEachCodeIsItsOwn() {
        var ledger = MigrationScanLedger()
        XCTAssertTrue(ledger.shouldImport(1, at: at(0)))
        XCTAssertTrue(ledger.shouldImport(2, at: at(0.1)))
        XCTAssertFalse(ledger.shouldImport(1, at: at(0.2)))
        XCTAssertFalse(ledger.shouldImport(2, at: at(0.3)))
        XCTAssertTrue(ledger.shouldImport(3, at: at(0.4)))
    }

    // MARK: A code whose import did not happen

    func testACodePutAsideIsNotTakenAgainWhileItIsStillInView() {
        // The user backed out of the choices; the code is very likely
        // still in front of the camera when they are back on the scanner.
        // Taking it again that instant would put the same questions
        // straight back up.
        var ledger = MigrationScanLedger()
        XCTAssertTrue(ledger.shouldImport(7, at: at(0)))
        ledger.putAside(7, at: at(10))

        // The camera comes back up and reports it thirty times a second,
        // for a minute.
        var moment = 10.8
        while moment < 70 {
            XCTAssertFalse(ledger.shouldImport(7, at: at(moment)), "\(moment)")
            moment += 1.0 / 30
        }
    }

    func testACodePutAsideIsTakenAgainOnceItHasBeenOutOfView() {
        var ledger = MigrationScanLedger()
        XCTAssertTrue(ledger.shouldImport(7, at: at(0)))
        ledger.putAside(7, at: at(10))
        XCTAssertFalse(ledger.shouldImport(7, at: at(11)), "still in view")
        XCTAssertFalse(ledger.shouldImport(7, at: at(12.5)), "seen a second and a half ago: still the same look")

        // Looked away for two seconds, and back.
        XCTAssertTrue(ledger.shouldImport(7, at: at(12.5 + MigrationScanLedger.outOfViewInterval)))
        // And from then on it is a code that has been taken, like any.
        XCTAssertFalse(ledger.shouldImport(7, at: at(15)))
        XCTAssertFalse(ledger.shouldImport(7, at: at(600)))
    }

    func testACodePutAsideAndNeverSeenSinceIsTakenWhenItIsScannedAgain() {
        var ledger = MigrationScanLedger()
        XCTAssertTrue(ledger.shouldImport(7, at: at(0)))
        ledger.putAside(7, at: at(10))
        XCTAssertTrue(ledger.shouldImport(7, at: at(10 + MigrationScanLedger.outOfViewInterval)))
    }

    func testPuttingOneCodeAsideDoesNothingToTheOthers() {
        var ledger = MigrationScanLedger()
        XCTAssertTrue(ledger.shouldImport(1, at: at(0)))
        XCTAssertTrue(ledger.shouldImport(2, at: at(1)))
        ledger.putAside(2, at: at(5))
        XCTAssertFalse(ledger.shouldImport(1, at: at(60)), "an imported code stays imported")
        XCTAssertTrue(ledger.shouldImport(2, at: at(60)))
        XCTAssertTrue(ledger.shouldImport(3, at: at(61)))
    }

    func testACodeCanBePutAsideMoreThanOnce() {
        var ledger = MigrationScanLedger()
        XCTAssertTrue(ledger.shouldImport(7, at: at(0)))
        ledger.putAside(7, at: at(10))
        XCTAssertTrue(ledger.shouldImport(7, at: at(20)))
        ledger.putAside(7, at: at(30))
        XCTAssertFalse(ledger.shouldImport(7, at: at(31)))
        XCTAssertTrue(ledger.shouldImport(7, at: at(40)))
    }

    // MARK: What the imported codes add up to

    func testNothingScannedIsNothingCounted() {
        let progress = MigrationImportProgress()
        XCTAssertFalse(progress.scannedAnyCode)
        XCTAssertEqual(progress.totals, FfiMergeReport(added: 0, updated: 0, skipped: 0))
        XCTAssertEqual(progress.unsupportedTotal, 0)
        XCTAssertNil(progress.batchSize)
    }

    func testEachImportedCodeAddsItsReportAndWhatTheScanLeftOut() {
        var progress = MigrationImportProgress()
        progress.count(
            report: FfiMergeReport(added: 3, updated: 0, skipped: 1), unsupported: 1, batchIndex: 0, batchSize: 3
        )
        // A code that asked: its report is the resolve's, its left-out
        // count and its place in the batch are the scan's.
        progress.count(
            report: FfiMergeReport(added: 2, updated: 1, skipped: 4), unsupported: 2, batchIndex: 2, batchSize: 3
        )
        XCTAssertTrue(progress.scannedAnyCode)
        XCTAssertEqual(progress.totals, FfiMergeReport(added: 5, updated: 1, skipped: 5))
        XCTAssertEqual(progress.unsupportedTotal, 3)
        XCTAssertEqual(progress.scannedBatchIndexes, [0, 2])
        XCTAssertEqual(progress.batchSize, 3)
        XCTAssertEqual(
            ImportSummaryText.scanProgress(scannedCount: progress.scannedBatchIndexes.count, batchSize: progress.batchSize),
            "Scanned 2 of 3 codes"
        )
    }

    func testACodeWithNoBatchPositionCountsAsTheOneCode() {
        var progress = MigrationImportProgress()
        progress.count(report: FfiMergeReport(added: 1, updated: 0, skipped: 0), unsupported: 0, batchIndex: nil, batchSize: nil)
        XCTAssertTrue(progress.scannedAnyCode)
        XCTAssertEqual(progress.scannedBatchIndexes, [0])
        XCTAssertNil(progress.batchSize)
    }

    // MARK: Everything the scanner decides about a code

    private let found = MigrationScan.Findings(unsupported: 1, batchIndex: 0, batchSize: 2)
    private let report = FfiMergeReport(added: 3, updated: 0, skipped: 1)

    func testACodeIsTakenOnceAndCountedWhenItHasBeenImported() {
        var scan = MigrationScan()
        XCTAssertTrue(scan.begin(111, at: at(0)))
        scan.imported(found, report: report)

        XCTAssertEqual(scan.progress.totals, report)
        XCTAssertEqual(scan.progress.unsupportedTotal, 1)
        XCTAssertEqual(scan.progress.scannedBatchIndexes, [0])
        XCTAssertEqual(scan.progress.batchSize, 2)
        XCTAssertFalse(scan.isAwaitingChoices)
        // Still in view, thirty times a second; and an hour later.
        for moment in [0.03, 0.06, 2, 5, 3_600] {
            XCTAssertFalse(scan.begin(111, at: at(moment)), "\(moment)")
        }
        // The next code of the batch is taken.
        XCTAssertTrue(scan.begin(222, at: at(6)))
    }

    func testNoOtherCodeIsTakenWhileOneIsBeingImported() {
        var scan = MigrationScan()
        XCTAssertTrue(scan.begin(111, at: at(0)))
        XCTAssertFalse(scan.begin(222, at: at(0.01)), "one at a time")
        scan.imported(found, report: report)
        // It was only refused, not dealt with: it is taken now.
        XCTAssertTrue(scan.begin(222, at: at(0.02)))
    }

    func testACodeWhoseImportFailsOutrightCanBeScannedAgainOnceItHasBeenOutOfView() {
        // Review, 2026-12-12: "Try scanning it again", and "Ferrum
        // couldn't save your vault", after a first call that failed. The
        // code used to stay marked as dealt with, so that scanning it
        // again did nothing for as long as the screen was up.
        var scan = MigrationScan()
        XCTAssertTrue(scan.begin(7, at: at(0)))
        scan.failed(7, at: at(0.1), with: FfiVaultError.MigrationMissingData)

        XCTAssertFalse(scan.progress.scannedAnyCode, "nothing was imported: nothing is counted")
        XCTAssertFalse(scan.isAwaitingChoices)
        // Not at once: it is still in front of the camera, and would fail
        // the same way thirty times a second.
        var moment = 0.13
        while moment < 30 {
            XCTAssertFalse(scan.begin(7, at: at(moment)), "\(moment)")
            moment += 1.0 / 30
        }
        // Looked away from for two seconds, and back: scanned again.
        XCTAssertTrue(scan.begin(7, at: at(moment + MigrationScanLedger.outOfViewInterval)))
        scan.imported(found, report: report)
        XCTAssertEqual(scan.progress.totals, report)
        XCTAssertFalse(scan.begin(7, at: at(600)), "and from then on it has been imported")
    }

    func testAFailedCodeDoesNotStopAnotherFromBeingScanned() {
        var scan = MigrationScan()
        XCTAssertTrue(scan.begin(7, at: at(0)))
        scan.failed(7, at: at(0.1), with: FfiVaultError.MigrationMissingData)
        XCTAssertTrue(scan.begin(8, at: at(0.2)), "the scanner is free again as soon as the call has failed")
        scan.imported(found, report: report)
        // And it can fail more than once.
        XCTAssertTrue(scan.begin(7, at: at(10)))
        scan.failed(7, at: at(10.1), with: FfiVaultError.MigrationMissingData)
        XCTAssertFalse(scan.begin(7, at: at(11)))
        XCTAssertTrue(scan.begin(7, at: at(20)))
    }

    func testNoCodeIsTakenWhileOneWaitsForTheUsersChoices() {
        // The next import would end the one that is waiting.
        var scan = MigrationScan()
        XCTAssertTrue(scan.begin(111, at: at(0)))
        scan.asked(111, found)

        XCTAssertTrue(scan.isAwaitingChoices)
        XCTAssertFalse(scan.progress.scannedAnyCode, "nothing has been imported yet")
        XCTAssertFalse(scan.begin(222, at: at(1)))
        XCTAssertFalse(scan.begin(111, at: at(1)))
        XCTAssertFalse(scan.begin(222, at: at(60)))
    }

    func testChoicesThatEndInAnImportCountTheCodeWithWhatItsScanFound() {
        var scan = MigrationScan()
        XCTAssertTrue(scan.begin(111, at: at(0)))
        scan.asked(111, found)
        let resolved = FfiMergeReport(added: 2, updated: 1, skipped: 4)

        XCTAssertNil(scan.choicesEnded(.imported(resolved), at: at(30)))

        XCTAssertFalse(scan.isAwaitingChoices)
        XCTAssertEqual(scan.progress.totals, resolved, "the report is the resolve's")
        XCTAssertEqual(scan.progress.unsupportedTotal, 1, "what was left out is the scan's")
        XCTAssertEqual(scan.progress.scannedBatchIndexes, [0])
        XCTAssertFalse(scan.begin(111, at: at(31)), "it has been imported")
        XCTAssertTrue(scan.begin(222, at: at(31)), "and the next code is taken")
    }

    func testChoicesThatAreBackedOutOfOrFailPutTheCodeAsideAndSayWhatThereIsToSay() {
        for (end, said) in [
            (ImportChoicesEnd.cancelled, nil as String?),
            (ImportChoicesEnd.failed("This import was interrupted. Import the file again."),
             "This import was interrupted. Import the file again."),
        ] {
            var scan = MigrationScan()
            XCTAssertTrue(scan.begin(111, at: at(0)))
            scan.asked(111, found)

            XCTAssertEqual(scan.choicesEnded(end, at: at(30)), said)

            XCTAssertFalse(scan.isAwaitingChoices)
            XCTAssertFalse(scan.progress.scannedAnyCode, "not imported: not counted")
            XCTAssertFalse(scan.begin(111, at: at(30.5)), "still in view: the same questions are not put straight back up")
            XCTAssertTrue(scan.begin(222, at: at(30.6)), "another code is taken")
            scan.imported(found, report: report)
            XCTAssertTrue(scan.begin(111, at: at(30.5 + MigrationScanLedger.outOfViewInterval)), "scanned again")
        }
    }

    func testAnEndWithNothingWaitingChangesNothing() {
        var scan = MigrationScan()
        XCTAssertNil(scan.choicesEnded(.failed("x"), at: at(0)))
        XCTAssertNil(scan.choicesEnded(.imported(report), at: at(0)))
        XCTAssertEqual(scan, MigrationScan())
    }

    // MARK: "Done"

    func testDoneDoesNothingWhileACodeIsBeingImportedOrIsWaitingForChoices() {
        // Review, 2026-12-13. This is the one import screen on which an
        // import starts by itself, from the camera. A "Done" tapped a
        // moment before a code in view turns out to ask is delivered after
        // the choices screen has been pushed and before it is drawn; it
        // used to pop that screen and report totals without the code.
        var scan = MigrationScan()
        XCTAssertTrue(scan.mayFinish, "nothing scanned: Done simply goes back")

        XCTAssertTrue(scan.begin(111, at: at(0)))
        XCTAssertFalse(scan.mayFinish, "a code is being imported")
        scan.asked(111, found)
        XCTAssertFalse(scan.mayFinish, "and now it is waiting for the user's choices")
        XCTAssertFalse(scan.progress.scannedAnyCode, "there would be nothing of it in the totals")

        // However the choices end, Done works again.
        XCTAssertNil(scan.choicesEnded(.imported(report), at: at(20)))
        XCTAssertTrue(scan.mayFinish)
        XCTAssertEqual(scan.progress.totals, report, "and the totals have the code in them")
    }

    func testDoneWorksAgainAfterEveryWayACodeCanEnd() {
        var imported = MigrationScan()
        XCTAssertTrue(imported.begin(1, at: at(0)))
        imported.imported(found, report: report)
        XCTAssertTrue(imported.mayFinish)

        var failed = MigrationScan()
        XCTAssertTrue(failed.begin(1, at: at(0)))
        failed.failed(1, at: at(0.1), with: FfiVaultError.MigrationMissingData)
        XCTAssertTrue(failed.mayFinish)

        for end in [ImportChoicesEnd.cancelled, .failed("x")] {
            var asked = MigrationScan()
            XCTAssertTrue(asked.begin(1, at: at(0)))
            asked.asked(1, found)
            XCTAssertFalse(asked.mayFinish)
            _ = asked.choicesEnded(end, at: at(5))
            XCTAssertTrue(asked.mayFinish, "\(end)")
        }

        // A code that was refused because it had been dealt with starts
        // nothing, and does not hold Done up.
        var seenAgain = MigrationScan()
        XCTAssertTrue(seenAgain.begin(1, at: at(0)))
        seenAgain.imported(found, report: report)
        XCTAssertFalse(seenAgain.begin(1, at: at(1)))
        XCTAssertTrue(seenAgain.mayFinish)
    }
}
