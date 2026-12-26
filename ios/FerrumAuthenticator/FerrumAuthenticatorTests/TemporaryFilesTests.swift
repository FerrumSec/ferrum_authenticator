//
//  TemporaryFilesTests.swift
//  FerrumAuthenticatorTests
//
//  What an export's save sheet may leave in the temporary folder is
//  removed, and a save that may still be running is given time first. In a
//  folder of each test's own. What the system really puts there is a check
//  on a phone.
//

import XCTest
@testable import FerrumAuthenticator

@MainActor
final class TemporaryFilesTests: XCTestCase {

    @MainActor
    private final class Fixture {
        let root: URL
        let directory: URL
        let scheduler = FakeAutoLockScheduler()
        private(set) var runningTimesBegun = 0
        private(set) var runningTimesEnded = 0
        private(set) lazy var files = TemporaryFiles(directory: directory, scheduler: scheduler) { [unowned self] in
            runningTimesBegun += 1
            return { [unowned self] in runningTimesEnded += 1 }
        }

        init() throws {
            root = FileManager.default.temporaryDirectory
                .appendingPathComponent("TemporaryFilesTests-\(UUID().uuidString)", isDirectory: true)
            directory = root.appendingPathComponent("tmp", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        }

        deinit { try? FileManager.default.removeItem(at: root) }

        func leaveAnExport() throws {
            let staging = directory.appendingPathComponent("staging", isDirectory: true)
            try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
            try Data("otpauth://".utf8).write(to: staging.appendingPathComponent("ferrum-export.txt"))
            try Data("otpauth://".utf8).write(to: directory.appendingPathComponent("ferrum-export.txt"))
        }

        var isEmpty: Bool {
            get throws { try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty }
        }
    }

    func testEverythingInTheFolderGoesAndNothingOutsideIt() throws {
        let fixture = try Fixture()
        try fixture.leaveAnExport()
        let outside = fixture.root.appendingPathComponent("outside", isDirectory: true)
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
        let kept = outside.appendingPathComponent("kept")
        try Data([1]).write(to: kept)
        try FileManager.default.createSymbolicLink(
            at: fixture.directory.appendingPathComponent("link"), withDestinationURL: outside
        )

        fixture.files.empty()

        XCTAssertTrue(try fixture.isEmpty, "and the folder itself is still there")
        XCTAssertTrue(FileManager.default.fileExists(atPath: kept.path))
    }

    func testAMissingFolderIsNoTrouble() throws {
        let fixture = try Fixture()
        try FileManager.default.removeItem(at: fixture.directory)
        fixture.files.empty()
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.directory.path))
    }

    func testAFinishedSaveIsClearedUpAtOnce() throws {
        let fixture = try Fixture()
        fixture.files.saveSheetOpened()
        try fixture.leaveAnExport()
        fixture.files.saveSheetFinished()
        XCTAssertTrue(try fixture.isEmpty)
    }

    func testASheetThatGoesWithoutAWordIsClearedUpAfterTheGrace() throws {
        let fixture = try Fixture()
        fixture.files.saveSheetOpened()
        try fixture.leaveAnExport()

        fixture.files.saveSheetClosed()
        XCTAssertFalse(try fixture.isEmpty)
        XCTAssertEqual(fixture.scheduler.outstanding.map(\.seconds), [TemporaryFiles.saveGrace])
        XCTAssertEqual(fixture.runningTimesBegun, 1)
        XCTAssertEqual(fixture.runningTimesEnded, 0)

        fixture.scheduler.fireNext()
        XCTAssertTrue(try fixture.isEmpty)
        XCTAssertEqual(fixture.runningTimesEnded, 1)
    }

    func testALockDuringASaveWaitsOnceAndIsNotPutOff() throws {
        let fixture = try Fixture()
        fixture.files.saveSheetOpened()
        try fixture.leaveAnExport()

        fixture.files.vaultLocked()
        fixture.files.saveSheetClosed()
        fixture.files.vaultLocked()
        XCTAssertFalse(try fixture.isEmpty)
        XCTAssertEqual(fixture.scheduler.scheduledCalls.count, 1)

        fixture.scheduler.fireNext()
        XCTAssertTrue(try fixture.isEmpty)
        XCTAssertEqual(fixture.runningTimesBegun, 1)
        XCTAssertEqual(fixture.runningTimesEnded, 1)
    }

    func testANewSaveSheetIsNotSweptByTheOneBefore() throws {
        let fixture = try Fixture()
        fixture.files.saveSheetOpened()
        fixture.files.saveSheetClosed()
        fixture.files.saveSheetOpened()
        try fixture.leaveAnExport()

        XCTAssertTrue(fixture.scheduler.outstanding.isEmpty)
        XCTAssertEqual(fixture.runningTimesEnded, 1)
        XCTAssertFalse(try fixture.isEmpty)

        fixture.files.saveSheetClosed()
        fixture.scheduler.fireNext()
        XCTAssertTrue(try fixture.isEmpty)
    }

    /// Through the real `VaultSession.lock()`, with nothing being saved.
    func testLockingTheVaultEmptiesTheFolderAtOnce() throws {
        let fixture = try Fixture()
        try fixture.leaveAnExport()
        let sandbox = VaultSessionSandbox("TemporaryFilesTests")
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(presence: .none),
            storage: sandbox.storage,
            secrets: SecretHolderRegistry(),
            temporaryFiles: fixture.files
        )
        session.lock()
        XCTAssertTrue(try fixture.isEmpty)
        XCTAssertTrue(fixture.scheduler.scheduledCalls.isEmpty)
    }

    /// The app hosting this run must leave the real folder alone.
    func testTheHostAppRemovesNothingDuringTests() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("TemporaryFilesTests-\(UUID().uuidString)")
        try Data([1]).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        TemporaryFiles.system().empty()
        XCTAssertTrue(FileManager.default.fileExists(atPath: file.path))
    }

    /// The parts no object above can show: the app hands its session the
    /// real folder and empties it at launch, and every save sheet reports.
    func testTheAppAndEverySaveSheetAreWiredUp() throws {
        #if targetEnvironment(simulator)
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("FerrumAuthenticator", isDirectory: true)
        let app = try String(contentsOf: root.appendingPathComponent("FerrumAuthenticatorApp.swift"), encoding: .utf8)
        XCTAssertTrue(app.contains("VaultSession(temporaryFiles: .system())"))
        XCTAssertTrue(app.contains("session.temporaryFiles.empty()"))

        let found = try XCTUnwrap(FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil))
        var saveSheets = 0
        for case let url as URL in found where url.pathExtension == "swift" {
            let code = try String(contentsOf: url, encoding: .utf8)
            let sheets = code.components(separatedBy: ".fileExporter(\n").count - 1
            guard sheets > 0 else { continue }
            saveSheets += sheets
            XCTAssertTrue(code.contains("onCancellation: saveSheetEnded"), url.lastPathComponent)
            for call in [".reportingSaveSheet(isUp: showFileExporter, to: session.temporaryFiles)",
                         "session.temporaryFiles.saveSheetFinished()"] {
                XCTAssertEqual(code.components(separatedBy: call).count - 1, sheets, "\(url.lastPathComponent): \(call)")
            }
        }
        XCTAssertEqual(saveSheets, 2, "the encrypted export and the plain-text one")
        #else
        throw XCTSkip("needs the source tree; run on the Simulator")
        #endif
    }
}
