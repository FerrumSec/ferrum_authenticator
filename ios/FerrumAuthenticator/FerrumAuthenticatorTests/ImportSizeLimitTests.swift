//
//  ImportSizeLimitTests.swift
//  FerrumAuthenticatorTests
//
//  The import size limit, at its boundary: exactly 8 MiB is read, one byte
//  more is refused — for a picked file and for pasted text alike — and an
//  oversized file is refused without being read into memory.
//

import XCTest
@testable import FerrumAuthenticator

final class ImportSizeLimitTests: XCTestCase {

    private var directory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ImportSizeLimitTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    private func file(ofSize size: Int, named name: String = "export.bin") throws -> URL {
        let url = directory.appendingPathComponent(name)
        try Data(repeating: 0x41, count: size).write(to: url)
        return url
    }

    func testTheLimitIsEightMebibytes() {
        XCTAssertEqual(ImportSizeLimit.maximumBytes, 8 * 1024 * 1024)
        XCTAssertEqual(ImportSizeLimit.maximumBytes, 8_388_608)
    }

    // MARK: Files

    func testAFileOfExactlyTheLimitIsReadInFull() throws {
        let url = try file(ofSize: ImportSizeLimit.maximumBytes)

        let data = try ImportSizeLimit.read(contentsOf: url)

        XCTAssertEqual(data.count, ImportSizeLimit.maximumBytes)
    }

    func testAFileOneByteOverTheLimitIsRefused() throws {
        let url = try file(ofSize: ImportSizeLimit.maximumBytes + 1)

        XCTAssertThrowsError(try ImportSizeLimit.read(contentsOf: url)) { error in
            XCTAssertTrue(error is ImportSizeLimit.TooLarge, "\(error)")
        }
    }

    func testAnOrdinaryExportIsReadUnchanged() throws {
        let url = directory.appendingPathComponent("backup.ferrumvault")
        let contents = Data("{\"format\":\"ferrum-vault\"}".utf8)
        try contents.write(to: url)

        XCTAssertEqual(try ImportSizeLimit.read(contentsOf: url), contents)
    }

    func testAnEmptyFileIsReadAsEmpty() throws {
        let url = try file(ofSize: 0)

        XCTAssertEqual(try ImportSizeLimit.read(contentsOf: url), Data())
    }

    func testAVeryLargeFileIsRefusedFromItsSizeAloneWithoutBeingRead() throws {
        // 2 GiB that occupies no disk space (a hole) — and would occupy
        // 2 GiB of memory if anything read it.
        let url = directory.appendingPathComponent("huge.bin")
        XCTAssertTrue(FileManager.default.createFile(atPath: url.path, contents: nil))
        let handle = try FileHandle(forWritingTo: url)
        try handle.truncate(atOffset: 2 * 1024 * 1024 * 1024)
        try handle.close()

        let started = Date()
        XCTAssertThrowsError(try ImportSizeLimit.read(contentsOf: url)) { error in
            XCTAssertTrue(error is ImportSizeLimit.TooLarge, "\(error)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 2, "refused from the reported size, not by reading")
    }

    func testAMissingFileIsAnOrdinaryReadErrorNotTooLarge() {
        let url = directory.appendingPathComponent("not-there.json")

        XCTAssertThrowsError(try ImportSizeLimit.read(contentsOf: url)) { error in
            XCTAssertFalse(error is ImportSizeLimit.TooLarge, "\(error)")
        }
    }

    func testTheBoundaryHoldsForAnyLimit() throws {
        let url = try file(ofSize: 100)

        XCTAssertEqual(try ImportSizeLimit.read(contentsOf: url, maximumBytes: 100).count, 100)
        XCTAssertEqual(try ImportSizeLimit.read(contentsOf: url, maximumBytes: 101).count, 100)
        XCTAssertThrowsError(try ImportSizeLimit.read(contentsOf: url, maximumBytes: 99)) { error in
            XCTAssertTrue(error is ImportSizeLimit.TooLarge, "\(error)")
        }
    }

    // MARK: Pasted text

    func testPastedTextOfExactlyTheLimitIsAccepted() {
        let text = String(repeating: "a", count: ImportSizeLimit.maximumBytes)

        XCTAssertNoThrow(try ImportSizeLimit.check(text: text))
    }

    func testPastedTextOneByteOverTheLimitIsRefused() {
        let text = String(repeating: "a", count: ImportSizeLimit.maximumBytes + 1)

        XCTAssertThrowsError(try ImportSizeLimit.check(text: text)) { error in
            XCTAssertTrue(error is ImportSizeLimit.TooLarge, "\(error)")
        }
    }

    func testPastedTextIsMeasuredInTheBytesTheCoreWillReceiveNotInCharacters() {
        // Three characters, six bytes of UTF-8.
        let text = "ééé"
        XCTAssertEqual(text.count, 3)

        XCTAssertNoThrow(try ImportSizeLimit.check(text: text, maximumBytes: 6))
        XCTAssertThrowsError(try ImportSizeLimit.check(text: text, maximumBytes: 5))
    }

    func testAnOrdinaryPastedListIsAccepted() {
        let line = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example\n"

        XCTAssertNoThrow(try ImportSizeLimit.check(text: String(repeating: line, count: 500)))
    }

    // MARK: The message

    func testThereIsOneFixedMessageAndItNamesTheLimit() {
        XCTAssertTrue(ImportSizeLimit.tooLargeMessage.contains("too large"))
        XCTAssertTrue(ImportSizeLimit.tooLargeMessage.contains("8 MB"))
    }
}
