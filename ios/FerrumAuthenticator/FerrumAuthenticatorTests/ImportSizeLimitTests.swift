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

    // MARK: Reading a third-party export as text

    func testReadTextReturnsTheFilesTextUnderTheSameLimit() throws {
        let url = directory.appendingPathComponent("aegis.json")
        let contents = "{\"entries\":[{\"secret\":\"JBSWY3DPEHPK3PXP\",\"name\":\"Zoë\"}]}"
        try Data(contents.utf8).write(to: url)

        XCTAssertEqual(try ImportSizeLimit.readText(contentsOf: url), contents)
        XCTAssertThrowsError(try ImportSizeLimit.readText(contentsOf: url, maximumBytes: 10)) { error in
            XCTAssertTrue(error is ImportSizeLimit.TooLarge, "\(error)")
        }
    }

    func testReadTextReportsAFileThatIsNotTextAsNoText() throws {
        let url = directory.appendingPathComponent("not-text.bin")
        try Data([0xFF, 0xFE, 0x00, 0xC3, 0x28]).write(to: url)

        XCTAssertNil(try ImportSizeLimit.readText(contentsOf: url))
    }

    func testTheBytesReadAreOverwrittenOnceTheyHaveBeenDecoded() {
        // A third-party export is that app's secrets in the clear. The
        // decoded `String` can only be dropped; the bytes it was decoded
        // from are zeroed.
        let secret = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP"
        var data = Data(secret.utf8)

        let text = ImportSizeLimit.decodeUTF8(overwriting: &data)

        XCTAssertEqual(text, secret, "the text is a copy of its own and survives")
        XCTAssertEqual(data.count, secret.utf8.count)
        XCTAssertTrue(data.allSatisfy { $0 == 0 })
    }

    func testBytesThatAreNotTextAreOverwrittenToo() {
        var data = Data([0xFF, 0xFE, 0x00, 0xC3, 0x28])

        XCTAssertNil(ImportSizeLimit.decodeUTF8(overwriting: &data))
        XCTAssertEqual(data, Data(count: 5))
    }

    // MARK: The message

    func testThereIsOneFixedMessageAndItNamesTheLimit() {
        // The same words as Android (2026-12-13). It read "That is too
        // large to import. Ferrum imports at most 8 MB at a time."
        XCTAssertEqual(
            ImportSizeLimit.tooLargeMessage,
            "That is more than Ferrum will import at once (the limit is 8 MB), so nothing was imported."
        )
        XCTAssertEqual(ImportLimitRefusal.tooLarge.message, ImportSizeLimit.tooLargeMessage)
    }
}
