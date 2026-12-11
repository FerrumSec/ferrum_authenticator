//
//  VaultRoundTripTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S3: exercises `VaultPaths` (the app-private path logic) together
//  with the real `VaultHandle` it feeds — add an entry, list it back, then
//  open a brand new `VaultHandle` instance at that same resolved path and
//  confirm the entry actually persisted to disk, not just in the first
//  handle's memory. Uses a temporary directory standing in for Application
//  Support (via `VaultPaths`'s own test seam) so this never touches the
//  test host app's real vault file.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultRoundTripTests: XCTestCase {

    private var tempDirectory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultRoundTripTests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws {
        if let tempDirectory, FileManager.default.fileExists(atPath: tempDirectory.path) {
            try? FileManager.default.removeItem(at: tempDirectory)
        }
        try super.tearDownWithError()
    }

    private func sampleVaultKey() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for index in bytes.indices { bytes[index] = UInt8(index) }
        return Data(bytes)
    }

    func testVaultFileURLResolvesToAStableAppPrivatePath() throws {
        let first = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory)
        let second = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory)

        XCTAssertEqual(first, second, "resolving the vault path twice must be idempotent")
        XCTAssertEqual(first.lastPathComponent, "vault.ferrumvault")

        var isDirectory: ObjCBool = false
        let parentExists = FileManager.default.fileExists(
            atPath: first.deletingLastPathComponent().path,
            isDirectory: &isDirectory
        )
        XCTAssertTrue(parentExists && isDirectory.boolValue, "the vault's parent directory must exist after resolving the path")
    }

    func testAddingAnEntryThenListingItBackReturnsTheSameEntry() throws {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let handle = try VaultHandle(path: path, vaultKey: sampleVaultKey())

        let draft = try validateManualEntry(
            otpType: .totp,
            issuer: "GitHub",
            account: "alex-dev",
            secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1,
            digits: 6,
            periodSecs: 30,
            counter: nil
        )

        let saved = try handle.addEntry(draft: draft)
        XCTAssertEqual(saved.issuer, "GitHub")
        XCTAssertEqual(saved.account, "alex-dev")

        let listed = try handle.listEntries()
        XCTAssertEqual(listed.count, 1)
        XCTAssertEqual(listed.first?.id, saved.id)
        XCTAssertEqual(listed.first?.account, "alex-dev")
    }

    func testAnEntryPersistsToDiskAndIsReadableByAFreshHandleAtTheSamePath() throws {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let vaultKey = sampleVaultKey()

        let draft = try validateManualEntry(
            otpType: .hotp,
            issuer: nil,
            account: "billing",
            secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha256,
            digits: 8,
            periodSecs: nil,
            counter: 0
        )

        let firstHandleEntry: FfiEntry = try {
            let handle = try VaultHandle(path: path, vaultKey: vaultKey)
            return try handle.addEntry(draft: draft)
        }()

        XCTAssertTrue(FileManager.default.fileExists(atPath: path), "add_entry must actually write the vault file to disk")

        // A brand-new VaultHandle instance, opening the same on-disk file
        // with the same key — this is the real round trip, not the first
        // handle's in-memory state.
        let secondHandle = try VaultHandle(path: path, vaultKey: vaultKey)
        let reopenedEntries = try secondHandle.listEntries()

        XCTAssertEqual(reopenedEntries.count, 1)
        XCTAssertEqual(reopenedEntries.first?.id, firstHandleEntry.id)
        XCTAssertEqual(reopenedEntries.first?.account, "billing")
        XCTAssertEqual(reopenedEntries.first?.otpType, .hotp)
        XCTAssertEqual(reopenedEntries.first?.digits, 8)
    }

    func testOpeningAVaultFileWithTheWrongKeyFails() throws {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let draft = try validateManualEntry(
            otpType: .totp, issuer: "GitHub", account: "alex", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        let handle = try VaultHandle(path: path, vaultKey: sampleVaultKey())
        _ = try handle.addEntry(draft: draft)

        var wrongKeyBytes = [UInt8](repeating: 0, count: 32)
        wrongKeyBytes[0] = 0xFF
        XCTAssertThrowsError(try VaultHandle(path: path, vaultKey: Data(wrongKeyBytes))) { error in
            XCTAssertTrue(error is FfiVaultError, "expected FfiVaultError, got \(error)")
        }
    }
}
