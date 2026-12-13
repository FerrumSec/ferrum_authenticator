//
//  ExportImportRoundTripTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S5: a cheap round trip through the real `ffi` crate — add
//  entries to one `VaultHandle`, export them under a passphrase
//  (`exportToPassphrase`), then import those exact bytes into a *second*,
//  freshly-created `VaultHandle` at a different path (`importFerrumvault`)
//  and confirm the entries made it across. This proves the shell's own
//  call sites (`VaultSession.exportToPassphrase`/`importFerrumvault`, and
//  therefore `ExportView`/`FerrumVaultImportView`) use the right argument
//  shapes against the real core — not just that the project compiles.
//
//  Also covers FR-IM-1's "a wrong passphrase fails without changing the
//  vault" directly against the real export bytes, and FR-EX-1's 12-
//  character floor as `exportToPassphrase` itself enforces it (distinct
//  from `ExportPassphraseValidationTests`' pre-flight UI check of the same
//  number).
//

import XCTest
@testable import FerrumAuthenticator

final class ExportImportRoundTripTests: XCTestCase {

    private var tempDirectory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ExportImportRoundTripTests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws {
        if let tempDirectory, FileManager.default.fileExists(atPath: tempDirectory.path) {
            try? FileManager.default.removeItem(at: tempDirectory)
        }
        try super.tearDownWithError()
    }

    private func sampleVaultKey(seed: UInt8) -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for index in bytes.indices { bytes[index] = seed &+ UInt8(index) }
        return Data(bytes)
    }

    private func vaultPath(_ name: String) throws -> String {
        try VaultPaths.vaultFileURL(
            applicationSupportDirectory: tempDirectory.appendingPathComponent(name, isDirectory: true)
        ).path
    }

    func testExportedBytesImportCleanlyIntoAFreshHandleWithMatchingEntries() throws {
        let sourceHandle = try VaultHandle(path: try vaultPath("source"), vaultKey: sampleVaultKey(seed: 1))

        let firstDraft = try validateManualEntry(
            otpType: .totp, issuer: "GitHub", account: "alex-dev", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        let secondDraft = try validateManualEntry(
            otpType: .hotp, issuer: nil, account: "billing", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha256, digits: 8, periodSecs: nil, counter: 0
        )
        let savedFirst = try sourceHandle.addEntry(draft: firstDraft)
        let savedSecond = try sourceHandle.addEntry(draft: secondDraft)

        let exportedBytes = try sourceHandle.exportToPassphrase(passphrase: "correct-horse-battery-staple")
        XCTAssertFalse(exportedBytes.isEmpty, "export must actually produce bytes")

        // A brand-new handle, empty, at a different path/key entirely —
        // nothing about it is related to `sourceHandle` except the bytes
        // handed to `importFerrumvault`.
        let destinationHandle = try VaultHandle(path: try vaultPath("destination"), vaultKey: sampleVaultKey(seed: 99))
        XCTAssertTrue(try destinationHandle.listEntries().isEmpty, "destination must start empty")

        let result = try destinationHandle.importFerrumvault(bytes: exportedBytes, passphrase: "correct-horse-battery-staple")
        let report = try result.outcome.report()
        XCTAssertEqual(result.total, 2)
        XCTAssertEqual(result.skipped, [], "nothing in an ordinary backup is left out")
        XCTAssertEqual(report.added, 2)
        XCTAssertEqual(report.updated, 0)
        XCTAssertEqual(report.skipped, 0)

        let imported = try destinationHandle.listEntries()
        XCTAssertEqual(imported.count, 2)

        let importedByID = Dictionary(uniqueKeysWithValues: imported.map { ($0.id, $0) })
        XCTAssertEqual(importedByID[savedFirst.id]?.issuer, "GitHub")
        XCTAssertEqual(importedByID[savedFirst.id]?.account, "alex-dev")
        XCTAssertEqual(importedByID[savedFirst.id]?.otpType, .totp)
        XCTAssertEqual(importedByID[savedSecond.id]?.account, "billing")
        XCTAssertEqual(importedByID[savedSecond.id]?.otpType, .hotp)
        XCTAssertEqual(importedByID[savedSecond.id]?.digits, 8)
    }

    func testImportingWithTheWrongPassphraseFailsAndLeavesTheDestinationVaultUntouched() throws {
        let sourceHandle = try VaultHandle(path: try vaultPath("source2"), vaultKey: sampleVaultKey(seed: 2))
        let draft = try validateManualEntry(
            otpType: .totp, issuer: "GitHub", account: "alex", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        _ = try sourceHandle.addEntry(draft: draft)
        let exportedBytes = try sourceHandle.exportToPassphrase(passphrase: "correct-horse-battery-staple")

        let destinationHandle = try VaultHandle(path: try vaultPath("destination2"), vaultKey: sampleVaultKey(seed: 100))
        let preexistingDraft = try validateManualEntry(
            otpType: .totp, issuer: "AlreadyHere", account: "keep-me", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        _ = try destinationHandle.addEntry(draft: preexistingDraft)

        XCTAssertThrowsError(
            try destinationHandle.importFerrumvault(bytes: exportedBytes, passphrase: "totally-wrong-passphrase!!")
        ) { error in
            guard let vaultError = error as? FfiVaultError, vaultError == .WrongPassphrase else {
                XCTFail("expected FfiVaultError.WrongPassphrase, got \(error)")
                return
            }
        }

        // FR-IM-1: nothing already in the destination vault changed.
        let stillThere = try destinationHandle.listEntries()
        XCTAssertEqual(stillThere.count, 1)
        XCTAssertEqual(stillThere.first?.account, "keep-me")
    }

    func testExportToPassphraseRejectsAPassphraseShorterThanTwelveCharacters() throws {
        let handle = try VaultHandle(path: try vaultPath("tooshort"), vaultKey: sampleVaultKey(seed: 3))
        let draft = try validateManualEntry(
            otpType: .totp, issuer: "GitHub", account: "alex", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        _ = try handle.addEntry(draft: draft)

        XCTAssertThrowsError(try handle.exportToPassphrase(passphrase: "short")) { error in
            guard let vaultError = error as? FfiVaultError,
                  case .PassphraseTooShort(let min, let got) = vaultError else {
                XCTFail("expected FfiVaultError.PassphraseTooShort, got \(error)")
                return
            }
            XCTAssertEqual(min, 12)
            XCTAssertEqual(got, 5)
        }
    }
}
