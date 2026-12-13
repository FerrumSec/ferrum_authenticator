//
//  ImportTestFixtures.swift
//  FerrumAuthenticatorTests
//
//  Two things the import tests need that cannot be made through the
//  bindings:
//
//  - **A vault holding an entry no code can come from** (`UnusableEntryVault`):
//    an on-device vault file with one ordinary account and one whose
//    `digits` is 9. The core will not add such an entry, but a device file
//    can hold one — and its backup then carries it, which is how a
//    `.ferrumvault` import comes to leave an entry out and say why. Made
//    on 2026-12-12 with the `vault` crate's `seal_vault` (format version 1,
//    payload schema 1), under the key these tests use everywhere (the
//    bytes 00 … 1f). Its payload, before sealing:
//
//        id       3f3e3d3c-3b3a-4938-b736-353433323130   type totp
//        issuer   Example      account  good@example.com
//        secret   JBSWY3DPEHPK3PXP, SHA1, 6 digits, 30 s
//
//        id       4f4e4d4c-4b4a-4948-8746-454443424140   type totp
//        issuer   Example      account  nine-digits@example.com
//        secret   KRSXG5CTMVRXEZLU, SHA1, 9 digits, 30 s
//
//    If the on-device format ever changes so that this no longer opens,
//    the tests that use it fail at `openInTemporaryDirectory`.
//
//  - **A Google Authenticator export code** (`GoogleMigrationSample`): the
//    core's own sample (`core/import/tests/fixtures/google_migration_sample.txt`),
//    copied here because a test on a device cannot read the source tree.
//    One code, batch 1 of 1, four accounts: alice (Example1, SHA-1, 6
//    digits), bob (Example2, SHA-256, 8 digits), carol (Example3) and dave,
//    whose algorithm is MD5 and who is therefore left out.
//

import Foundation
import XCTest
@testable import FerrumAuthenticator

enum UnusableEntryVault {
    static let passphrase = "correct horse battery staple"

    /// The key the file is sealed under.
    static var vaultKey: Data {
        Data((0..<32).map { UInt8($0) })
    }

    /// Writes the file into a new temporary directory and opens it with
    /// the real core. The caller removes `directory` when it is done.
    static func openInTemporaryDirectory() throws -> (handle: VaultHandle, directory: URL) {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("UnusableEntryVault-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appendingPathComponent("vault.ferrumvault")
        let bytes = try XCTUnwrap(
            Data(base64Encoded: fileBase64, options: .ignoreUnknownCharacters),
            "the fixture is not Base64"
        )
        try bytes.write(to: file)
        return (try VaultHandle(path: file.path, vaultKey: vaultKey), directory)
    }

    /// A `.ferrumvault` backup of that vault, made by the real core: two
    /// entries, of which an import can use one.
    static func backup() throws -> Data {
        let (handle, directory) = try openInTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        return try handle.exportToPassphrase(passphrase: passphrase)
    }

    private static let fileBase64 = """
        eyJmb3JtYXQiOiJmZXJydW0tdmF1bHQiLCJ2ZXJzaW9uIjoxLCJ2YXVsdF9pZCI6IjVmNWU1ZDVjLTViNWEtNDk1OC05NzU2
        LTU1NTQ1MzUyNTE1MCIsInNsb3RzIjpbXSwiY2lwaGVyIjoieGNoYWNoYTIwLXBvbHkxMzA1Iiwibm9uY2UiOiJJMXNJRGJF
        NlJ4R2xEbW4yb1dFVTVkYi82OWxDbUZaRiIsInBheWxvYWQiOiJkUlg4UFFESXVBSEFSdHh6YjJoMGV4UTc1Um0wSnRvanM1
        UlNqSTFGR3F3MWdYcGxicThmdzZRYW5UREdmanpQVVdabU9HZStONjcvMFpITkhSSGhkMFMrZlloUHVUekNXNXJ4bHlTaXBK
        Mm5DS0ZNL1hvWVdmb3loS0lFTU9vOTBHTXB6dzVZRDUwMVNQZ0NqSFBOb3lJOWYxNk9wamtybFEyU2lvZm8rQ0FoeVo1cWti
        Mk95UFJ1cVJFcDhoakJhRmRZU2J3ZUl1QS9HT2VZU2t5MXRqeW9IWHVGZDZidERSV3dwR245NXdOdUJ0cnhKekNtMzR4dVRC
        YmFTQ2xuSWMvemVkd3ZUKzhvODYyZmp4ZXp2VjdIUndBODRkVVU5SW1XTnFRRmthejhDOVFyM3BRU2lQaDhMaTJ6SzArQlVV
        S3R1TU9VeWdPZ3lHWkJ6ODNsaXRFK0FWTUJDbjY5Q2YxWThxVGp3eE9COHVLbEtZemhQaXIyNktuMmJkZXowaXBnc1dzRS9T
        M0tWUHRZb3RadTFBOUdEOEo2K1MvZEhYNVBVdkRydjlERnlzaG1iT1dKaHlvT3M2clI4aXI5ODRiNXhQZmcrb0l4T1VxSGpm
        RFg2eHNQTVRUTkx1alVsdWpWY3lDQXphd0gwSTB6YjhZb1dpNFlOWVZJOHduZGxuK1Vsd0hZeUpmMlRkUVJmSktpN2E3ckt0
        L1VNbEllNmphU0ZMWjYxbFo2cVdKTktSc1lNVi9iSUY1eXczemtNcVp3MnBMVFIvNXNRc3I5anAxakQ4NnpRZWkyN0NYYS9Z
        Qms3K0RXbWlXLzNFa1lNZUNJaHNrTFNQdGlETUFWRUlrcWpic3JFWFFpQlFUTTIvOHlNVWNtcFpXYmN4cFhxRGdWcmxzLzVW
        cHhzSGxBKy90ZXl6UHM1NTRtZUh5Z0hrWmZONHZPUm9ZWmF4a01KcjRydzdMMytlUmtqOXM9In0=
        """
}

enum GoogleMigrationSample {
    static let code = "otpauth-migration://offline?data=CjkKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhFhbGljZUBleGFtcGxlLmNvbRoIRXhhbXBsZTEgASgBMAIKQwogMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTISD2JvYkBleGFtcGxlLmNvbRoIRXhhbXBsZTIgAigCMAIKZwpAMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNBIRY2Fyb2xAZXhhbXBsZS5jb20aCEV4YW1wbGUzIAMoATABOAUKNAoQZGVhZGJlZWZkZWFkYmVlZhIQZGF2ZUBleGFtcGxlLmNvbRoIRXhhbXBsZTQgBCgBMAIQARgBIAAoAA%3D%3D"

    /// The first of its accounts, as Enter setup key would have it.
    static let aliceIssuer = "Example1"
    static let aliceAccount = "alice@example.com"
    static let aliceSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
}
