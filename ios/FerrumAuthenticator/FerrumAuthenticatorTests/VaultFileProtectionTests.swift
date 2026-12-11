//
//  VaultFileProtectionTests.swift
//  FerrumAuthenticatorTests
//
//  The vault file is held to `FileProtectionType.complete` — readable only
//  while the iPhone is unlocked (owner's decision, 2026-12-11). What a test
//  can and cannot show of that is not the same everywhere:
//
//  - **Anywhere, the Simulator and the Mac included** ("MARK: What is asked
//    for"): which items `VaultPaths` asks to have protected, in which
//    order, and that a platform refusing the request does not stop the
//    vault from opening. The request itself is stood in for, because the
//    Simulator and macOS do not store protection classes at all — setting
//    one there is refused or ignored, and reading one back says nothing.
//  - **Only on a real iPhone** ("MARK: What the file system reports"): that
//    the directory really carries the class, that a file the *core*
//    creates in it — through its own temporary-file-and-rename save —
//    inherits it, and that a vault file written before the directory was
//    protected is raised to it. These tests run everywhere but skip
//    themselves where the platform reports no such class; on a device they
//    assert.
//  - **Nowhere in a test**: that iOS then actually refuses to read the file
//    while the phone is locked. That is the operating system's doing, and
//    a test process cannot lock the phone it runs on and keep running.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultFileProtectionTests: XCTestCase {

    private var directory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultFileProtectionTests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    /// Records what was asked for, and answers as the test says.
    private final class RecordingRequest {
        private(set) var paths: [String] = []
        var honoured = true
        var refusing: Set<String> = []

        var request: VaultPaths.FileProtectionRequest {
            { path in
                self.paths.append(path)
                return self.honoured && !self.refusing.contains(path)
            }
        }
    }

    private func key(_ seed: UInt8 = 1) -> Data {
        Data((0..<32).map { seed &+ UInt8($0) })
    }

    // MARK: What is asked for

    func testTheClassIsTheStrictestOne() {
        XCTAssertEqual(VaultPaths.fileProtection, .complete)
    }

    func testResolvingTheVaultPathAsksForTheDirectoryToBeProtected() throws {
        let recording = RecordingRequest()

        let url = try VaultPaths.vaultFileURL(
            applicationSupportDirectory: directory, requestingProtection: recording.request
        )

        XCTAssertEqual(recording.paths, [url.deletingLastPathComponent().path])
    }

    func testAVaultFileAndALeftoverTemporaryFileAreRaisedTooAndNothingElseIsTouched() throws {
        let url = try VaultPaths.vaultFileURL(
            applicationSupportDirectory: directory, requestingProtection: { _ in true }
        )
        let vaultDirectory = url.deletingLastPathComponent()
        let temporary = vaultDirectory.appendingPathComponent(VaultPaths.vaultFileName + ".tmp")
        let unrelated = vaultDirectory.appendingPathComponent("something-else.txt")
        for file in [url, temporary, unrelated] {
            try Data("x".utf8).write(to: file)
        }
        let recording = RecordingRequest()

        _ = try VaultPaths.vaultFileURL(
            applicationSupportDirectory: directory, requestingProtection: recording.request
        )

        XCTAssertEqual(
            recording.paths, [vaultDirectory.path, url.path, temporary.path],
            "the directory first — so that anything created from here on inherits — then the vault's own files"
        )
        XCTAssertFalse(recording.paths.contains(unrelated.path))
    }

    func testItIsAskedForOnEveryResolveNotOnlyTheFirst() throws {
        // `vaultFileURL` runs on every unlock; a request the platform
        // refused once is made again the next time.
        let recording = RecordingRequest()

        for _ in 1...3 {
            _ = try VaultPaths.vaultFileURL(
                applicationSupportDirectory: directory, requestingProtection: recording.request
            )
        }

        XCTAssertEqual(recording.paths.count, 3)
    }

    func testARefusalDoesNotStopTheVaultFromBeingResolvedOrOpened() throws {
        let recording = RecordingRequest()
        recording.honoured = false

        let url = try VaultPaths.vaultFileURL(
            applicationSupportDirectory: directory, requestingProtection: recording.request
        )
        let handle = try VaultHandle(path: url.path, vaultKey: key())

        XCTAssertEqual(url.lastPathComponent, VaultPaths.vaultFileName)
        XCTAssertTrue(try handle.listEntries().isEmpty)
    }

    func testProtectReportsWhetherEveryRequestWasHonoured() throws {
        let url = try VaultPaths.vaultFileURL(
            applicationSupportDirectory: directory, requestingProtection: { _ in true }
        )
        try Data("x".utf8).write(to: url)
        let vaultDirectory = url.deletingLastPathComponent()

        let honoured = RecordingRequest()
        XCTAssertTrue(VaultPaths.protect(vaultDirectory: vaultDirectory, request: honoured.request))

        let oneRefused = RecordingRequest()
        oneRefused.refusing = [url.path]
        XCTAssertFalse(VaultPaths.protect(vaultDirectory: vaultDirectory, request: oneRefused.request))
        XCTAssertEqual(oneRefused.paths.count, 2, "a refusal for one item does not stop the others being asked for")
    }

    func testTheRealRequestIsToleratedWhereverItRuns() throws {
        // No stand-in: this is the production path, on whatever this is —
        // a platform that stores the class, one that refuses it (macOS),
        // or one that ignores it. The vault must resolve, open and save on
        // all three.
        let url = try VaultPaths.vaultFileURL(applicationSupportDirectory: directory)
        let handle = try VaultHandle(path: url.path, vaultKey: key())
        let draft = try validateManualEntry(
            otpType: .totp, issuer: "Example", account: "alice", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        _ = try handle.addEntry(draft: draft)
        _ = try VaultPaths.vaultFileURL(applicationSupportDirectory: directory)

        XCTAssertEqual(VaultPaths.vaultFilePresence(applicationSupportDirectory: directory), .present)
        XCTAssertEqual(try VaultHandle(path: url.path, vaultKey: key()).listEntries().count, 1)
    }

    // MARK: What the file system reports (asserted on a real iPhone, skipped elsewhere)

    /// Resolves the vault path with the real request — the production
    /// path, exercised everywhere — and returns it. On the Simulator and
    /// on the Mac it then skips: they do not store protection classes, so
    /// whatever they report afterwards shows nothing either way. On a real
    /// device there is no skipping, and a directory that does not report
    /// the class is a failure.
    private func protectedVaultFileURLOrSkip() throws -> URL {
        let url = try VaultPaths.vaultFileURL(applicationSupportDirectory: directory)
        let reported = VaultPaths.reportedProtection(ofItemAtPath: url.deletingLastPathComponent().path)
        #if targetEnvironment(simulator) || os(macOS)
        throw XCTSkip(
            "file-protection classes are only stored and enforced on a real iPhone (here the directory reports "
                + "\(reported?.rawValue ?? "none")) — run this class on the phone"
        )
        #else
        XCTAssertEqual(reported, VaultPaths.fileProtection, "the vault directory must carry the class on a device")
        return url
        #endif
    }

    func testTheVaultDirectoryReportsCompleteProtection() throws {
        let url = try protectedVaultFileURLOrSkip()

        XCTAssertEqual(
            VaultPaths.reportedProtection(ofItemAtPath: url.deletingLastPathComponent().path), .complete
        )
    }

    func testAVaultFileTheCoreWritesInheritsCompleteProtection() throws {
        // Through the core's own save — a temporary file beside the vault,
        // renamed over it — twice, so that both the first file and its
        // replacement are covered.
        let url = try protectedVaultFileURLOrSkip()
        let handle = try VaultHandle(path: url.path, vaultKey: key())

        for account in ["alice", "bob"] {
            let draft = try validateManualEntry(
                otpType: .totp, issuer: "Example", account: account, secretBase32: "JBSWY3DPEHPK3PXP",
                algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
            )
            _ = try handle.addEntry(draft: draft)

            XCTAssertEqual(VaultPaths.reportedProtection(ofItemAtPath: url.path), .complete, "after saving \(account)")
        }
    }

    func testAVaultFileFromBeforeTheDirectoryWasProtectedIsRaised() throws {
        // An install from before this change: the directory and the vault
        // file both carry the default class.
        let vaultDirectory = directory.appendingPathComponent(
            Bundle.main.bundleIdentifier ?? "com.ferrumsec.authenticator", isDirectory: true
        )
        try FileManager.default.createDirectory(at: vaultDirectory, withIntermediateDirectories: true)
        let existing = vaultDirectory.appendingPathComponent(VaultPaths.vaultFileName)
        try Data("{}".utf8).write(to: existing)

        let url = try protectedVaultFileURLOrSkip()

        XCTAssertEqual(url.path, existing.path)
        XCTAssertEqual(VaultPaths.reportedProtection(ofItemAtPath: existing.path), .complete)
    }

    func testAProtectedVaultFileIsStillFoundByTheDeviceFactsCheck() throws {
        let url = try protectedVaultFileURLOrSkip()
        try Data("{}".utf8).write(to: url)

        XCTAssertEqual(VaultPaths.vaultFilePresence(applicationSupportDirectory: directory), .present)
    }

    func testTheVaultAlreadyOnThisPhoneIsHeldToCompleteProtection() throws {
        // The one test here that looks at the app's own vault rather than
        // a temporary one — looks, and nothing else: two attribute reads.
        // The class is applied when the app unlocks, so this is meant to be
        // run on the phone after unlocking once with this build; with no
        // vault on the phone yet there is nothing to look at.
        #if targetEnvironment(simulator) || os(macOS)
        throw XCTSkip("file-protection classes are only stored and enforced on a real iPhone — run this class on the phone")
        #else
        guard VaultPaths.vaultFilePresence() == .present else {
            throw XCTSkip("there is no vault file on this phone yet: add an account, then run this again")
        }
        let file = try VaultPaths.vaultFileLocation()

        XCTAssertEqual(
            VaultPaths.reportedProtection(ofItemAtPath: file.deletingLastPathComponent().path), .complete,
            "the vault directory — if this fails, unlock the app once with this build and run again"
        )
        XCTAssertEqual(
            VaultPaths.reportedProtection(ofItemAtPath: file.path), .complete,
            "the vault file — if this fails, unlock the app once with this build and run again"
        )
        #endif
    }
}
