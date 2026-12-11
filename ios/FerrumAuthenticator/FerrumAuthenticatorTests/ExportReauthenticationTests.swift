//
//  ExportReauthenticationTests.swift
//  FerrumAuthenticatorTests
//
//  FR-LK-5 as decided on 2026-12-11: every export asks for authentication
//  again. The Export screen used to authenticate once, on opening, after
//  which "Export encrypted file" could be tapped any number of times by
//  whoever held the phone. The gate now lives in `VaultSession`'s three
//  export calls themselves, and is exercised here in `VaultSessionReauthTests`'
//  style — a real session, a stood-in re-authentication — with one thing
//  that suite could not have: the session is really unlocked, over a real
//  vault file, so a successful export really produces the core's bytes and
//  a refused one demonstrably produces none.
//

import XCTest
@testable import FerrumAuthenticator

final class ExportReauthenticationTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("ExportReauthenticationTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    private static let passphrase = "correct-horse-battery-staple"

    /// A session unlocked over a real vault holding one account.
    @MainActor
    private func unlockedSession(_ reauth: ScriptedReauthenticationProvider) async throws -> VaultSession {
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key)
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
        )
        let session = VaultSession(keyStore: keys, reauthProvider: reauth, storage: sandbox.storage)
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        XCTAssertEqual(session.entries.count, 1)
        return session
    }

    /// Runs `export` and expects it to end with `expected`, having handed
    /// nothing back.
    @MainActor
    private func assertRefused(
        with expected: VaultSessionError,
        _ export: () async throws -> Void,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            try await export()
            XCTFail("the export must not complete", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? VaultSessionError, expected, file: file, line: line)
        }
    }

    /// An export must not complete without a fresh, successful
    /// authentication.
    @MainActor
    private func assertNotAuthenticated(
        _ export: () async throws -> Void,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        await assertRefused(with: .authenticationFailed, export, file: file, line: line)
    }

    // MARK: Plain-text exports

    @MainActor
    func testEveryPlainTextExportAsksForAuthenticationAgain() async throws {
        let reauth = ScriptedReauthenticationProvider(answers: [true, true, true])
        let session = try await unlockedSession(reauth)

        let first = try await session.exportOtpauthList()
        XCTAssertEqual(reauth.requestCount, 1)
        let second = try await session.exportOtpauthList()
        XCTAssertEqual(reauth.requestCount, 2, "the first authentication must not cover the second export")
        let third = try await session.exportCxf()
        XCTAssertEqual(reauth.requestCount, 3)

        XCTAssertTrue(first.contains("otpauth://"))
        XCTAssertEqual(first, second)
        XCTAssertEqual(third.exported, 1)
        XCTAssertEqual(
            reauth.reasons,
            Array(repeating: VaultSession.plainTextExportReason, count: 3),
            "the prompt says it is for an unprotected copy"
        )
    }

    @MainActor
    func testASecondPlainTextExportWithoutAFreshSuccessfulAuthenticationDoesNothing() async throws {
        // Authenticated once; the next prompt is cancelled.
        let reauth = ScriptedReauthenticationProvider(answers: [true, false, false])
        let session = try await unlockedSession(reauth)

        let first = try await session.exportOtpauthList()
        XCTAssertTrue(first.contains("otpauth://"))

        var second: String?
        await assertNotAuthenticated { second = try await session.exportOtpauthList() }
        var cxf: FfiCxfExportResult?
        await assertNotAuthenticated { cxf = try await session.exportCxf() }

        XCTAssertNil(second, "no list may be produced")
        XCTAssertNil(cxf, "and no CXF file either")
        XCTAssertEqual(reauth.requestCount, 3, "each attempt asked, and was refused, separately")
        XCTAssertTrue(session.isUnlocked, "a refused export does not lock the vault")
    }

    // MARK: The encrypted export

    @MainActor
    func testASecondEncryptedExportWithoutAFreshSuccessfulAuthenticationDoesNothing() async throws {
        let reauth = ScriptedReauthenticationProvider(answers: [true, false])
        let session = try await unlockedSession(reauth)

        let first = try await session.exportToPassphrase(passphrase: Self.passphrase)
        XCTAssertFalse(first.isEmpty, "the first export, authenticated, is really sealed")
        XCTAssertEqual(reauth.reasons, [VaultSession.encryptedExportReason])

        var second: Data?
        await assertNotAuthenticated {
            second = try await session.exportToPassphrase(passphrase: Self.passphrase)
        }

        XCTAssertNil(second, "nothing is sealed without a fresh authentication")
        XCTAssertEqual(reauth.requestCount, 2)
    }

    @MainActor
    func testAnExportThatWasNeverAuthenticatedProducesNothing() async throws {
        let reauth = ScriptedReauthenticationProvider(answers: [false])
        let session = try await unlockedSession(reauth)

        var sealed: Data?
        await assertNotAuthenticated {
            sealed = try await session.exportToPassphrase(passphrase: Self.passphrase)
        }

        XCTAssertNil(sealed)
    }

    // MARK: A vault that is, or becomes, locked

    @MainActor
    func testALockedVaultIsNotEvenPromptedFor() async throws {
        let reauth = ScriptedReauthenticationProvider(answers: [true, true, true])
        let session = try await unlockedSession(reauth)
        session.lock()

        await assertRefused(with: .notUnlocked) { _ = try await session.exportOtpauthList() }
        await assertRefused(with: .notUnlocked) { _ = try await session.exportCxf() }
        await assertRefused(with: .notUnlocked) {
            _ = try await session.exportToPassphrase(passphrase: Self.passphrase)
        }

        XCTAssertEqual(reauth.requestCount, 0, "there is nothing to authenticate for")
    }

    @MainActor
    func testNothingIsProducedWhenTheVaultLockedWhileThePromptWasUp() async throws {
        // Leaving the app with the prompt on screen locks the vault; an
        // authentication that then still reports success must not export.
        let box = SessionBox()
        let reauth = ScriptedReauthenticationProvider(answers: [true]) {
            box.session?.lock()
        }
        let session = try await unlockedSession(reauth)
        box.session = session

        await assertRefused(with: .notUnlocked) { _ = try await session.exportOtpauthList() }

        XCTAssertEqual(reauth.requestCount, 1)
    }

    @MainActor
    private final class SessionBox {
        var session: VaultSession?
    }

    // MARK: What the screens say

    func testACancelledPromptSaysNothingWasExportedInFixedWords() throws {
        let message = try XCTUnwrap(ExportFailureMessage.message(for: VaultSessionError.authenticationFailed))

        XCTAssertEqual(message, ExportFailureMessage.notAuthenticated)
        XCTAssertTrue(message.contains("nothing was exported"))
    }

    func testNoErrorsOwnTextReachesAnExportMessage() {
        // I2: neither LocalAuthentication's nor the core's text is shown.
        let raw = NSError(domain: "Anything", code: 77, userInfo: [NSLocalizedDescriptionKey: "RAW_ERROR_TEXT"])
        let errors: [Error] = [
            raw,
            FfiVaultError.Kdf("RAW_ERROR_TEXT"),
            FfiVaultError.Io("RAW_ERROR_TEXT"),
            VaultSessionError.vaultFileError("RAW_ERROR_TEXT"),
        ]
        for error in errors {
            XCTAssertEqual(ExportFailureMessage.message(for: error)?.contains("RAW_ERROR_TEXT"), false, "\(error)")
        }
        XCTAssertEqual(ExportFailureMessage.message(for: raw), ExportFailureMessage.unexpected)
    }

    func testTheCoresOwnRefusalsKeepTheirSpecificFixedMessages() {
        let tooShort = FfiVaultError.PassphraseTooShort(min: 12, got: 5)

        XCTAssertEqual(ExportFailureMessage.message(for: tooShort), VaultFileErrorMessage.message(for: tooShort))
        XCTAssertNotNil(ExportFailureMessage.message(for: tooShort))
    }

    func testAnExportThatEndsBecauseTheVaultLockedSaysNothing() {
        // It used to read "Unlock Ferrum before doing that." on a screen
        // the Lock screen had already replaced.
        XCTAssertNil(ExportFailureMessage.message(for: VaultSessionError.notUnlocked))
        XCTAssertNil(ExportFailureMessage.message(for: FfiVaultError.Locked))
    }
}
