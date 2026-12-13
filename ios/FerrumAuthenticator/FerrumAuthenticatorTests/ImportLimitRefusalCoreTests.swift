//
//  ImportLimitRefusalCoreTests.swift
//  FerrumAuthenticatorTests
//
//  An import over one of the core's three limits, put through the real
//  core, importer by importer where a file over the limit can be made here
//  — so that what the screen says is the limit's own sentence
//  (`ImportLimitRefusal`), and so that a core that changes one of its
//  fixed texts fails here instead of quietly bringing the old sentence
//  back ("This doesn't look like an Aegis export.").
//
//  Made here: a pasted list and an Ente export (the same text shape) over
//  each of the two counts, an Aegis export over 5,000 accounts, and a list
//  over 8 MiB handed to the core directly (the shell stops such a list
//  itself before the core sees it — `ImportSizeLimit`). Not made here: a
//  2FAS, Proton or CXF file, a Google Authenticator code and a Ferrum
//  backup over a limit; for those the mapping is tested with the error
//  each importer raises (`VaultFailureMessageTests`), and the text itself
//  is checked against the core's sources (`CoreBoundaryTests`).
//

import XCTest
@testable import FerrumAuthenticator

final class ImportLimitRefusalCoreTests: XCTestCase {

    private var sandbox: VaultSessionSandbox!

    override func setUp() {
        super.setUp()
        sandbox = VaultSessionSandbox("ImportLimitRefusalCoreTests")
    }

    override func tearDown() {
        sandbox = nil
        super.tearDown()
    }

    @MainActor
    private func openSession() async throws -> VaultSession {
        let key = VaultSessionSandbox.key(seed: 1)
        try sandbox.createVault(sealedUnder: key, accounts: 1)
        let session = VaultSession(
            keyStore: FakeVaultKeyProvider(
                presence: .complete, unlockResult: .success(ReleasedVaultKey(key: key, origin: .unwrappedExisting))
            ),
            reauthProvider: ScriptedReauthenticationProvider(answers: []),
            storage: sandbox.storage, secrets: SecretHolderRegistry()
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked, "test set-up: the session must be unlocked")
        return session
    }

    private static let tooManyAccounts =
        "That is more than Ferrum will import at once (the limit is 5,000 accounts), so nothing was imported."
    private static let tooManyUnusable =
        "That has more than 5,000 lines or records Ferrum can't use, so nothing was imported."
    private static let tooLarge =
        "That is more than Ferrum will import at once (the limit is 8 MB), so nothing was imported."

    private func links(_ count: Int) -> String {
        (0..<count).map { "otpauth://totp/Many%20\($0):many\($0)%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Many%20\($0)" }
            .joined(separator: "\n")
    }

    /// What the import screens say for `call`'s refusal, having checked
    /// that it was a refusal for `limit` and that nothing was imported.
    @MainActor
    private func refusal(
        _ limit: ImportLimitRefusal, of session: VaultSession, _ what: String,
        file: StaticString = #filePath, line: UInt = #line, _ call: (VaultSession) throws -> Void
    ) -> String? {
        let before = session.entries
        var message: String?
        do {
            try call(session)
            XCTFail("\(what): expected the core to refuse", file: file, line: line)
        } catch {
            let vaultError = error as? FfiVaultError
            XCTAssertNotNil(vaultError, "\(what): one of the core's own errors", file: file, line: line)
            XCTAssertEqual(vaultError.flatMap(ImportLimitRefusal.init), limit, what, file: file, line: line)
            message = ImportFailureMessage.message(for: error)
            // Whatever the screen's own fallback is, the limit is what is said.
            XCTAssertEqual(
                ImportFailureMessage.message(for: error, otherwise: ImportFailureMessage.couldNotImportList), message,
                what, file: file, line: line
            )
        }
        XCTAssertEqual(session.entries, before, "\(what): nothing was imported", file: file, line: line)
        XCTAssertNil(session.lastImportChangeAt, "\(what): and nothing is remembered as an import", file: file, line: line)
        return message
    }

    @MainActor
    func testMoreThanFiveThousandAccountsIsSaidAsThat() async throws {
        let session = try await openSession()
        let fiveThousandAndOne = links(5_001)

        XCTAssertEqual(
            refusal(.tooManyAccounts, of: session, "a pasted list") {
                _ = try $0.importPlainOtpauthList(text: fiveThousandAndOne)
            },
            Self.tooManyAccounts
        )
        XCTAssertEqual(
            refusal(.tooManyAccounts, of: session, "an Ente export") { _ = try $0.importEnte(text: fiveThousandAndOne) },
            Self.tooManyAccounts
        )
        // An Aegis export: it used to be answered as "not an Aegis export".
        let entries = (0..<5_001).map { index in
            """
            {"type":"totp","name":"many\(index)@example.com","issuer":"Many \(index)","note":"",\
            "info":{"secret":"JBSWY3DPEHPK3PXP","algo":"SHA1","digits":6,"period":30}}
            """
        }.joined(separator: ",")
        let aegis = #"{"version":1,"header":{"slots":null,"params":null},"db":{"version":3,"entries":["# + entries + "]}}"
        XCTAssertEqual(
            refusal(.tooManyAccounts, of: session, "an Aegis export") { _ = try $0.importAegis(text: aegis) },
            Self.tooManyAccounts
        )
        XCTAssertNotEqual(Self.tooManyAccounts, VaultFileErrorMessage.message(for: .AegisMalformed("")))

        // Exactly five thousand is not over the limit.
        let atTheLimit = try session.importPlainOtpauthList(text: links(5_000)).outcome.report()
        XCTAssertEqual(atTheLimit, FfiMergeReport(added: 5_000, updated: 0, skipped: 0))
    }

    @MainActor
    func testMoreThanFiveThousandUnusableLinesIsSaidAsThat() async throws {
        let session = try await openSession()
        let unusable = Array(repeating: "not a link", count: 5_001).joined(separator: "\n")

        XCTAssertEqual(
            refusal(.tooManyUnusable, of: session, "a pasted list") { _ = try $0.importPlainOtpauthList(text: unusable) },
            Self.tooManyUnusable
        )
        XCTAssertEqual(
            refusal(.tooManyUnusable, of: session, "an Ente export") { _ = try $0.importEnte(text: unusable) },
            Self.tooManyUnusable
        )
    }

    @MainActor
    func testMoreThanEightMebibytesIsSaidAsThatWhoeverStopsIt() async throws {
        let session = try await openSession()
        let oneByteOver = String(repeating: "\n", count: ImportSizeLimit.maximumBytes + 1)

        // The shell's own check, which is what an import screen runs first.
        XCTAssertThrowsError(try ImportSizeLimit.check(text: oneByteOver)) { error in
            XCTAssertEqual(ImportFailureMessage.message(for: error), Self.tooLarge)
        }
        // And the core's, should a text ever reach it: the same sentence.
        XCTAssertEqual(
            refusal(.tooLarge, of: session, "a list handed straight to the core") {
                _ = try $0.importPlainOtpauthList(text: oneByteOver)
            },
            Self.tooLarge
        )
    }
}
