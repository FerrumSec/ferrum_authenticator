//
//  ExportBlockersTests.swift
//  FerrumAuthenticatorTests
//
//  An encrypted export the core refuses to write (2026-12-12). The Export
//  screen used to say "This file's contents don't look right." — the
//  sentence for a file that was read — whatever the reason. It now names
//  the accounts that are the reason, when accounts are, and otherwise says
//  that the backup could not be written (`ExportFailureMessage.failure`,
//  `ExportBlockersNotice`).
//
//  The first half is the wording, without the core. The second drives the
//  real core with a vault from before the length limits
//  (`OverLimitVaultFixture`): the export is refused, the core says which
//  account and why, the screen's notice names it — and once the account
//  has been shortened in Edit account, the same vault exports. Nothing
//  here reads the core's refusal text: a reworded refusal changes nothing,
//  and a refusal that stopped coming would fail these tests.
//

import XCTest
@testable import FerrumAuthenticator

final class ExportBlockersTests: XCTestCase {

    // MARK: Helpers

    private func entry(_ id: String, issuer: String?, account: String) -> FfiEntry {
        FfiEntry(
            id: id, otpType: .totp, issuer: issuer, account: account, algorithm: .sha1, digits: 6,
            periodSecs: 30, counter: nil, note: nil, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
        )
    }

    private func blocker(_ id: String, _ reasons: FfiExportBlockReason...) -> FfiExportBlocker {
        FfiExportBlocker(entryId: id, reasons: reasons)
    }

    // MARK: The wording

    func testOneAccountIsNamedWithItsReasonAndWhatToDo() throws {
        let notice = try XCTUnwrap(ExportBlockersNotice(
            blockers: [blocker("a", .noteTooLong)],
            entries: [entry("b", issuer: "Other", account: "x"), entry("a", issuer: "Demo Cloud", account: "alex-dev")]
        ))
        XCTAssertEqual(notice.headline, "Ferrum can't export yet. 1 account holds something too long to export:")
        XCTAssertEqual(notice.accounts.map(\.name), ["Demo Cloud"])
        XCTAssertEqual(notice.accounts.map(\.reasons), ["note over 4,096 characters"])
        XCTAssertNil(notice.more)
        XCTAssertEqual(notice.advice, "Shorten it in Edit account, then export again.")
    }

    func testSeveralAccountsAreCountedAndEachHasAllItsReasonsInTheCoresOrder() throws {
        let notice = try XCTUnwrap(ExportBlockersNotice(
            blockers: [
                blocker("a", .issuerTooLong, .accountTooLong, .noteTooLong, .secretTooLong, .tooMuchUnknownData),
                blocker("b", .secretTooLong),
            ],
            entries: [entry("a", issuer: "Demo Cloud", account: "alex-dev"), entry("b", issuer: nil, account: "bare@example.com")]
        ))
        XCTAssertEqual(notice.headline, "Ferrum can't export yet. 2 accounts hold something too long to export:")
        XCTAssertEqual(notice.accounts.map(\.name), ["Demo Cloud", "bare@example.com"], "named as the code list names them")
        XCTAssertEqual(
            notice.accounts.map(\.reasons),
            [
                "issuer over 255 characters, account name over 255 characters, note over 4,096 characters, "
                    + "setup key too long, too much data from a newer version of Ferrum",
                "setup key too long",
            ]
        )
        XCTAssertEqual(notice.advice, "Shorten it in Edit account, then export again.")
    }

    func testEveryReasonHasItsWords() {
        XCTAssertEqual(ExportBlockersNotice.text(for: .issuerTooLong), "issuer over 255 characters")
        XCTAssertEqual(ExportBlockersNotice.text(for: .accountTooLong), "account name over 255 characters")
        XCTAssertEqual(ExportBlockersNotice.text(for: .noteTooLong), "note over 4,096 characters")
        XCTAssertEqual(ExportBlockersNotice.text(for: .secretTooLong), "setup key too long")
        XCTAssertEqual(ExportBlockersNotice.text(for: .tooMuchUnknownData), "too much data from a newer version of Ferrum")
    }

    func testTheAdviceToShortenIsOnlyGivenWhenSomethingListedCanBeShortened() throws {
        // A setup key cannot be edited, and data from a newer version
        // cannot be removed here: no "shorten it".
        let cannot = try XCTUnwrap(ExportBlockersNotice(
            blockers: [blocker("a", .secretTooLong), blocker("b", .tooMuchUnknownData)],
            entries: [entry("a", issuer: "A", account: "a"), entry("b", issuer: "B", account: "b")]
        ))
        XCTAssertNil(cannot.advice)
        for reason in [FfiExportBlockReason.issuerTooLong, .accountTooLong, .noteTooLong] {
            let can = try XCTUnwrap(ExportBlockersNotice(
                blockers: [blocker("a", .secretTooLong), blocker("b", reason)],
                entries: [entry("a", issuer: "A", account: "a"), entry("b", issuer: "B", account: "b")]
            ))
            XCTAssertEqual(can.advice, "Shorten it in Edit account, then export again.", "\(reason)")
        }
    }

    func testAtMostFiveAreNamedAndTheRestAreCounted() throws {
        let ids = (1...8).map { "id-\($0)" }
        let entries = ids.map { entry($0, issuer: "Issuer \($0)", account: "a") }
        let all = ids.map { blocker($0, .noteTooLong) }

        let eight = try XCTUnwrap(ExportBlockersNotice(blockers: all, entries: entries))
        XCTAssertEqual(eight.headline, "Ferrum can't export yet. 8 accounts hold something too long to export:")
        XCTAssertEqual(eight.accounts.map(\.name), ["Issuer id-1", "Issuer id-2", "Issuer id-3", "Issuer id-4", "Issuer id-5"])
        XCTAssertEqual(eight.more, "and 3 more")

        let six = try XCTUnwrap(ExportBlockersNotice(blockers: Array(all.prefix(6)), entries: entries))
        XCTAssertEqual(six.more, "and 1 more")
        let five = try XCTUnwrap(ExportBlockersNotice(blockers: Array(all.prefix(5)), entries: entries))
        XCTAssertEqual(five.accounts.count, 5)
        XCTAssertNil(five.more)
        XCTAssertEqual(Set(eight.accounts.map(\.id)).count, 5, "each row has its own identity")
    }

    func testAccountsAreMatchedByIdNotByPositionAndAnUnknownIdIsAnAccount() throws {
        // The core lists them in the vault's stored order, which is not
        // the list's.
        let notice = try XCTUnwrap(ExportBlockersNotice(
            blockers: [blocker("z", .noteTooLong), blocker("gone", .issuerTooLong), blocker("a", .accountTooLong)],
            entries: [entry("a", issuer: "First in the list", account: "a"), entry("z", issuer: "Last in the list", account: "z")]
        ))
        XCTAssertEqual(notice.accounts.map(\.name), ["Last in the list", "An account", "First in the list"])
    }

    func testANameThatIsItselfTooLongIsKeptWholeForTheScreenToShowOneLineOf() throws {
        // These names can be over 255 characters: that is why they are
        // listed. The notice keeps all of it (VoiceOver reads it); the
        // screen draws one line.
        let long = String(repeating: "i", count: 300)
        let notice = try XCTUnwrap(ExportBlockersNotice(
            blockers: [blocker("a", .issuerTooLong)], entries: [entry("a", issuer: long, account: "a")]
        ))
        XCTAssertEqual(notice.accounts[0].name, long)
        XCTAssertFalse(notice.headline.contains("iii"), "no name is in the sentence above the list")
    }

    func testTheNoticeDescribesItselfWithoutTheNames() {
        // The names are the user's own: shown, and not carried out in a
        // description of the value.
        let marker = "PRIVATE-NAME-1234"
        let notice = ExportBlockersNotice(
            blockers: [blocker("a", .noteTooLong)], entries: [entry("a", issuer: marker, account: marker)]
        )
        XCTAssertEqual(notice?.accounts.first?.name, marker, "shown")
        var dumped = ""
        dump(notice, to: &dumped)
        dump(ExportFailureMessage.Failure.blockedByAccounts(notice!), to: &dumped)
        for text in [String(describing: notice), String(reflecting: notice), String(describing: notice!.accounts), dumped] {
            XCTAssertFalse(text.contains(marker), text)
        }
    }

    func testNoAccountsIsNoNotice() {
        XCTAssertNil(ExportBlockersNotice(blockers: [], entries: [entry("a", issuer: "A", account: "a")]))
    }

    // MARK: Which of the three things the screen shows

    func testARefusedExportAsksTheCoreWhichAccountsAndNamesThem() {
        var asked = 0
        let failure = ExportFailureMessage.failure(
            for: FfiVaultError.Malformed("ANY TEXT AT ALL"),
            blockers: {
                asked += 1
                return [self.blocker("a", .noteTooLong)]
            },
            entries: [entry("a", issuer: "Demo Cloud", account: "alex-dev")]
        )
        XCTAssertEqual(asked, 1)
        guard case .blockedByAccounts(let notice) = failure else { return XCTFail("\(failure)") }
        XCTAssertEqual(notice.accounts.map(\.name), ["Demo Cloud"])
    }

    func testARefusedExportThatNoAccountIsTheReasonForSaysTheBackupCouldNotBeWritten() {
        // More accounts or bytes than a backup may hold, or a backup that
        // did not read back. Whatever the core's text, and never the two
        // sentences about a file that was read.
        for text in ["", "the backup file would be larger than the 8 MiB an import accepts", "ATTACKER_CONTROLLED_MARKER"] {
            let failure = ExportFailureMessage.failure(for: FfiVaultError.Malformed(text), blockers: { [] }, entries: [])
            XCTAssertEqual(failure, .message("Ferrum couldn't write this backup."), text)
        }
        XCTAssertNotEqual(ExportFailureMessage.couldNotWriteBackup, VaultFileErrorMessage.message(for: .Malformed("")))
    }

    func testEveryOtherFailureIsSaidAsBeforeAndTheCoreIsNotAsked() {
        func failure(_ error: Error) -> ExportFailureMessage.Failure {
            ExportFailureMessage.failure(
                for: error,
                blockers: {
                    XCTFail("the core is asked about accounts only when it refused to write the backup")
                    return []
                },
                entries: []
            )
        }
        // A vault that locked: nothing at all.
        XCTAssertEqual(failure(VaultSessionError.notUnlocked), .nothing)
        XCTAssertEqual(failure(FfiVaultError.Locked), .nothing)
        XCTAssertEqual(
            failure(VaultSessionError.authenticationFailed),
            .message("Ferrum couldn't confirm it's you, so nothing was exported. Try again.")
        )
        XCTAssertEqual(
            failure(FfiVaultError.PassphraseTooShort(min: 12, got: 5)),
            .message("Passphrase must be at least 12 characters — this one has 5.")
        )
        XCTAssertEqual(failure(FfiVaultError.Kdf("x")), .message("Ferrum couldn't derive a key from that passphrase."))
        struct Unexpected: Error {}
        XCTAssertEqual(failure(Unexpected()), .message("Ferrum couldn't create the export. Try again."))
    }

    // MARK: Against the real core: a vault from before the limits

    private var temporaryDirectories: [URL] = []

    override func tearDownWithError() throws {
        for directory in temporaryDirectories {
            try? FileManager.default.removeItem(at: directory)
        }
        temporaryDirectories = []
        try super.tearDownWithError()
    }

    func testTheCoreRefusesToExportSuchAVaultAndSaysWhichAccountAndWhy() throws {
        let (handle, directory) = try OverLimitVaultFixture.openInTemporaryDirectory()
        temporaryDirectories.append(directory)

        XCTAssertThrowsError(try handle.exportToPassphrase(passphrase: "correct horse battery staple")) { error in
            guard case .Malformed? = error as? FfiVaultError else {
                return XCTFail("expected the export to be refused as Malformed, got \(error)")
            }
            let failure = ExportFailureMessage.failure(
                for: error,
                blockers: { (try? handle.entriesBlockingExport()) ?? [] },
                entries: (try? handle.listEntries()) ?? []
            )
            guard case .blockedByAccounts(let notice) = failure else { return XCTFail("\(failure)") }
            XCTAssertEqual(notice.headline, "Ferrum can't export yet. 1 account holds something too long to export:")
            XCTAssertEqual(notice.accounts.count, 1)
            XCTAssertTrue(EntryFieldLimit.isSameText(notice.accounts[0].name, OverLimitVaultFixture.storedIssuer))
            XCTAssertEqual(
                notice.accounts[0].reasons,
                "issuer over 255 characters, account name over 255 characters, note over 4,096 characters"
            )
            XCTAssertNil(notice.more)
            XCTAssertEqual(notice.advice, "Shorten it in Edit account, then export again.")
        }

        XCTAssertEqual(
            try handle.entriesBlockingExport(),
            [FfiExportBlocker(
                entryId: OverLimitVaultFixture.overLimitEntryID,
                reasons: [.issuerTooLong, .accountTooLong, .noteTooLong]
            )]
        )
    }

    func testThePlainTextExportsAreNotRefusedForSuchAVault() throws {
        // They write the account as it is, so there is nothing to name:
        // the plain-text export screen is not given this treatment.
        let (handle, directory) = try OverLimitVaultFixture.openInTemporaryDirectory()
        temporaryDirectories.append(directory)

        let list = try handle.exportOtpauthList()
        XCTAssertEqual(list.split(separator: "\n").count, 2)
        let cxf = try handle.exportCxf()
        XCTAssertEqual(cxf.exported, 2)
        XCTAssertEqual(cxf.skippedHotp, 0)
    }

    func testAnOrdinaryVaultHasNoAccountInTheWay() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ExportBlockersTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        temporaryDirectories.append(directory)
        let handle = try VaultHandle(
            path: directory.appendingPathComponent("vault.ferrumvault").path, vaultKey: OverLimitVaultFixture.vaultKey
        )
        _ = try handle.addEntry(draft: try parseOtpauth(uri: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example"))

        XCTAssertEqual(try handle.entriesBlockingExport(), [])
        XCTAssertFalse(try handle.exportToPassphrase(passphrase: "correct horse battery staple").isEmpty)
    }

    @MainActor
    func testThroughTheSessionTheAccountIsNamedAndOnceShortenedTheVaultExports() async throws {
        // The Export screen's own path, end to end: a session over the
        // vault from before the limits.
        let sandbox = VaultSessionSandbox("ExportBlockersTests")
        try OverLimitVaultFixture.write(to: try sandbox.vaultFileURL())
        let keys = FakeVaultKeyProvider(
            presence: .complete,
            unlockResult: .success(ReleasedVaultKey(key: OverLimitVaultFixture.vaultKey, origin: .unwrappedExisting))
        )
        let session = VaultSession(
            keyStore: keys,
            reauthProvider: ScriptedReauthenticationProvider(answers: [true, true]),
            storage: sandbox.storage,
            secrets: SecretHolderRegistry()
        )
        let unlocked = await session.unlock()
        XCTAssertTrue(unlocked)
        XCTAssertEqual(session.entries.count, 2)

        do {
            _ = try await session.exportToPassphrase(passphrase: "correct horse battery staple")
            XCTFail("expected the export to be refused")
        } catch {
            let failure = ExportFailureMessage.failure(
                for: error, blockers: { try session.entriesBlockingExport() }, entries: session.entries
            )
            guard case .blockedByAccounts(let notice) = failure else { return XCTFail("\(failure)") }
            XCTAssertEqual(notice.accounts.count, 1)
            XCTAssertEqual(notice.advice, "Shorten it in Edit account, then export again.")
        }

        // What the notice says to do.
        _ = try session.updateEntry(
            id: OverLimitVaultFixture.overLimitEntryID, issuer: "Issuer", account: "renamed", note: "a short note"
        )
        XCTAssertEqual(try session.entriesBlockingExport(), [])
        let file = try await session.exportToPassphrase(passphrase: "correct horse battery staple")
        XCTAssertFalse(file.isEmpty)
    }
}
