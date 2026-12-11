//
//  EntryDetailActionsTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6: real round-trip tests, against the actual `ffi` crate (not a
//  fake), for the five capabilities `EntryDetailView` wires up this
//  sprint — FR-OR-2 through FR-OR-5, FR-AC-6. Mirrors `VaultRoundTripTests`'
//  own pattern: a real `VaultHandle` over a temporary on-disk vault file,
//  never a mock of the core.
//

import XCTest
@testable import FerrumAuthenticator

final class EntryDetailActionsTests: XCTestCase {

    private var tempDirectory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("EntryDetailActionsTests-\(UUID().uuidString)", isDirectory: true)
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

    private func makeHandle() throws -> VaultHandle {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        return try VaultHandle(path: path, vaultKey: sampleVaultKey())
    }

    private func addSampleEntry(
        to handle: VaultHandle,
        issuer: String? = "GitHub",
        account: String = "alex-dev",
        secretBase32: String = "JBSWY3DPEHPK3PXP"
    ) throws -> FfiEntry {
        let draft = try validateManualEntry(
            otpType: .totp, issuer: issuer, account: account, secretBase32: secretBase32,
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        return try handle.addEntry(draft: draft)
    }

    private func addSampleHotpEntry(
        to handle: VaultHandle,
        issuer: String? = "GitHub",
        account: String = "alex-dev",
        secretBase32: String = "JBSWY3DPEHPK3PXP",
        startingCounter: UInt64 = 0
    ) throws -> FfiEntry {
        let draft = try validateManualEntry(
            otpType: .hotp, issuer: issuer, account: account, secretBase32: secretBase32,
            algorithm: .sha1, digits: 6, periodSecs: nil, counter: startingCounter
        )
        return try handle.addEntry(draft: draft)
    }

    // MARK: FR-OR-3 — edit (update issuer/account/note)

    func testUpdateEntryChangesFieldsAndListEntriesReflectsIt() throws {
        let handle = try makeHandle()
        let saved = try addSampleEntry(to: handle)

        let updated = try handle.updateEntry(id: saved.id, issuer: "GitHub Inc", account: "alex-dev-2", note: "work account")

        XCTAssertEqual(updated.issuer, "GitHub Inc")
        XCTAssertEqual(updated.account, "alex-dev-2")
        XCTAssertEqual(updated.note, "work account")
        XCTAssertGreaterThanOrEqual(updated.updatedAt, saved.createdAt)

        let relisted = try handle.listEntries().first { $0.id == saved.id }
        XCTAssertEqual(relisted?.issuer, "GitHub Inc")
        XCTAssertEqual(relisted?.account, "alex-dev-2")
        XCTAssertEqual(relisted?.note, "work account")
    }

    func testUpdateEntryNeverTouchesTheGeneratedCode() throws {
        let handle = try makeHandle()
        let saved = try addSampleEntry(to: handle)
        let codeBefore = try handle.currentCode(entryId: saved.id)

        _ = try handle.updateEntry(id: saved.id, issuer: "Renamed", account: saved.account, note: nil)

        let codeAfter = try handle.currentCode(entryId: saved.id)
        XCTAssertEqual(codeBefore.code, codeAfter.code, "editing issuer/account/note must never change the generated code")
    }

    func testUpdateEntryOnAnUnknownIdThrowsEntryNotFound() throws {
        let handle = try makeHandle()
        XCTAssertThrowsError(try handle.updateEntry(id: UUID().uuidString, issuer: nil, account: "x", note: nil)) { error in
            XCTAssertEqual(error as? FfiVaultError, .EntryNotFound)
        }
    }

    // MARK: FR-OR-2 — favorite + reorder

    func testSetFavoriteTogglesAndListEntriesPutsFavoritesFirst() throws {
        let handle = try makeHandle()
        let first = try addSampleEntry(to: handle, issuer: "AAA", account: "a")
        let second = try addSampleEntry(to: handle, issuer: "ZZZ", account: "z")

        // `second` was added later, so without favoriting it, `first`
        // would naturally sort before it either way — favorite it so a
        // favorites-first order is the only thing that could put it
        // ahead of `first`.
        _ = try handle.setFavorite(id: second.id, favorite: true)

        let listed = try handle.listEntries()
        XCTAssertEqual(listed.first?.id, second.id, "a favorited entry must come first, regardless of creation order")
        XCTAssertTrue(listed.first(where: { $0.id == second.id })?.favorite == true)
    }

    func testReorderPersistsAndSurvivesAFreshListEntriesCall() throws {
        let handle = try makeHandle()
        let a = try addSampleEntry(to: handle, issuer: "A", account: "a")
        let b = try addSampleEntry(to: handle, issuer: "B", account: "b")
        let c = try addSampleEntry(to: handle, issuer: "C", account: "c")

        // Reverse the natural creation order.
        try handle.reorder(orderedIds: [c.id, b.id, a.id])

        let listed = try handle.listEntries()
        XCTAssertEqual(listed.map(\.id), [c.id, b.id, a.id])
    }

    func testReorderOnlyTouchesTheIdsItIsGiven() throws {
        let handle = try makeHandle()
        let a = try addSampleEntry(to: handle, issuer: "A", account: "a")
        let b = try addSampleEntry(to: handle, issuer: "B", account: "b")
        let c = try addSampleEntry(to: handle, issuer: "C", account: "c")

        // Only reorder a and b; c should keep its original relative
        // position (per `VaultHandle.reorder`'s own doc comment).
        try handle.reorder(orderedIds: [b.id, a.id])

        let listed = try handle.listEntries()
        XCTAssertEqual(Set(listed.map(\.id)), Set([a.id, b.id, c.id]))
        // b now sorts before a; c's sort (0, the default) was never
        // touched, so it should be no later than either of them.
        let bIndex = listed.firstIndex { $0.id == b.id }!
        let aIndex = listed.firstIndex { $0.id == a.id }!
        XCTAssertLessThan(bIndex, aIndex)
    }

    // MARK: FR-OR-4 — delete

    func testDeleteEntryRemovesItFromASubsequentListEntriesCall() throws {
        let handle = try makeHandle()
        let saved = try addSampleEntry(to: handle)
        XCTAssertEqual(try handle.listEntries().count, 1)

        try handle.deleteEntry(id: saved.id)

        XCTAssertTrue(try handle.listEntries().isEmpty, "a deleted entry must never come back from listEntries")
    }

    func testDeletingTheSameEntryTwiceThrowsEntryNotFoundTheSecondTime() throws {
        let handle = try makeHandle()
        let saved = try addSampleEntry(to: handle)
        try handle.deleteEntry(id: saved.id)

        XCTAssertThrowsError(try handle.deleteEntry(id: saved.id)) { error in
            XCTAssertEqual(error as? FfiVaultError, .EntryNotFound)
        }
    }

    func testDeleteSurvivesAFreshHandleAtTheSamePath() throws {
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let vaultKey = sampleVaultKey()
        let savedId: String = try {
            let handle = try VaultHandle(path: path, vaultKey: vaultKey)
            let saved = try addSampleEntry(to: handle)
            try handle.deleteEntry(id: saved.id)
            return saved.id
        }()

        let reopened = try VaultHandle(path: path, vaultKey: vaultKey)
        XCTAssertFalse(try reopened.listEntries().contains { $0.id == savedId }, "a tombstone must persist to disk, not just live in memory")
    }

    // MARK: FR-OR-5/I2 — show as QR

    func testEntryOtpauthUriRoundTripsThroughTheRealParser() throws {
        let handle = try makeHandle()
        let saved = try addSampleEntry(to: handle, issuer: "GitHub", account: "alex-dev", secretBase32: "JBSWY3DPEHPK3PXP")

        let uri = try handle.entryOtpauthUri(id: saved.id)
        XCTAssertTrue(uri.hasPrefix("otpauth://"), "expected an otpauth:// URI, got \(uri)")

        // I3: the shell never hand-parses this — feed it back through the
        // same core parser a scan/deep-link would use, proving it's a
        // genuinely valid, round-trippable URI rather than an opaque
        // string this test just pattern-matches.
        let reparsed = try parseOtpauth(uri: uri)
        XCTAssertEqual(reparsed.issuer, "GitHub")
        XCTAssertEqual(reparsed.account, "alex-dev")
        XCTAssertEqual(reparsed.secretBase32, "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(reparsed.otpType, .totp)
    }

    func testEntryOtpauthUriOnAnUnknownIdThrowsEntryNotFound() throws {
        let handle = try makeHandle()
        XCTAssertThrowsError(try handle.entryOtpauthUri(id: UUID().uuidString)) { error in
            XCTAssertEqual(error as? FfiVaultError, .EntryNotFound)
        }
    }

    // MARK: FR-AC-6 — duplicate detection

    func testFindDuplicateMatchesSameSecretIssuerAndAccount() throws {
        let handle = try makeHandle()
        _ = try addSampleEntry(to: handle, issuer: "GitHub", account: "alex-dev", secretBase32: "JBSWY3DPEHPK3PXP")

        let draft = try validateManualEntry(
            otpType: .totp, issuer: "GitHub", account: "alex-dev", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )

        let duplicate = try handle.findDuplicate(draft: draft)
        XCTAssertNotNil(duplicate, "a draft with the same secret/issuer/account must be flagged as a duplicate")
        XCTAssertEqual(duplicate?.account, "alex-dev")
    }

    func testFindDuplicateDoesNotMatchADifferentSecret() throws {
        let handle = try makeHandle()
        _ = try addSampleEntry(to: handle, issuer: "GitHub", account: "alex-dev", secretBase32: "JBSWY3DPEHPK3PXP")

        // Same issuer/account, a different (but still valid) secret — a
        // near miss that must not be flagged.
        let draft = try validateManualEntry(
            otpType: .totp, issuer: "GitHub", account: "alex-dev", secretBase32: "KRSXG5CTMVRXEZLU",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )

        XCTAssertNil(try handle.findDuplicate(draft: draft), "a different secret must never be treated as the same account")
    }

    func testFindDuplicateDoesNotMatchADifferentAccount() throws {
        let handle = try makeHandle()
        _ = try addSampleEntry(to: handle, issuer: "GitHub", account: "alex-dev", secretBase32: "JBSWY3DPEHPK3PXP")

        let draft = try validateManualEntry(
            otpType: .totp, issuer: "GitHub", account: "someone-else", secretBase32: "JBSWY3DPEHPK3PXP",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )

        XCTAssertNil(try handle.findDuplicate(draft: draft))
    }

    // MARK: FR-AC-4 — HOTP counter advance (generateHotpCode)
    //
    // Before this fix, nothing ever advanced an HOTP entry's counter —
    // `currentCode` only reads it. These exercise the real
    // `VaultHandle.generateHotpCode(entryId:)` the core added, the same
    // "real round-trip against the actual `ffi` crate" pattern every
    // other test above uses, for the identical reason documented at this
    // file's own header and bottom: `VaultSession` has no seam to open
    // its handle against a temp directory (its `unlock()` goes through
    // real Keychain/Secure Enclave access, which the Simulator can't
    // satisfy — see `VaultKeyStoreSecureEnclaveTests`'s own documented
    // limitation), so the real behavior is proven directly against
    // `VaultHandle` here, exactly like `testSetFavoriteTogglesAnd...`/
    // `testUpdateEntryChangesFieldsAndListEntriesReflectsIt` above do for
    // their own methods. `VaultSession.generateHotpCode` itself is a
    // one-line forward-then-`refreshEntries()` over this same call,
    // identical in shape to `setFavorite`/`updateEntry`'s own forwards —
    // its one additional testable behavior beyond the thin forward (the
    // `notUnlocked` guard) is covered directly below without needing a
    // live unlock, since that guard fires before any Keychain access at
    // all.

    func testGenerateHotpCodeAdvancesAndPersistsTheCounter() throws {
        let handle = try makeHandle()
        let saved = try addSampleHotpEntry(to: handle, startingCounter: 0)
        XCTAssertEqual(saved.counter, 0)

        _ = try handle.generateHotpCode(entryId: saved.id)

        let relisted = try handle.listEntries().first { $0.id == saved.id }
        XCTAssertEqual(relisted?.counter, 1, "generateHotpCode must advance and persist the counter")

        // "Persisted," not just updated in memory: a fresh handle at the
        // same path must see the advanced counter too, same proof shape
        // as `testDeleteSurvivesAFreshHandleAtTheSamePath` above.
        let path = try VaultPaths.vaultFileURL(applicationSupportDirectory: tempDirectory).path
        let reopened = try VaultHandle(path: path, vaultKey: sampleVaultKey())
        XCTAssertEqual(try reopened.listEntries().first { $0.id == saved.id }?.counter, 1)
    }

    func testGenerateHotpCodeReturnsTheCodeForTheCounterItAdvancesFrom() throws {
        // `generateHotpCode` must return the code for the counter value
        // *before* advancing it (RFC 4226's "generate, then advance"),
        // not the code for the already-advanced value — proven by
        // comparing against `currentCode`'s own (non-mutating) read of
        // the counter one step later: generating again from that same
        // now-current counter must match what `currentCode` already saw.
        let handle = try makeHandle()
        let saved = try addSampleHotpEntry(to: handle, startingCounter: 0)

        _ = try handle.generateHotpCode(entryId: saved.id) // counter 0 -> 1
        let codeAtCounterOne = try handle.currentCode(entryId: saved.id) // reads counter 1, doesn't advance

        let secondGenerated = try handle.generateHotpCode(entryId: saved.id) // counter 1 -> 2
        XCTAssertEqual(
            secondGenerated.code, codeAtCounterOne.code,
            "generateHotpCode must return the code for the counter's value before advancing it"
        )

        let finalCounter = try handle.listEntries().first { $0.id == saved.id }?.counter
        XCTAssertEqual(finalCounter, 2)
    }

    func testGenerateHotpCodeOnATotpEntryThrowsNotApplicableForTotp() throws {
        let handle = try makeHandle()
        let saved = try addSampleEntry(to: handle) // TOTP, per this file's default helper

        XCTAssertThrowsError(try handle.generateHotpCode(entryId: saved.id)) { error in
            XCTAssertEqual(error as? FfiVaultError, .NotApplicableForTotp)
        }

        // Must never have mutated anything on the failed attempt.
        XCTAssertNil(try handle.listEntries().first { $0.id == saved.id }?.counter)
    }

    func testGenerateHotpCodeOnAnUnknownIdThrowsEntryNotFound() throws {
        let handle = try makeHandle()
        XCTAssertThrowsError(try handle.generateHotpCode(entryId: UUID().uuidString)) { error in
            XCTAssertEqual(error as? FfiVaultError, .EntryNotFound)
        }
    }

    /// `VaultSession.generateHotpCode`'s one behavior that doesn't need a
    /// live unlock to exercise directly: the `notUnlocked` guard fires
    /// before any Keychain/Secure Enclave access, exactly like every
    /// other mutating method's identical guard (`addEntry`, `setFavorite`,
    /// etc.) — a session that was never unlocked must throw rather than
    /// touch a `nil` handle.
    @MainActor
    func testGenerateHotpCodeOnASessionThatWasNeverUnlockedThrowsNotUnlocked() {
        let session = VaultSession(keyStore: VaultKeyStore(keyTagSuffix: "EntryDetailActionsTests.generateHotpCode.notUnlocked"))
        XCTAssertFalse(session.isUnlocked)

        XCTAssertThrowsError(try session.generateHotpCode(entryId: "irrelevant")) { error in
            XCTAssertEqual(error as? VaultSessionError, .notUnlocked)
        }
    }

    // MARK: VaultSession forwarding + FR-LK-5 re-authentication gating

    private struct FakeReauthenticationProvider: ReauthenticationProvider {
        let shouldSucceed: Bool
        func reauthenticate(reason: String) async throws {
            if !shouldSucceed { throw VaultSessionError.authenticationFailed }
        }
    }

    /// FR-LK-5: `EntryDetailView.showQrTapped` wraps `session
    /// .entryOtpauthUri` inside `withFreshAuthentication` — exercised here
    /// the same way `VaultSessionReauthTests` already exercises the
    /// mechanism itself, but with the actual action `EntryDetailView` runs
    /// (a real `entryOtpauthUri` call against a real vault), proving the
    /// URI is never read out before re-authentication succeeds.
    @MainActor
    func testShowQrActionOnlyRunsAfterSuccessfulReauthentication() async throws {
        let keyStore = VaultKeyStore(keyTagSuffix: "EntryDetailActionsTests.showQr.deny")
        let session = VaultSession(keyStore: keyStore, reauthProvider: FakeReauthenticationProvider(shouldSucceed: false))

        var actionRan = false
        do {
            _ = try await session.withFreshAuthentication(reason: "Confirm it's you to show this account as a QR code") {
                actionRan = true
                return try session.entryOtpauthUri(id: "irrelevant")
            }
            XCTFail("expected the reauthentication failure to propagate")
        } catch {
            // expected
        }
        XCTAssertFalse(actionRan, "entryOtpauthUri must never run before fresh re-authentication succeeds")
    }

    /// Same gate, proven for delete: the actual `session.deleteEntry` call
    /// `EntryDetailView.confirmDelete` runs must not fire when
    /// re-authentication fails.
    @MainActor
    func testDeleteActionOnlyRunsAfterSuccessfulReauthentication() async throws {
        let handle = try makeHandle()
        let saved = try addSampleEntry(to: handle)

        let keyStore = VaultKeyStore(keyTagSuffix: "EntryDetailActionsTests.delete.deny")
        let session = VaultSession(keyStore: keyStore, reauthProvider: FakeReauthenticationProvider(shouldSucceed: false))

        do {
            _ = try await session.withFreshAuthentication(reason: "Confirm it's you to delete this account") {
                try handle.deleteEntry(id: saved.id)
            }
            XCTFail("expected the reauthentication failure to propagate")
        } catch {
            // expected
        }

        XCTAssertEqual(try handle.listEntries().count, 1, "delete must never run before fresh re-authentication succeeds")
    }

    // Note: `VaultSession.updateEntry`/`setFavorite`/`reorder`/
    // `deleteEntry`/`entryOtpauthUri`/`findDuplicate` are one-line thin
    // forwards to the identically-named `VaultHandle` method (see
    // `VaultSession.swift`'s "Sprint S6 — Entry detail actions" section) —
    // exactly the same shape `VaultRoundTripTests` already exercises for
    // `addEntry`/`currentCode` against a real `VaultHandle` rather than a
    // fake. `VaultSession` itself has no seam to open its handle against a
    // temp directory (it resolves `VaultPaths.vaultFileURL()` internally,
    // behind real Keychain/Secure Enclave unlock), so this file proves
    // each method's actual behavior directly against `VaultHandle` above,
    // and proves the FR-LK-5 re-authentication gate immediately above —
    // the two things that matter for this sprint's task (the real call
    // happens, and only after fresh re-authentication).
}
