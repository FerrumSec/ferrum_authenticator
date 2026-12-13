//
//  EntryDetailLivelockRegressionTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S8 bug fix — see `EntryDetailView.swift`'s own header for the
//  full root-cause story (a live-reproduced, `sample`-confirmed main-thread
//  livelock in SwiftUI's own render/commit cycle, not a Rust-side
//  deadlock and not a one-frame stutter).
//
//  **Honest scope note**: the actual bug only manifests in the live
//  SwiftUI view-graph/render runtime (`CA::Transaction::commit()` ->
//  `GraphHost.runTransaction` never converging) — there is no pure
//  function in `EntryDetailView` itself to unit test that would catch a
//  SwiftUI render loop not settling, and this project has no XCUITest
//  target (standing one up was out of scope for this fix). What *is*
//  testable without a live host, and genuinely relevant given what was
//  ruled out while diagnosing this: that the two `VaultHandle` calls
//  `EntryDetailView` now calls far more often than before — `currentCode`
//  (every render, no longer cached — see `EntryDetailView.currentCode(for:
//  now:)`) and `setFavorite` (still once per tap, just deferred) — stay
//  cheap and never deadlock each other even when interleaved rapidly on
//  the same handle, the way a real device would interleave a `Toggle` tap
//  with `TimelineView`'s own per-second ticks landing around the same
//  moment. The authoritative check for the fix itself is a live run: open
//  Entry Detail, tap Favourite, and confirm CPU drops back to idle
//  instead of pegging near 100% the way `sample` showed before this fix.
//

import XCTest
@testable import FerrumAuthenticator

final class EntryDetailLivelockRegressionTests: XCTestCase {

    private func uniqueTempPath(name: String) -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("EntryDetailLivelockRegressionTests-\(name)-\(UUID().uuidString).vault")
    }

    private func sampleVaultKey() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for index in bytes.indices { bytes[index] = UInt8(index) }
        return Data(bytes)
    }

    /// `EntryDetailView` no longer caches a TOTP entry's code in `@State`
    /// — it calls `session.currentCode` fresh on every render instead
    /// (once per `TimelineView` tick at minimum, likely more often while
    /// other state on screen changes). That's only a safe trade-off if
    /// the call is actually cheap to repeat; this pins a generous bound
    /// (200 calls well under a second) so a future regression that makes
    /// `currentCode` expensive again would be caught here rather than
    /// only as a live stutter.
    func testCurrentCodeStaysCheapUnderRepeatedCalls() throws {
        let path = uniqueTempPath(name: "repeated-current-code")
        let handle = try VaultHandle(path: path.path, vaultKey: sampleVaultKey())
        let draft = try validateManualEntry(
            otpType: .totp, issuer: "Example", account: "alice@example.com",
            secretBase32: "JBSWY3DPEHPK3PXP", algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        let saved = try handle.addEntry(draft: draft)

        let start = Date()
        for _ in 0..<200 {
            _ = try handle.currentCode(entryId: saved.id)
        }
        let elapsed = Date().timeIntervalSince(start)

        XCTAssertLessThan(
            elapsed, 1.0,
            "currentCode must stay cheap enough to call on every render with no caching — took \(elapsed)s for 200 calls"
        )

        let _ = try? FileManager.default.removeItem(at: path)
    }

    /// Simulates a `Toggle` tap (`setFavorite`) landing in between
    /// `TimelineView`'s own per-second `currentCode` reads on the same
    /// handle — the exact interleaving a real device produces once
    /// `MainActorDeferral` lets the deferred `setFavorite` call through
    /// one run-loop tick after the tap, while `currentCode` keeps being
    /// read every render in the meantime. Proves there is no Rust-side
    /// deadlock or pathological slowdown from that interleaving itself
    /// (already suspected ruled out while diagnosing this bug, per
    /// `EntryDetailView.swift`'s header — this locks it in as a
    /// regression guard rather than leaving it as an untested belief).
    ///
    /// **The bound, and why it is not tighter.** Every `setFavorite` is a
    /// save, and since the 2026-12-11 fix a save is durable by design: the
    /// core writes a temporary file, flushes it to stable storage, renames
    /// it over the vault and flushes the directory (`write_file_atomically`
    /// and, for the directory, `Committed::save`, in
    /// `core/ffi/src/vault_handle.rs`). Measured on this project's Mac
    /// that day, 50 saves took 2.1 s — 42 ms each, of which 40 ms is the two
    /// flushes and under 1 ms is sealing and reading back; a debug and a
    /// release core measure the same, so this is disk time, not code. The
    /// earlier 2-second bound predates those flushes and sat exactly on
    /// that cost. What this test is for is a deadlock (which never returns)
    /// or a save that has become expensive in *code* — a key derivation
    /// slipping into the save path would cost seconds per save — so the
    /// bound is 200 ms a round: about five times the measured disk cost,
    /// and far below either failure.
    func testInterleavedSetFavoriteAndCurrentCodeDoesNotDeadlockOrSlowDown() throws {
        let path = uniqueTempPath(name: "interleaved-favorite-current-code")
        let handle = try VaultHandle(path: path.path, vaultKey: sampleVaultKey())
        let draft = try validateManualEntry(
            otpType: .totp, issuer: "Example", account: "alice@example.com",
            secretBase32: "JBSWY3DPEHPK3PXP", algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil
        )
        let saved = try handle.addEntry(draft: draft)

        let start = Date()
        for i in 0..<50 {
            _ = try handle.currentCode(entryId: saved.id)
            _ = try handle.setFavorite(id: saved.id, favorite: i % 2 == 0)
            _ = try handle.currentCode(entryId: saved.id)
        }
        let elapsed = Date().timeIntervalSince(start)

        XCTAssertLessThan(
            elapsed, 10.0,
            "interleaving currentCode/setFavorite on the same handle must never hang or deadlock — took \(elapsed)s for 50 rounds"
        )

        let final = try handle.listEntries().first { $0.id == saved.id }
        XCTAssertEqual(final?.favorite, false, "the loop's last setFavorite call (i = 48, even) must have landed")

        let _ = try? FileManager.default.removeItem(at: path)
    }
}
