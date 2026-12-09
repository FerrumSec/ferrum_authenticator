//
//  FerrumAuthenticatorTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S0: a real test that calls the UniFFI binding `ferrumVersion()`
//  directly (not just "the app built") and asserts on what it returns, per
//  the project-wide "tests from the start" bar.
//

import XCTest
@testable import FerrumAuthenticator

final class FerrumAuthenticatorTests: XCTestCase {

    func testFerrumVersionIsNonEmptyAndLooksLikeSemver() {
        let version = ferrumVersion()

        XCTAssertFalse(version.isEmpty, "ferrumVersion() must not return an empty string")
        XCTAssertTrue(
            version.contains("."),
            "ferrumVersion() should look like a semver string (e.g. 0.1.0), got: \(version)"
        )
    }

    func testFerrumVersionMatchesCoreCrateVersion() {
        // Mirrors core/ffi/src/lib.rs's own `ferrum_version_matches_cargo_pkg_version`
        // unit test. If core/Cargo.toml's workspace version bumps, this constant
        // (and the simulator-architecture static lib it's linked against) needs
        // updating too — a deliberate tripwire so the shell and the core don't
        // silently drift, not a magic number to "fix" by loosening the assertion.
        XCTAssertEqual(ferrumVersion(), "0.1.0")
    }
}
