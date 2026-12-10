//
//  BuildInfoTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S7, FR-ST-2: `BuildInfo.versionString` combines three separate
//  bundle-read inputs (marketing version, build number, embedded git
//  hash) with fallbacks for each being absent — more than the one-line
//  bundle read this task's testing rule exempts, so it's tested directly
//  against plain strings rather than a real `Bundle`.
//

import XCTest
@testable import FerrumAuthenticator

final class BuildInfoTests: XCTestCase {

    func testCombinesVersionBuildAndHashInTheArtboardsOrder() {
        XCTAssertEqual(
            BuildInfo.versionString(shortVersion: "1.0", build: "3", gitHash: "a1b2c3d"),
            "1.0 (3) \u{00b7} a1b2c3d"
        )
    }

    func testOmitsTheBuildNumberParenthesesWhenThereIsNoBuildNumber() {
        XCTAssertEqual(
            BuildInfo.versionString(shortVersion: "1.0", build: nil, gitHash: "a1b2c3d"),
            "1.0 \u{00b7} a1b2c3d"
        )
        XCTAssertEqual(
            BuildInfo.versionString(shortVersion: "1.0", build: "", gitHash: "a1b2c3d"),
            "1.0 \u{00b7} a1b2c3d"
        )
    }

    func testFallsBackToOneDotOhWhenThereIsNoMarketingVersion() {
        XCTAssertEqual(
            BuildInfo.versionString(shortVersion: nil, build: "3", gitHash: "a1b2c3d"),
            "1.0 (3) \u{00b7} a1b2c3d"
        )
    }

    func testFallsBackToUnknownWhenThereIsNoEmbeddedGitHash() {
        // Never fabricates a hash that looks real — this is this test's
        // whole point, per the task's own "don't fake a hash" instruction.
        XCTAssertEqual(
            BuildInfo.versionString(shortVersion: "1.0", build: "3", gitHash: nil),
            "1.0 (3) \u{00b7} unknown"
        )
        XCTAssertEqual(
            BuildInfo.versionString(shortVersion: "1.0", build: "3", gitHash: ""),
            "1.0 (3) \u{00b7} unknown"
        )
    }
}
