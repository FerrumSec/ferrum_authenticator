//
//  PrivacyManifestTests.swift
//  FerrumAuthenticatorTests
//
//  App Store submission requires a privacy manifest in the app bundle.
//  These tests read `PrivacyInfo.xcprivacy` out of the *built* host app —
//  so they fail if the file is dropped from the target's resources, not
//  just if it is edited — and pin what it declares: no tracking, no
//  tracking domains, no collected data (I1/I6: there is no network code to
//  collect anything with), and a reason for each required-reason API the
//  app touches.
//

import XCTest
@testable import FerrumAuthenticator

final class PrivacyManifestTests: XCTestCase {

    private func manifest() throws -> [String: Any] {
        let url = try XCTUnwrap(
            Bundle(for: VaultKeyStore.self).url(forResource: "PrivacyInfo", withExtension: "xcprivacy"),
            "PrivacyInfo.xcprivacy must be in the app bundle (the app target's Resources build phase)"
        )
        let plist = try PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil)
        return try XCTUnwrap(plist as? [String: Any])
    }

    private func accessedAPIReasons() throws -> [String: [String]] {
        let entries = try XCTUnwrap(try manifest()["NSPrivacyAccessedAPITypes"] as? [[String: Any]])
        var reasons: [String: [String]] = [:]
        for entry in entries {
            let type = try XCTUnwrap(entry["NSPrivacyAccessedAPIType"] as? String)
            XCTAssertNil(reasons[type], "\(type) is declared twice")
            reasons[type] = try XCTUnwrap(entry["NSPrivacyAccessedAPITypeReasons"] as? [String])
        }
        return reasons
    }

    func testDeclaresNoTracking() throws {
        let manifest = try manifest()

        XCTAssertEqual(manifest["NSPrivacyTracking"] as? Bool, false)
        XCTAssertEqual((manifest["NSPrivacyTrackingDomains"] as? [Any])?.count, 0)
    }

    func testDeclaresNoCollectedData() throws {
        let collected = try XCTUnwrap(try manifest()["NSPrivacyCollectedDataTypes"] as? [Any])

        XCTAssertTrue(collected.isEmpty)
    }

    func testDeclaresUserDefaultsAccessForTheAppsOwnSettings() throws {
        // `AppSettings`, the onboarding flag, the biometric-enrolment
        // baseline: all in the app's own defaults database.
        XCTAssertEqual(try accessedAPIReasons()["NSPrivacyAccessedAPICategoryUserDefaults"], ["CA92.1"])
    }

    func testDeclaresFileTimestampAccessInsideTheAppContainer() throws {
        // The linked Rust core stats the vault file.
        XCTAssertEqual(try accessedAPIReasons()["NSPrivacyAccessedAPICategoryFileTimestamp"], ["C617.1"])
    }

    func testDeclaresNoOtherRequiredReasonAPI() throws {
        // A new category belongs here only together with the code that
        // needs it — this is the reminder to update both.
        XCTAssertEqual(
            Set(try accessedAPIReasons().keys),
            ["NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPICategoryFileTimestamp"]
        )
    }
}
