//
//  InfoPlistTests.swift
//  FerrumAuthenticatorTests
//
//  What the *built* host app's Info.plist declares, read out of the app
//  bundle the way `PrivacyManifestTests` reads the privacy manifest — so
//  these fail if a key is lost on the way through the build, not only if
//  the source file is edited. Owner's decisions:
//
//  - the app does not declare itself exempt from export compliance
//    (`ITSAppUsesNonExemptEncryption` is absent), so App Store Connect
//    asks for each build (2026-12-26);
//  - iPhone only for 1.0 (2026-12-11: `UIDeviceFamily` is `[1]`, and no iPad
//    orientations are declared). One iPad key can remain and is not ours:
//    `CFBundleIcons~ipad`, which the asset-catalog compiler writes for the
//    app icon (seen in the Simulator build with Xcode 26.6) — an
//    iPhone-only app can still be run on an iPad, scaled, and needs an
//    icon there.
//

import XCTest
@testable import FerrumAuthenticator

final class InfoPlistTests: XCTestCase {

    private func info() throws -> [String: Any] {
        try XCTUnwrap(Bundle(for: VaultKeyStore.self).infoDictionary, "the host app's Info.plist")
    }

    func testTheAppDoesNotDeclareItsEncryptionExempt() throws {
        XCTAssertNil(try info()["ITSAppUsesNonExemptEncryption"])
    }

    func testTheBuiltAppIsForIPhoneOnly() throws {
        let info = try info()

        XCTAssertEqual((info["UIDeviceFamily"] as? [NSNumber])?.map(\.intValue), [1])
        XCTAssertNil(info["UISupportedInterfaceOrientations~ipad"])
        let iPadKeys = Set(info.keys.filter { $0.lowercased().contains("ipad") })
        XCTAssertTrue(
            iPadKeys.isSubset(of: ["CFBundleIcons~ipad"]),
            "nothing for iPad beyond the icon the build adds itself, found \(iPadKeys.sorted())"
        )
        XCTAssertEqual(info["LSRequiresIPhoneOS"] as? Bool, true)
    }
}
