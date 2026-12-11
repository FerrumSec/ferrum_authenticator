//
//  SupportedPlatformsTests.swift
//  FerrumAuthenticatorTests
//
//  Pins where the app can be installed (owner's decisions, 2026-12-11):
//
//  - iPhone only for 1.0. Nothing was designed or tested for iPad, so both
//    targets build for device family 1 alone, in every configuration.
//  - Not offered on Apple-silicon Macs or on Vision Pro. Without these
//    settings an iPhone app is made available on both by default, and the
//    lock, privacy-cover and capture behaviour there is unreviewed.
//
//  Read from `project.pbxproj` in the source tree next to this file, the
//  same way `RustCoreLinkingTests` does, so it runs wherever the tests run
//  on the machine that built them (the Simulator, or natively on the Mac);
//  on a physical device there is no source tree and it skips. What ends up
//  in the built app's own Info.plist is checked by `InfoPlistTests`.
//

import XCTest

final class SupportedPlatformsTests: XCTestCase {

    private static let appBundleIdentifier = "com.ferrumsec.authenticator"
    private static let testBundleIdentifier = "com.ferrumsec.authenticatorTests"

    private struct Configuration {
        let name: String
        let settings: [String: Any]

        var bundleIdentifier: String? { settings["PRODUCT_BUNDLE_IDENTIFIER"] as? String }
        func string(_ key: String) -> String? { settings[key] as? String }
    }

    private func sourceTreeFile(_ relativePath: String, file: StaticString = #filePath) throws -> URL {
        #if targetEnvironment(simulator) || os(macOS)
        let url = URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent(relativePath)
        guard FileManager.default.isReadableFile(atPath: url.path) else {
            throw XCTSkip("the source tree is not readable from here (\(url.path))")
        }
        return url
        #else
        throw XCTSkip("needs the source tree; run on the Simulator")
        #endif
    }

    /// Every build configuration in the project: the two project-level
    /// ones and two for each target.
    private func allConfigurations() throws -> [Configuration] {
        let project = try sourceTreeFile("FerrumAuthenticator.xcodeproj/project.pbxproj")
        let plist = try PropertyListSerialization.propertyList(from: Data(contentsOf: project), format: nil)
        let objects = try XCTUnwrap((plist as? [String: Any])?["objects"] as? [String: Any])
        return objects.values.compactMap { object -> Configuration? in
            guard let object = object as? [String: Any],
                  object["isa"] as? String == "XCBuildConfiguration",
                  let name = object["name"] as? String,
                  let settings = object["buildSettings"] as? [String: Any] else { return nil }
            return Configuration(name: name, settings: settings)
        }
    }

    private func configurations(of bundleIdentifier: String) throws -> [Configuration] {
        try allConfigurations().filter { $0.bundleIdentifier == bundleIdentifier }
    }

    func testTheAppAndTestTargetsEachHaveADebugAndAReleaseConfiguration() throws {
        for identifier in [Self.appBundleIdentifier, Self.testBundleIdentifier] {
            let names = try configurations(of: identifier).map(\.name).sorted()
            XCTAssertEqual(names, ["Debug", "Release"], identifier)
        }
    }

    func testBothTargetsBuildForIPhoneOnlyInEveryConfiguration() throws {
        for identifier in [Self.appBundleIdentifier, Self.testBundleIdentifier] {
            for configuration in try configurations(of: identifier) {
                XCTAssertEqual(
                    configuration.string("TARGETED_DEVICE_FAMILY"), "1",
                    "\(identifier) \(configuration.name): device family 1 is iPhone; 2 would add iPad"
                )
            }
        }
    }

    func testTheAppIsNotOfferedOnMacOrVisionProInAnyConfiguration() throws {
        let configurations = try configurations(of: Self.appBundleIdentifier)
        XCTAssertEqual(configurations.count, 2)
        for configuration in configurations {
            for setting in [
                "SUPPORTS_MAC_DESIGNED_FOR_IPHONE_IPAD",
                "SUPPORTS_XR_DESIGNED_FOR_IPHONE_IPAD",
                "SUPPORTS_MACCATALYST",
            ] {
                // Set explicitly: left out, the two "designed for iPhone
                // and iPad" settings default to YES.
                XCTAssertEqual(configuration.string(setting), "NO", "\(configuration.name): \(setting)")
            }
        }
    }

    func testNoConfigurationAnywhereBringsIPadMacOrVisionProBack() throws {
        // Including the project-level configurations, which the targets
        // inherit from.
        for configuration in try allConfigurations() {
            if let family = configuration.string("TARGETED_DEVICE_FAMILY") {
                XCTAssertFalse(family.contains("2"), "\(configuration.name): \(family) includes iPad")
            }
            for setting in [
                "SUPPORTS_MAC_DESIGNED_FOR_IPHONE_IPAD",
                "SUPPORTS_XR_DESIGNED_FOR_IPHONE_IPAD",
                "SUPPORTS_MACCATALYST",
            ] {
                XCTAssertNotEqual(configuration.string(setting), "YES", "\(configuration.name): \(setting)")
            }
        }
    }

    func testTheSourceInfoPlistCarriesNothingForIPad() throws {
        let url = try sourceTreeFile("FerrumAuthenticator/Info.plist")
        let plist = try PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil)
        let keys = try XCTUnwrap(plist as? [String: Any]).keys

        XCTAssertEqual(keys.filter { $0.lowercased().contains("ipad") }, [])
    }
}
