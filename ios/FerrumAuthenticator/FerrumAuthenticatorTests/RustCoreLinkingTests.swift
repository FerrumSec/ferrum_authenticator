//
//  RustCoreLinkingTests.swift
//  FerrumAuthenticatorTests
//
//  Guards which build of the Rust core each Xcode configuration links.
//  Every configuration, Release included, used to point at
//  `core/target/<triple>/debug/` — so an App Store build would have
//  shipped the unoptimised core: roughly 21 times slower at the export key
//  derivation, and some 200 MB of it. Release must link
//  `…/release/libferrum_ffi.a` and Debug must stay on `…/debug/`, for the
//  app target and the test target, simulator and device alike.
//
//  This reads `project.pbxproj` from the source tree next to this file, so
//  it runs wherever the tests run on the machine that built them (the
//  Simulator); on a physical device there is no source tree and it skips.
//

import XCTest

final class RustCoreLinkingTests: XCTestCase {

    private struct Configuration {
        let name: String
        let settings: [String: Any]

        /// Every path this configuration hands the linker for the core,
        /// across the plain and the per-SDK variants of both settings.
        var corePaths: [String] {
            settings
                .filter { $0.key.hasPrefix("LIBRARY_SEARCH_PATHS") || $0.key.hasPrefix("OTHER_LDFLAGS") }
                .flatMap { values(of: $0.key) }
                .filter { $0.contains("core/target/") }
        }

        /// A setting's values. Xcode writes a list of one as a plain
        /// string whenever it saves the project; both mean the same.
        func values(of key: String) -> [String] {
            (settings[key] as? [String]) ?? (settings[key] as? String).map { [$0] } ?? []
        }
    }

    /// The build configurations that link the core — the app target's and
    /// the test target's, not the project-level ones.
    private func linkingConfigurations(file: StaticString = #filePath) throws -> [Configuration] {
        #if targetEnvironment(simulator)
        let project = URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("FerrumAuthenticator.xcodeproj/project.pbxproj")
        guard FileManager.default.isReadableFile(atPath: project.path) else {
            throw XCTSkip("the source tree is not readable from here (\(project.path))")
        }
        let plist = try PropertyListSerialization.propertyList(from: Data(contentsOf: project), format: nil)
        let objects = try XCTUnwrap((plist as? [String: Any])?["objects"] as? [String: Any])
        return objects.values.compactMap { object -> Configuration? in
            guard let object = object as? [String: Any],
                  object["isa"] as? String == "XCBuildConfiguration",
                  let name = object["name"] as? String,
                  let settings = object["buildSettings"] as? [String: Any] else { return nil }
            let configuration = Configuration(name: name, settings: settings)
            return configuration.corePaths.isEmpty ? nil : configuration
        }
        #else
        throw XCTSkip("needs the source tree; run on the Simulator")
        #endif
    }

    func testBothTargetsLinkTheCoreInBothConfigurations() throws {
        let configurations = try linkingConfigurations()

        XCTAssertEqual(configurations.filter { $0.name == "Debug" }.count, 2, "app target and test target")
        XCTAssertEqual(configurations.filter { $0.name == "Release" }.count, 2, "app target and test target")
    }

    func testReleaseConfigurationsLinkTheReleaseCoreOnly() throws {
        for configuration in try linkingConfigurations() where configuration.name == "Release" {
            for path in configuration.corePaths {
                XCTAssertTrue(path.contains("/release"), "Release must link the release core, found \(path)")
                XCTAssertFalse(path.contains("/debug"), "Release must never link the debug core, found \(path)")
            }
        }
    }

    func testDebugConfigurationsStayOnTheDebugCore() throws {
        for configuration in try linkingConfigurations() where configuration.name == "Debug" {
            for path in configuration.corePaths {
                XCTAssertTrue(path.contains("/debug"), "Debug links the debug core, found \(path)")
                XCTAssertFalse(path.contains("/release"), "found \(path)")
            }
        }
    }

    func testEveryConfigurationLinksTheStaticArchiveForBothSimulatorAndDevice() throws {
        // The archive is named in full per SDK (never `-lferrum_ffi`, which
        // lets the linker pick the `.dylib` built next to it and breaks
        // launch on a real device).
        for configuration in try linkingConfigurations() {
            let profile = configuration.name == "Release" ? "release" : "debug"
            XCTAssertEqual(
                configuration.values(of: "OTHER_LDFLAGS[sdk=iphonesimulator*]"),
                ["$(PROJECT_DIR)/../../core/target/x86_64-apple-ios/\(profile)/libferrum_ffi.a"],
                "\(configuration.name)"
            )
            XCTAssertEqual(
                configuration.values(of: "OTHER_LDFLAGS[sdk=iphoneos*]"),
                ["$(PROJECT_DIR)/../../core/target/aarch64-apple-ios/\(profile)/libferrum_ffi.a"],
                "\(configuration.name)"
            )
        }
    }
}
