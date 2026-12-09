//
//  AppSettingsTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S4, FR-ST-1: default values match the PRD/`s9` artboard, and
//  every setting round-trips through `UserDefaults` (an isolated suite per
//  test, never the app's real one).
//

import SwiftUI
import XCTest
@testable import FerrumAuthenticator

@MainActor
final class AppSettingsTests: XCTestCase {
    private var suiteName: String!
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suiteName = "AppSettingsTests.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        super.tearDown()
    }

    func testDefaultsMatchThePRDAndTheArtboard() {
        let settings = AppSettings(defaults: defaults)

        XCTAssertEqual(settings.autoLockTiming, .immediately, "FR-LK-2's stated default")
        XCTAssertFalse(settings.hideCodesUntilTapped, "s9 draws this toggle in its off position")
        XCTAssertEqual(settings.clipboardExpiry, .seconds60, "S3's prior hardcoded value stays the default")
        XCTAssertEqual(settings.appearance, .system)
    }

    func testEachSettingPersistsAcrossInstancesIndependently() {
        let first = AppSettings(defaults: defaults)
        first.autoLockTiming = .fiveMinutes
        first.hideCodesUntilTapped = true
        first.clipboardExpiry = .seconds120
        first.appearance = .dark

        let second = AppSettings(defaults: defaults)

        XCTAssertEqual(second.autoLockTiming, .fiveMinutes)
        XCTAssertTrue(second.hideCodesUntilTapped)
        XCTAssertEqual(second.clipboardExpiry, .seconds120)
        XCTAssertEqual(second.appearance, .dark)
    }

    func testAutoLockTimingDelaysMatchTheirStatedChoices() {
        XCTAssertNil(AutoLockTiming.immediately.lockDelay)
        XCTAssertEqual(AutoLockTiming.oneMinute.lockDelay, 60)
        XCTAssertEqual(AutoLockTiming.fiveMinutes.lockDelay, 300)
    }

    func testAppearanceModeMapsToTheRightColorScheme() {
        XCTAssertNil(AppearanceMode.system.colorScheme, "system means 'no override'")
        XCTAssertEqual(AppearanceMode.light.colorScheme, .light)
        XCTAssertEqual(AppearanceMode.dark.colorScheme, .dark)
    }
}
