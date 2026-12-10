//
//  DeepLinkCoordinatorTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6, FR-AC-7: proves a tapped `otpauth://` link resolves to the
//  same `FfiEntryDraft` a QR scan would produce (same `parseOtpauth` call,
//  same core), that a non-`otpauth` scheme is ignored outright (never
//  handed to the parser as if it might be one), and that a malformed
//  `otpauth://` link surfaces the same specific message
//  `AddAccountErrorMessage` already gives the scan path — "routes through
//  the existing scan/confirm flow, not a parallel one," the task's own
//  wording, read literally as "the exact same error mapping too."
//

import XCTest
@testable import FerrumAuthenticator

@MainActor
final class DeepLinkCoordinatorTests: XCTestCase {

    func testValidOtpauthLinkProducesTheSameDraftAParseOtpauthCallWould() throws {
        let coordinator = DeepLinkCoordinator()
        let url = URL(string: "otpauth://totp/GitHub:alex-dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")!

        coordinator.handle(url: url)

        let expectedDraft = try parseOtpauth(uri: url.absoluteString)
        XCTAssertEqual(coordinator.pendingDraft, expectedDraft)
        XCTAssertNil(coordinator.pendingErrorMessage)
    }

    func testNonOtpauthSchemeIsIgnoredEntirely() {
        let coordinator = DeepLinkCoordinator()
        coordinator.handle(url: URL(string: "https://example.com/otpauth://totp/evil")!)

        XCTAssertNil(coordinator.pendingDraft)
        XCTAssertNil(coordinator.pendingErrorMessage)
    }

    func testSchemeMatchingIsCaseInsensitive() throws {
        let coordinator = DeepLinkCoordinator()
        let url = URL(string: "OTPAUTH://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP")!

        coordinator.handle(url: url)

        XCTAssertNotNil(coordinator.pendingDraft)
    }

    func testMalformedOtpauthLinkSurfacesTheSameMessageTheScanPathWouldShow() {
        let coordinator = DeepLinkCoordinator()
        // Missing a secret entirely - `FfiParseError.MissingSecret`, same
        // as a QR code lacking one would throw via `AddAccountView`.
        let url = URL(string: "otpauth://totp/GitHub:alex")!

        coordinator.handle(url: url)

        XCTAssertNil(coordinator.pendingDraft)
        XCTAssertEqual(
            coordinator.pendingErrorMessage,
            AddAccountErrorMessage.message(for: .MissingSecret)
        )
    }

    func testConsumingClearsThePendingDraftSoTheSameLinkIsNeverDeliveredTwice() throws {
        let coordinator = DeepLinkCoordinator()
        coordinator.handle(url: URL(string: "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP")!)
        XCTAssertNotNil(coordinator.pendingDraft)

        coordinator.consumePendingDraft()

        XCTAssertNil(coordinator.pendingDraft)
    }

    func testConsumingClearsThePendingErrorMessage() {
        let coordinator = DeepLinkCoordinator()
        coordinator.handle(url: URL(string: "otpauth://totp/GitHub:alex")!)
        XCTAssertNotNil(coordinator.pendingErrorMessage)

        coordinator.consumePendingErrorMessage()

        XCTAssertNil(coordinator.pendingErrorMessage)
    }
}
