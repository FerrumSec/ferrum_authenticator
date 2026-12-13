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
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
        let url = URL(string: "otpauth://totp/GitHub:alex-dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")!

        coordinator.handle(url: url)

        let expectedDraft = try parseOtpauth(uri: url.absoluteString)
        XCTAssertEqual(coordinator.pendingDraft, expectedDraft)
        XCTAssertNil(coordinator.pendingErrorMessage)
    }

    func testNonOtpauthSchemeIsIgnoredEntirely() {
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
        coordinator.handle(url: URL(string: "https://example.com/otpauth://totp/evil")!)

        XCTAssertNil(coordinator.pendingDraft)
        XCTAssertNil(coordinator.pendingErrorMessage)
    }

    func testSchemeMatchingIsCaseInsensitive() throws {
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
        let url = URL(string: "OTPAUTH://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP")!

        coordinator.handle(url: url)

        XCTAssertNotNil(coordinator.pendingDraft)
    }

    func testMalformedOtpauthLinkSurfacesTheSameMessageTheScanPathWouldShow() {
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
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

    func testALinkWhoseNameIsTooLongSaysSoAndIsNotCalledInvalid() throws {
        // The real core refuses it (`FORMAT.md` §3a); the link itself is a
        // perfectly valid one, and the message must not say otherwise.
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
        let account = String(repeating: "a", count: 256)
        let issuer = String(repeating: "i", count: 256)

        coordinator.handle(url: try XCTUnwrap(URL(string: "otpauth://totp/\(account)?secret=JBSWY3DPEHPK3PXP")))
        XCTAssertNil(coordinator.pendingDraft)
        XCTAssertEqual(
            coordinator.pendingErrorMessage,
            "This code's account name is too long for Ferrum (255 characters at most)."
        )

        coordinator.handle(url: try XCTUnwrap(URL(string: "otpauth://totp/alex?secret=JBSWY3DPEHPK3PXP&issuer=\(issuer)")))
        XCTAssertNil(coordinator.pendingDraft)
        XCTAssertEqual(
            coordinator.pendingErrorMessage,
            "This code's issuer name is too long for Ferrum (255 characters at most)."
        )
        // Nothing of the link is in what is shown.
        XCTAssertEqual(coordinator.pendingErrorMessage?.contains("iii"), false)

        // One character fewer and it is an account waiting to be confirmed.
        let atTheLimit = String(repeating: "a", count: 255)
        coordinator.handle(url: try XCTUnwrap(URL(string: "otpauth://totp/\(atTheLimit)?secret=JBSWY3DPEHPK3PXP")))
        XCTAssertNil(coordinator.pendingErrorMessage)
        XCTAssertEqual(coordinator.pendingDraft?.account, atTheLimit)
    }

    func testConsumingClearsThePendingDraftSoTheSameLinkIsNeverDeliveredTwice() throws {
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
        coordinator.handle(url: URL(string: "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP")!)
        XCTAssertNotNil(coordinator.pendingDraft)

        _ = coordinator.takePendingDraft()

        XCTAssertNil(coordinator.pendingDraft)
    }

    func testConsumingClearsThePendingErrorMessage() {
        let coordinator = DeepLinkCoordinator(activity: ImportActivity())
        coordinator.handle(url: URL(string: "otpauth://totp/GitHub:alex")!)
        XCTAssertNotNil(coordinator.pendingErrorMessage)

        _ = coordinator.takePendingErrorMessage()

        XCTAssertNil(coordinator.pendingErrorMessage)
    }
}
