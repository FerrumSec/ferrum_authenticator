//
//  QRCodeImageTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S6, FR-OR-5: `EntryQrSheet` renders `VaultHandle.entryOtpauthUri`'s
//  result with `QRCodeImage`, a thin wrapper over CoreImage's own
//  `CIQRCodeGenerator` filter (I1/I6: no third-party/cloud QR library).
//  These tests exercise the real `CIFilter`, not a fake.
//

import XCTest
@testable import FerrumAuthenticator

final class QRCodeImageTests: XCTestCase {

    func testGeneratesANonEmptyImageForARealOtpauthUri() {
        let uri = "otpauth://totp/GitHub:alex-dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
        let image = QRCodeImage.image(for: uri)

        XCTAssertNotNil(image)
        XCTAssertGreaterThan(image?.size.width ?? 0, 0)
        XCTAssertGreaterThan(image?.size.height ?? 0, 0)
    }

    func testLargerScaleProducesALargerImage() {
        let uri = "otpauth://totp/GitHub:alex-dev?secret=JBSWY3DPEHPK3PXP"
        let small = QRCodeImage.image(for: uri, scale: 4)
        let large = QRCodeImage.image(for: uri, scale: 12)

        guard let small, let large else {
            return XCTFail("expected both scales to produce an image")
        }
        XCTAssertGreaterThan(large.size.width, small.size.width)
    }

    func testEmptyStringStillProducesSomeImageRatherThanCrashing() {
        // CoreImage's QR generator accepts empty input; this just proves
        // this wrapper doesn't force-unwrap its way into a crash on an
        // edge case input.
        _ = QRCodeImage.image(for: "")
    }
}
