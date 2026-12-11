//
//  NoPasscodeKeychainProbeTests.swift
//  FerrumAuthenticatorTests
//
//  Not a test of this app — a question put to a real iPhone, and it never
//  fails. Everywhere else it is skipped.
//
//  The question (security review, 2026-12-11): Ferrum's wrapping key lives
//  in the Secure Enclave behind an access control that needs the device
//  passcode. What does the Keychain say about that key, and about the
//  vault key wrapped under it, while the device passcode is switched off —
//  and what does it say once a passcode is set again? Nobody can tell from
//  reading, and the shell's rule ("with no passcode, conclude nothing")
//  was written so that the answer does not matter for safety. It still
//  matters for what the user should be told before they switch the
//  passcode off, so here is the way to find out.
//
//  What it does: reads, through the app's own `VaultKeyStore` and
//  `VaultPaths` — the test bundle runs inside the app, so these are the
//  app's real Keychain items and its real vault file — whether the device
//  has a passcode, which of the two Keychain items exist, and whether
//  there is a vault file. Existence only: no prompt, nothing released,
//  nothing written, nothing removed. It then reports the three readings
//  in one line beginning `FERRUM-PROBE`, three ways — printed, attached to
//  the test result, and as the test's "skipped" reason, which is the one
//  `xcodebuild` reliably repeats in its own log.
//
//  How to use it, and what each outcome means, is in the round-4 report
//  and in the script that runs it on the phone.
//

import XCTest
@testable import FerrumAuthenticator

final class NoPasscodeKeychainProbeTests: XCTestCase {

    func testReportWhatThisPhoneSaysAboutFerrumsOwnKey() throws {
        #if targetEnvironment(simulator) || os(macOS)
        throw XCTSkip("a question for a real iPhone: the Simulator and the Mac have no Secure Enclave key to ask about")
        #else
        let store = VaultKeyStore()
        let passcode = store.devicePasscodePresence()
        let keyMaterial = store.keyMaterialPresence()
        let vaultFile = VaultPaths.vaultFilePresence()
        // What the shell concludes now, and what it would have concluded
        // had it not asked about the passcode first.
        let concluded = DeviceVaultFacts(
            devicePasscode: passcode, vaultFile: vaultFile, keyMaterial: keyMaterial
        ).assessment
        let ignoringThePasscode = DeviceVaultFacts(
            devicePasscode: .set, vaultFile: vaultFile, keyMaterial: keyMaterial
        ).assessment

        let report = "FERRUM-PROBE passcode=\(passcode) keyMaterial=\(keyMaterial) vaultFile=\(vaultFile) "
            + "concluded=\(concluded) ignoringThePasscode=\(ignoringThePasscode)"
        print(report)
        let attachment = XCTAttachment(string: report)
        attachment.name = "FERRUM-PROBE"
        attachment.lifetime = .keepAlways
        add(attachment)
        throw XCTSkip(report)
        #endif
    }
}
