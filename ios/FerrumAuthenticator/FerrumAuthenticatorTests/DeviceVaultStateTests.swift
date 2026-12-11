//
//  DeviceVaultStateTests.swift
//  FerrumAuthenticatorTests
//
//  The decisions `DeviceVaultState.swift` makes from what is on the device:
//  what each combination of "is there a vault file" and "which key material
//  exists" means, and which top-level flow follows. Plain values in, plain
//  values out — nothing here needs a device, a Keychain or a Simulator.
//
//  The rule being pinned: "first run" only when there is definitely nothing
//  here, "unopenable" only when that is provable, and nothing at all
//  concluded from a reading that could not be taken.
//

import XCTest
@testable import FerrumAuthenticator

final class DeviceVaultStateTests: XCTestCase {

    private func assess(_ file: VaultFilePresence, _ key: KeyMaterialPresence) -> DeviceVaultAssessment {
        DeviceVaultFacts(vaultFile: file, keyMaterial: key).assessment
    }

    // MARK: First run

    func testNoVaultFileAndNoKeyMaterialIsAFirstRun() {
        XCTAssertEqual(assess(.absent, .none), .firstRun)
    }

    func testNothingElseIsAFirstRun() {
        let files: [VaultFilePresence] = [.absent, .present, .unknown]
        let keys: [KeyMaterialPresence] = [.none, .wrappingKeyOnly, .wrappedKeyOnly, .complete, .unknown]
        for file in files {
            for key in keys where !(file == .absent && key == .none) {
                XCTAssertNotEqual(assess(file, key), .firstRun, "\(file) + \(key)")
            }
        }
    }

    // MARK: Openable

    func testAVaultFileWithCompleteKeyMaterialIsOpenable() {
        XCTAssertEqual(assess(.present, .complete), .openable)
    }

    func testCompleteKeyMaterialWithNoVaultFileYetIsOpenable() {
        // Set up, no account saved so far: the core writes the file on the
        // first save.
        XCTAssertEqual(assess(.absent, .complete), .openable)
    }

    func testAWrappingKeyAloneWithNoVaultFileIsAnUnfinishedSetUpNotADeadEnd() {
        // The first unlock created the wrapping key and stopped before a
        // vault key existed. Nothing was ever sealed; the next unlock
        // finishes the job.
        XCTAssertEqual(assess(.absent, .wrappingKeyOnly), .openable)
    }

    // MARK: Unopenable — key material missing

    func testAVaultFileWithNoKeyMaterialCannotBeOpened() {
        XCTAssertEqual(assess(.present, .none), .unopenable(.keyMissing))
    }

    func testAVaultFileWithOnlyAWrappingKeyCannotBeOpened() {
        // The vault key itself — the wrapped blob — is what is missing.
        XCTAssertEqual(assess(.present, .wrappingKeyOnly), .unopenable(.keyMissing))
    }

    func testAVaultFileWithAWrappedKeyThatLostItsWrappingKeyCannotBeOpened() {
        XCTAssertEqual(assess(.present, .wrappedKeyOnly), .unopenable(.keyMissing))
    }

    func testAWrappedKeyWithoutItsWrappingKeyIsDeadEvenWithNoVaultFile() {
        // Set-up cannot complete around it either: the key store refuses
        // to create a wrapping key beside a blob it could not unwrap.
        XCTAssertEqual(assess(.absent, .wrappedKeyOnly), .unopenable(.keyMissing))
    }

    func testFactsAloneNeverReportARejectedKey() {
        // A key that is present but wrong looks exactly like a good one
        // from here; only an attempt to open the file can show it.
        let files: [VaultFilePresence] = [.absent, .present, .unknown]
        let keys: [KeyMaterialPresence] = [.none, .wrappingKeyOnly, .wrappedKeyOnly, .complete, .unknown]
        for file in files {
            for key in keys {
                XCTAssertNotEqual(assess(file, key), .unopenable(.keyRejected), "\(file) + \(key)")
            }
        }
    }

    // MARK: Undetermined

    func testAnUnreadableKeychainDecidesNothingWhateverTheFileSays() {
        for file in [VaultFilePresence.absent, .present, .unknown] {
            XCTAssertEqual(assess(file, .unknown), .undetermined, "\(file)")
        }
    }

    func testAnUnreadableFileSystemDecidesNothingWhateverTheKeychainSays() {
        for key in [KeyMaterialPresence.none, .wrappingKeyOnly, .wrappedKeyOnly, .complete, .unknown] {
            XCTAssertEqual(assess(.unknown, key), .undetermined, "\(key)")
        }
    }

    // MARK: Launch route

    func testADeviceWithNothingOnItIsOnboardedEvenWhenARestoredFlagSaysOnboardingIsDone() {
        // The restore-to-a-new-iPhone case: the preference came along, the
        // vault and its key did not.
        XCTAssertEqual(LaunchRoute.decide(assessment: .firstRun, onboardingComplete: true), .onboarding)
        XCTAssertEqual(LaunchRoute.decide(assessment: .firstRun, onboardingComplete: false), .onboarding)
    }

    func testAnUnopenableVaultGoesToTheLockScreenWhateverTheFlagSays() {
        for reason in [VaultUnopenableReason.keyMissing, .keyRejected] {
            XCTAssertEqual(LaunchRoute.decide(assessment: .unopenable(reason), onboardingComplete: true), .vault)
            // Onboarding's app-lock step could never succeed against it.
            XCTAssertEqual(LaunchRoute.decide(assessment: .unopenable(reason), onboardingComplete: false), .vault)
        }
    }

    func testAnOpenableVaultFollowsTheFlag() {
        XCTAssertEqual(LaunchRoute.decide(assessment: .openable, onboardingComplete: true), .vault)
        XCTAssertEqual(LaunchRoute.decide(assessment: .openable, onboardingComplete: false), .onboarding)
    }

    func testAnUndeterminedReadingFollowsTheFlagAndConcludesNothing() {
        XCTAssertEqual(LaunchRoute.decide(assessment: .undetermined, onboardingComplete: true), .vault)
        XCTAssertEqual(LaunchRoute.decide(assessment: .undetermined, onboardingComplete: false), .onboarding)
    }

    func testTheOnboardingFlagKeepsTheKeyExistingInstallsAlreadyUse() {
        // Changing it would send every set-up phone back through onboarding.
        XCTAssertEqual(OnboardingFlag.defaultsKey, "com.ferrumsec.authenticator.onboardingComplete")
    }
}

/// The words on the Lock screen's dead-end state. They are fixed strings;
/// what the owner's brief requires them to say is pinned here.
final class UnopenableVaultCopyTests: XCTestCase {

    func testTheHeadlineSaysPlainlyThatTheVaultCannotBeOpenedOnThisIPhone() {
        XCTAssertTrue(UnopenableVaultCopy.headline.contains("can no longer be opened"))
        XCTAssertTrue(UnopenableVaultCopy.headline.contains("this iPhone"))
    }

    func testEachReasonSaysWhyItCanHappen() {
        let missing = UnopenableVaultCopy.explanation(for: .keyMissing)
        XCTAssertTrue(missing.contains("key"))
        XCTAssertTrue(missing.contains("never part of a backup"))
        XCTAssertTrue(missing.contains("restored"))

        let rejected = UnopenableVaultCopy.explanation(for: .keyRejected)
        XCTAssertTrue(rejected.contains("does not open the vault"))
        XCTAssertTrue(rejected.contains("trying again will not change it"))

        XCTAssertNotEqual(missing, rejected)
    }

    func testTheConfirmationNamesWhatIsLostAndWhatIsNot() {
        let message = UnopenableVaultCopy.confirmationMessage
        XCTAssertTrue(message.contains("Every account"), "what is lost")
        XCTAssertTrue(message.contains("cannot be undone"))
        XCTAssertTrue(message.contains("backup file you exported is not affected"), "what is not lost")
        XCTAssertTrue(message.localizedCaseInsensitiveContains("import"), "and how to get the accounts back")
    }

    func testTheWayForwardPointsAtImportingABackup() {
        XCTAssertTrue(UnopenableVaultCopy.consequence.contains("cannot be recovered from this iPhone"))
        XCTAssertTrue(UnopenableVaultCopy.consequence.contains("import that backup"))
    }

    func testTheDestructiveButtonsSayWhatTheyDo() {
        XCTAssertTrue(UnopenableVaultCopy.eraseButton.localizedCaseInsensitiveContains("erase"))
        XCTAssertTrue(UnopenableVaultCopy.confirmButton.localizedCaseInsensitiveContains("erase"))
        XCTAssertEqual(UnopenableVaultCopy.cancelButton, "Cancel")
    }

    func testNoneOfItCarriesAStatusCodeOrAPlaceholder() {
        // Fixed strings only (I2): nothing interpolated from a Keychain
        // status or the core's error text.
        let all = [
            UnopenableVaultCopy.headline,
            UnopenableVaultCopy.explanation(for: .keyMissing),
            UnopenableVaultCopy.explanation(for: .keyRejected),
            UnopenableVaultCopy.consequence,
            UnopenableVaultCopy.eraseButton,
            UnopenableVaultCopy.confirmationTitle,
            UnopenableVaultCopy.confirmationMessage,
            UnopenableVaultCopy.confirmButton,
            UnopenableVaultCopy.eraseFailed,
        ]
        for text in all {
            XCTAssertFalse(text.isEmpty)
            XCTAssertNil(text.rangeOfCharacter(from: .decimalDigits), text)
            XCTAssertFalse(text.contains("("), text)
        }
    }
}
