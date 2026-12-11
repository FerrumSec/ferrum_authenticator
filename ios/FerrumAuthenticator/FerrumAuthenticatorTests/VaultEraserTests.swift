//
//  VaultEraserTests.swift
//  FerrumAuthenticatorTests
//
//  `VaultEraser` is the one destructive thing the Lock screen can do, so
//  what it refuses matters as much as what it removes. Driven here with a
//  fake device (a pair of mutable facts and a log of the steps taken) and,
//  for the file half, with real files in a temporary directory through
//  `VaultPaths`. No Keychain, no Simulator needed.
//

import XCTest
@testable import FerrumAuthenticator

final class VaultEraserTests: XCTestCase {

    /// A stand-in for the device: what is on it, what each removal does to
    /// it, and the order in which the eraser asked.
    private final class FakeDevice {
        enum Event: Equatable {
            case removedKeyMaterial
            case clearedBaseline
            case removedVaultFile
            case clearedOnboardingFlag
        }

        var facts: DeviceVaultFacts
        var keyRemovalFails = false
        var fileRemovalFails = false
        /// Models a removal that reports success and removes nothing.
        var fileRemovalDoesNothing = false
        private(set) var events: [Event] = []
        private(set) var factsAtEachStep: [DeviceVaultFacts] = []

        struct Refused: Error {}

        init(_ file: VaultFilePresence, _ key: KeyMaterialPresence, passcode: DevicePasscodePresence = .set) {
            facts = DeviceVaultFacts(devicePasscode: passcode, vaultFile: file, keyMaterial: key)
        }

        private func record(_ event: Event) {
            events.append(event)
            factsAtEachStep.append(facts)
        }

        var eraser: VaultEraser {
            VaultEraser(
                facts: { self.facts },
                removeKeyMaterial: {
                    if self.keyRemovalFails { throw Refused() }
                    self.facts.keyMaterial = .none
                    self.record(.removedKeyMaterial)
                },
                clearBiometryBaseline: { self.record(.clearedBaseline) },
                removeVaultFile: {
                    if self.fileRemovalFails { throw Refused() }
                    if !self.fileRemovalDoesNothing { self.facts.vaultFile = .absent }
                    self.record(.removedVaultFile)
                },
                clearOnboardingFlag: { self.record(.clearedOnboardingFlag) }
            )
        }
    }

    private func assertThrows(
        _ expected: VaultEraser.Failure,
        _ body: () throws -> Void,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual(error as? VaultEraser.Failure, expected, file: file, line: line)
        }
    }

    // MARK: What it removes, and in which order

    func testErasesAVaultWhoseKeyIsMissing() throws {
        let device = FakeDevice(.present, .none)

        try device.eraser.erase(proven: .keyMissing)

        XCTAssertEqual(device.facts.assessment, .firstRun)
        XCTAssertEqual(
            device.events,
            [.removedKeyMaterial, .clearedBaseline, .removedVaultFile, .clearedBaseline, .clearedOnboardingFlag]
        )
    }

    func testErasesAVaultWhoseKeyTheCoreRejected() throws {
        // Vault file and key material are both there; the proof is the
        // caller's own failed open.
        let device = FakeDevice(.present, .complete)

        try device.eraser.erase(proven: .keyRejected)

        XCTAssertEqual(device.facts.assessment, .firstRun)
        XCTAssertEqual(device.events.last, .clearedOnboardingFlag)
    }

    func testErasesAnOrphanedWrappedKeyWhereThereIsNoVaultFile() throws {
        let device = FakeDevice(.absent, .wrappedKeyOnly)

        try device.eraser.erase(proven: .keyMissing)

        XCTAssertEqual(device.facts.assessment, .firstRun)
    }

    func testTheKeyGoesBeforeTheVaultFileAndTheFlagGoesLast() throws {
        // Interrupted after any step, what is left is still either
        // "unopenable" (erase is offered again) or "first run" — never a
        // complete-looking key beside no vault file, which would unlock
        // into an empty vault as if nothing had happened.
        let device = FakeDevice(.present, .complete)

        try device.eraser.erase(proven: .keyRejected)

        let key = try XCTUnwrap(device.events.firstIndex(of: .removedKeyMaterial))
        let file = try XCTUnwrap(device.events.firstIndex(of: .removedVaultFile))
        let flag = try XCTUnwrap(device.events.firstIndex(of: .clearedOnboardingFlag))
        XCTAssertLessThan(key, file)
        XCTAssertLessThan(file, flag)
        XCTAssertEqual(flag, device.events.count - 1)

        for (event, facts) in zip(device.events, device.factsAtEachStep) where event != .clearedOnboardingFlag {
            XCTAssertTrue(
                facts.assessment == .firstRun || facts.assessment == .unopenable(.keyMissing),
                "after \(event) the device was \(facts)"
            )
        }
    }

    // MARK: What it refuses

    func testRefusesAVaultThatIsOpenableAsFarAsTheDeviceShowsUnlessAKeyWasRejected() {
        let device = FakeDevice(.present, .complete)

        assertThrows(.notProvenUnopenable) { try device.eraser.erase(proven: .keyMissing) }

        XCTAssertEqual(device.events, [])
        XCTAssertEqual(
            device.facts, DeviceVaultFacts(devicePasscode: .set, vaultFile: .present, keyMaterial: .complete)
        )
    }

    func testARejectedKeyDoesNotJustifyErasingWhereThereIsNoVaultFileToHaveRejectedIt() {
        for key in [KeyMaterialPresence.complete, .wrappingKeyOnly] {
            let device = FakeDevice(.absent, key)

            assertThrows(.notProvenUnopenable) { try device.eraser.erase(proven: .keyRejected) }

            XCTAssertEqual(device.events, [], "\(key)")
        }
    }

    func testRefusesWhenTheDeviceCannotBeRead() {
        let unreadable: [(VaultFilePresence, KeyMaterialPresence)] = [
            (.unknown, .complete), (.present, .unknown), (.unknown, .unknown), (.unknown, .none), (.absent, .unknown),
        ]
        for (file, key) in unreadable {
            for reason in [VaultUnopenableReason.keyMissing, .keyRejected] {
                let device = FakeDevice(file, key)

                assertThrows(.notProvenUnopenable) { try device.eraser.erase(proven: reason) }

                XCTAssertEqual(device.events, [], "\(file) + \(key), \(reason)")
            }
        }
    }

    func testMayEraseAgreesWithTheAssessmentForEveryCombination() {
        let files: [VaultFilePresence] = [.absent, .present, .unknown]
        let keys: [KeyMaterialPresence] = [.none, .wrappingKeyOnly, .wrappedKeyOnly, .complete, .unknown]
        for file in files {
            for key in keys {
                let facts = DeviceVaultFacts(devicePasscode: .set, vaultFile: file, keyMaterial: key)
                let provablyMissing = facts.assessment == .unopenable(.keyMissing)
                XCTAssertEqual(
                    VaultEraser.mayErase(provenReason: .keyMissing, facts: facts), provablyMissing, "\(facts)"
                )
                XCTAssertEqual(
                    VaultEraser.mayErase(provenReason: .keyRejected, facts: facts),
                    provablyMissing || (file == .present && key == .complete),
                    "\(facts)"
                )
            }
        }
    }

    // MARK: No device passcode: nothing is removed, whatever the facts look like

    func testWithNoDevicePasscodeTheEraserRefusesEvenWhatLooksUnopenable() {
        // The reviewer's case: passcode off, the Keychain answers "not
        // found" for the wrapping key. With a passcode these facts are an
        // unopenable vault; without one they prove nothing, and removing
        // the wrapped key could turn a state that recovers into one that
        // cannot.
        let looksUnopenable: [(VaultFilePresence, KeyMaterialPresence)] = [
            (.present, .wrappedKeyOnly), (.present, .none), (.present, .wrappingKeyOnly), (.absent, .wrappedKeyOnly),
            (.present, .complete),
        ]
        for (file, key) in looksUnopenable {
            for reason in [VaultUnopenableReason.keyMissing, .keyRejected] {
                let device = FakeDevice(file, key, passcode: .notSet)

                assertThrows(.notProvenUnopenable) { try device.eraser.erase(proven: reason) }

                XCTAssertEqual(device.events, [], "\(file) + \(key), \(reason)")
                XCTAssertFalse(VaultEraser.mayErase(provenReason: reason, facts: device.facts))
            }
        }
    }

    func testThePasscodeIsCheckedByTheEraserItselfNotOnlyByWhoeverCallsIt() {
        // Unopenable when the screen was drawn; the passcode is gone by
        // the time the erase is confirmed.
        let device = FakeDevice(.present, .none)
        XCTAssertTrue(VaultEraser.mayErase(provenReason: .keyMissing, facts: device.facts))

        device.facts.devicePasscode = .notSet

        assertThrows(.notProvenUnopenable) { try device.eraser.erase(proven: .keyMissing) }
        XCTAssertEqual(device.events, [])
    }

    func testWithNoDevicePasscodeEvenAnEmptyDeviceIsNotTidiedUp() {
        // "Nothing left" is itself a conclusion from the Keychain.
        let device = FakeDevice(.absent, .none, passcode: .notSet)

        assertThrows(.notProvenUnopenable) { try device.eraser.erase(proven: .keyMissing) }
        assertThrows(.notProvenEmpty) { try device.eraser.startOver() }

        XCTAssertEqual(device.events, [])
    }

    // MARK: Starting over where nothing is stored

    func testStartingOverRemovesTheKeyMaterialWhereThereIsNoVaultFile() throws {
        for key in [KeyMaterialPresence.complete, .wrappingKeyOnly] {
            let device = FakeDevice(.absent, key)

            try device.eraser.startOver()

            XCTAssertEqual(device.facts.assessment, .firstRun, "\(key)")
            XCTAssertEqual(
                device.events,
                [.removedKeyMaterial, .clearedBaseline, .removedVaultFile, .clearedBaseline, .clearedOnboardingFlag],
                "\(key): the same order as an erase; the vault-file step only tidies a leftover temporary file"
            )
        }
    }

    func testStartingOverNeverTouchesKeyMaterialBesideAVaultFile() {
        // Present: there may be accounts in it. Unknown: there may be a
        // vault file. Either way the key is all that could open it.
        for file in [VaultFilePresence.present, .unknown] {
            for key in [KeyMaterialPresence.none, .wrappingKeyOnly, .wrappedKeyOnly, .complete, .unknown] {
                let device = FakeDevice(file, key)

                assertThrows(.notProvenEmpty) { try device.eraser.startOver() }

                XCTAssertEqual(device.events, [], "\(file) + \(key)")
                XCTAssertFalse(VaultEraser.mayStartOver(facts: device.facts), "\(file) + \(key)")
            }
        }
    }

    func testStartingOverRefusesWhenTheKeychainCannotBeReadOrThePasscodeIsGone() {
        let unreadable = FakeDevice(.absent, .unknown)
        assertThrows(.notProvenEmpty) { try unreadable.eraser.startOver() }
        XCTAssertEqual(unreadable.events, [])

        let noPasscode = FakeDevice(.absent, .complete, passcode: .notSet)
        assertThrows(.notProvenEmpty) { try noPasscode.eraser.startOver() }
        XCTAssertEqual(noPasscode.events, [])
    }

    func testMayStartOverIsExactlyNoVaultFileAPasscodeAndAKeyToRemove() {
        let files: [VaultFilePresence] = [.absent, .present, .unknown]
        let keys: [KeyMaterialPresence] = [.none, .wrappingKeyOnly, .wrappedKeyOnly, .complete, .unknown]
        for passcode in [DevicePasscodePresence.set, .notSet] {
            for file in files {
                for key in keys {
                    let facts = DeviceVaultFacts(devicePasscode: passcode, vaultFile: file, keyMaterial: key)
                    let expected = passcode == .set && file == .absent && (key == .complete || key == .wrappingKeyOnly)
                    XCTAssertEqual(VaultEraser.mayStartOver(facts: facts), expected, "\(facts)")
                }
            }
        }
    }

    func testAnOrphanedWrappedKeyIsTheUnopenableVerdictsBusinessNotStartOvers() {
        // It already has a way out, worded as what it is.
        let device = FakeDevice(.absent, .wrappedKeyOnly)

        assertThrows(.notProvenEmpty) { try device.eraser.startOver() }
        XCTAssertEqual(device.facts.assessment, .unopenable(.keyMissing))
    }

    func testAFailedStartOverLeavesTheFlagAndCanBeRunAgain() throws {
        let device = FakeDevice(.absent, .complete)
        device.keyRemovalFails = true

        assertThrows(.stepFailed(.keyMaterial)) { try device.eraser.startOver() }
        XCTAssertEqual(device.events, [])

        device.keyRemovalFails = false
        try device.eraser.startOver()
        XCTAssertEqual(device.events.last, .clearedOnboardingFlag)
    }

    func testStartingOverOnADeviceThatIsAlreadyEmptyOnlyTidiesUp() throws {
        let device = FakeDevice(.absent, .none)

        try device.eraser.startOver()

        XCTAssertEqual(device.events, [.clearedBaseline, .clearedOnboardingFlag])
    }

    // MARK: Failures leave it repeatable

    func testAFailedKeyRemovalStopsBeforeTheVaultFileAndTheFlag() {
        let device = FakeDevice(.present, .complete)
        device.keyRemovalFails = true

        assertThrows(.stepFailed(.keyMaterial)) { try device.eraser.erase(proven: .keyRejected) }

        XCTAssertEqual(device.events, [])
        XCTAssertEqual(device.facts.vaultFile, .present)
    }

    func testAFailedFileRemovalLeavesTheFlagAndCanBeRunAgain() throws {
        let device = FakeDevice(.present, .complete)
        device.fileRemovalFails = true

        assertThrows(.stepFailed(.vaultFile)) { try device.eraser.erase(proven: .keyRejected) }

        XCTAssertFalse(device.events.contains(.clearedOnboardingFlag))
        // The key is gone and the file is not: that is itself unopenable.
        XCTAssertEqual(device.facts.assessment, .unopenable(.keyMissing))

        device.fileRemovalFails = false
        try device.eraser.erase(proven: .keyRejected)

        XCTAssertEqual(device.facts.assessment, .firstRun)
        XCTAssertEqual(device.events.last, .clearedOnboardingFlag)
    }

    func testTheFlagIsNotClearedWhenSomethingIsStillThereAfterEveryStepReportedSuccess() {
        let device = FakeDevice(.present, .none)
        device.fileRemovalDoesNothing = true

        assertThrows(.somethingWasLeftBehind) { try device.eraser.erase(proven: .keyMissing) }

        XCTAssertFalse(device.events.contains(.clearedOnboardingFlag))
    }

    func testAnEraseInterruptedAfterItsLastRemovalOnlyHasTheTidyingUpLeft() throws {
        // Everything is gone already; the flag was never cleared.
        let device = FakeDevice(.absent, .none)

        try device.eraser.erase(proven: .keyMissing)

        XCTAssertEqual(device.events, [.clearedBaseline, .clearedOnboardingFlag])
    }
}

/// `VaultPaths`' two additions — "is the vault file there?" and "remove
/// it" — against real files in a temporary directory.
final class VaultFilePresenceTests: XCTestCase {

    private var directory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultFilePresenceTests-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    private func presence() -> VaultFilePresence {
        VaultPaths.vaultFilePresence(applicationSupportDirectory: directory)
    }

    private func writeVaultFile(_ contents: String = "{}") throws -> URL {
        let url = try VaultPaths.vaultFileURL(applicationSupportDirectory: directory)
        try Data(contents.utf8).write(to: url)
        return url
    }

    func testAbsentWhenNothingHasEverBeenCreated() {
        XCTAssertEqual(presence(), .absent)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: directory.path),
            "looking must not create the directory it looks in"
        )
    }

    func testAbsentWhenTheDirectoryExistsButTheFileDoesNot() throws {
        _ = try VaultPaths.vaultFileURL(applicationSupportDirectory: directory)

        XCTAssertEqual(presence(), .absent)
    }

    func testPresentOnceTheFileExistsWhateverIsInIt() throws {
        _ = try writeVaultFile("not a vault at all")

        XCTAssertEqual(presence(), .present)
    }

    func testUnknownNotAbsentWhenTheLookupFailsForAnotherReason() throws {
        // A regular file where the Application Support directory should be:
        // the lookup fails, and not with "no such file".
        try Data().write(to: directory)

        XCTAssertEqual(presence(), .unknown)
    }

    func testAVaultFileThatExistsButCannotBeReadIsStillPresent() throws {
        // The nearest a test can get to a vault file whose contents are
        // locked away by its protection class: one whose permissions
        // forbid reading it. The lookup reads attributes, not contents.
        let url = try writeVaultFile()
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: url.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path) }
        XCTAssertThrowsError(try Data(contentsOf: url), "test set-up: the file must really be unreadable")

        XCTAssertEqual(presence(), .present)
    }

    func testALookupThatIsItselfRefusedIsUnknownNeverAbsent() throws {
        // The directory cannot be searched, so nothing can be said about
        // what is in it. "No vault here" is exactly what must not be said.
        let url = try writeVaultFile()
        let vaultDirectory = url.deletingLastPathComponent()
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: vaultDirectory.path)
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: vaultDirectory.path)
        }

        XCTAssertEqual(presence(), .unknown)
        XCTAssertNotEqual(
            DeviceVaultFacts(devicePasscode: .set, vaultFile: presence(), keyMaterial: .none).assessment, .firstRun,
            "and so it can never be taken for a first run"
        )
    }

    func testOnlyNoSuchFileErrorsCountAsAbsent() {
        XCTAssertTrue(VaultPaths.isNoSuchFile(NSError(domain: NSCocoaErrorDomain, code: NSFileReadNoSuchFileError)))
        XCTAssertTrue(VaultPaths.isNoSuchFile(NSError(domain: NSCocoaErrorDomain, code: NSFileNoSuchFileError)))
        XCTAssertTrue(VaultPaths.isNoSuchFile(NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))))

        XCTAssertFalse(VaultPaths.isNoSuchFile(NSError(domain: NSCocoaErrorDomain, code: NSFileReadNoPermissionError)))
        XCTAssertFalse(VaultPaths.isNoSuchFile(NSError(domain: NSCocoaErrorDomain, code: NSFileReadUnknownError)))
        XCTAssertFalse(VaultPaths.isNoSuchFile(NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES))))
        XCTAssertFalse(VaultPaths.isNoSuchFile(NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTDIR))))
        XCTAssertFalse(VaultPaths.isNoSuchFile(NSError(domain: "SomethingElse", code: Int(ENOENT))))
    }

    func testRemovingTakesTheVaultFileAndTheCoresTemporaryFileAndNothingElse() throws {
        let vault = try writeVaultFile()
        let temporary = vault.deletingLastPathComponent().appendingPathComponent(VaultPaths.vaultFileName + ".tmp")
        let unrelated = vault.deletingLastPathComponent().appendingPathComponent("something-else.txt")
        try Data("half-written".utf8).write(to: temporary)
        try Data("keep".utf8).write(to: unrelated)

        try VaultPaths.removeVaultFile(applicationSupportDirectory: directory)

        XCTAssertEqual(presence(), .absent)
        XCTAssertFalse(FileManager.default.fileExists(atPath: temporary.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: unrelated.path))
    }

    func testRemovingWhenThereIsNothingToRemoveIsNotAnError() throws {
        XCTAssertNoThrow(try VaultPaths.removeVaultFile(applicationSupportDirectory: directory))

        _ = try VaultPaths.vaultFileURL(applicationSupportDirectory: directory)
        XCTAssertNoThrow(try VaultPaths.removeVaultFile(applicationSupportDirectory: directory))
    }

    func testARealEraseOverRealFilesEndsAtAFirstRun() throws {
        // The eraser with the real file half and a defaults suite of its
        // own; only the Keychain is stood in for.
        _ = try writeVaultFile()
        let suite = "VaultFilePresenceTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { UserDefaults.standard.removePersistentDomain(forName: suite) }
        defaults.set(true, forKey: OnboardingFlag.defaultsKey)

        var keyMaterial = KeyMaterialPresence.wrappingKeyOnly
        let directory = try XCTUnwrap(self.directory)
        let eraser = VaultEraser(
            facts: {
                DeviceVaultFacts(
                    devicePasscode: .set,
                    vaultFile: VaultPaths.vaultFilePresence(applicationSupportDirectory: directory),
                    keyMaterial: keyMaterial
                )
            },
            removeKeyMaterial: { keyMaterial = .none },
            clearBiometryBaseline: {},
            removeVaultFile: { try VaultPaths.removeVaultFile(applicationSupportDirectory: directory) },
            clearOnboardingFlag: { defaults.removeObject(forKey: OnboardingFlag.defaultsKey) }
        )

        try eraser.erase(proven: .keyMissing)

        XCTAssertEqual(presence(), .absent)
        XCTAssertFalse(defaults.bool(forKey: OnboardingFlag.defaultsKey))
        XCTAssertEqual(
            LaunchRoute.decide(
                assessment: DeviceVaultFacts(
                    devicePasscode: .set, vaultFile: presence(), keyMaterial: keyMaterial
                ).assessment,
                onboardingComplete: defaults.bool(forKey: OnboardingFlag.defaultsKey)
            ),
            .onboarding
        )
    }
}
