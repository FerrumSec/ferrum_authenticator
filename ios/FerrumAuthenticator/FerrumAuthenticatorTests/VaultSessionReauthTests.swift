//
//  VaultSessionReauthTests.swift
//  FerrumAuthenticatorTests
//
//  Sprint S4, FR-LK-5: `VaultSession.withFreshAuthentication` is the
//  mechanism export/show-QR/delete will call in later sprints — exercised
//  directly here via an injected `ReauthenticationProvider` fake, per this
//  sprint's own instruction not to fake a delete screen just to drive it.
//

import XCTest
@testable import FerrumAuthenticator

@MainActor
final class VaultSessionReauthTests: XCTestCase {

    private struct FakeReauthenticationProvider: ReauthenticationProvider {
        let shouldSucceed: Bool

        func reauthenticate(reason: String) async throws {
            if !shouldSucceed {
                throw VaultSessionError.authenticationFailed
            }
        }
    }

    func testActionRunsAndItsResultIsReturnedAfterSuccessfulReauthentication() async throws {
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.success"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: true)
        )

        var actionRan = false
        let result = try await session.withFreshAuthentication(reason: "Confirm it's you") {
            actionRan = true
            return 42
        }

        XCTAssertTrue(actionRan)
        XCTAssertEqual(result, 42)
    }

    func testActionNeverRunsWhenFreshReauthenticationFails() async {
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.failure"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: false)
        )

        var actionRan = false
        do {
            _ = try await session.withFreshAuthentication(reason: "Confirm it's you") {
                actionRan = true
            }
            XCTFail("expected the reauthentication failure to propagate")
        } catch {
            // expected: cancellation/failure propagates, the gated action
            // must not have run.
        }

        XCTAssertFalse(actionRan, "the gated action must never run when fresh re-authentication fails")
    }

    func testReauthenticationGateIsIndependentOfWhetherTheSessionIsAlreadyUnlocked() async throws {
        // FR-LK-5's whole point, per `ios-platform-security`: "a fresh
        // evaluatePolicy call scoped to that action, not a check of 'is
        // the app currently unlocked'." Exercised here with a session that
        // was never unlocked at all.
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.independent"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: true)
        )
        XCTAssertFalse(session.isUnlocked)

        let didRun = try await session.withFreshAuthentication(reason: "Confirm it's you") { true }

        XCTAssertTrue(didRun, "withFreshAuthentication must not require isUnlocked to already be true")
    }

    func testThrownErrorsFromTheActionItselfStillPropagate() async {
        struct ActionError: Error, Equatable {}
        let session = VaultSession(
            keyStore: VaultKeyStore(keyTagSuffix: "VaultSessionReauthTests.actionThrows"),
            reauthProvider: FakeReauthenticationProvider(shouldSucceed: true)
        )

        do {
            _ = try await session.withFreshAuthentication(reason: "Confirm it's you") {
                throw ActionError()
            }
            XCTFail("expected the action's own error to propagate")
        } catch is ActionError {
            // expected
        } catch {
            XCTFail("expected ActionError, got \(error)")
        }
    }
}
