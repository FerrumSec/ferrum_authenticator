//
//  SelfInitiatedPromptTrackerTests.swift
//  FerrumAuthenticatorTests
//
//  `SelfInitiatedPromptTracker` is what stops the auto-lock firing on the
//  app's own Face ID/passcode/camera prompt. A count left raised would
//  quietly weaken the lock for the rest of the session, so what is tested
//  here is that it cannot be: the count is back to zero on every way out
//  of `withPrompt` — a return, a thrown error, and task cancellation.
//

import XCTest
@testable import FerrumAuthenticator

@MainActor
final class SelfInitiatedPromptTrackerTests: XCTestCase {

    private struct PromptFailed: Error {}

    /// Collects what an observer was told.
    @MainActor
    private final class Recorder {
        private(set) var changes: [Bool] = []
        func record(_ inFlight: Bool) { changes.append(inFlight) }
    }

    func testNothingIsInFlightToBeginWith() {
        let tracker = SelfInitiatedPromptTracker()

        XCTAssertFalse(tracker.isPromptInFlight)
        XCTAssertEqual(tracker.inFlightCount, 0)
    }

    func testAPromptIsInFlightOnlyWhileItsCallIsRunning() async {
        let tracker = SelfInitiatedPromptTracker()

        let result = await tracker.withPrompt { () -> Int in
            XCTAssertTrue(tracker.isPromptInFlight)
            XCTAssertEqual(tracker.inFlightCount, 1)
            return 42
        }

        XCTAssertEqual(result, 42)
        XCTAssertFalse(tracker.isPromptInFlight)
    }

    func testTheCountIsBalancedWhenThePromptThrows() async {
        let tracker = SelfInitiatedPromptTracker()

        do {
            try await tracker.withPrompt {
                XCTAssertTrue(tracker.isPromptInFlight)
                throw PromptFailed()
            }
            XCTFail("expected the prompt's error to propagate")
        } catch is PromptFailed {
            // expected
        } catch {
            XCTFail("expected PromptFailed, got \(error)")
        }

        XCTAssertEqual(tracker.inFlightCount, 0)
    }

    func testTheCountIsBalancedWhenTheSurroundingTaskIsCancelled() async {
        let tracker = SelfInitiatedPromptTracker()
        let promptIsUp = expectation(description: "the prompt went up")

        let authentication = Task { @MainActor in
            try await tracker.withPrompt {
                promptIsUp.fulfill()
                try await Task.sleep(for: .seconds(600))
            }
        }
        await fulfillment(of: [promptIsUp], timeout: 5)
        XCTAssertTrue(tracker.isPromptInFlight)

        authentication.cancel()
        let outcome = await authentication.result

        XCTAssertThrowsError(try outcome.get())
        XCTAssertEqual(tracker.inFlightCount, 0)
    }

    func testNestedPromptsAreCountedAndUnwindInOrder() async {
        let tracker = SelfInitiatedPromptTracker()

        await tracker.withPrompt {
            await tracker.withPrompt {
                XCTAssertEqual(tracker.inFlightCount, 2)
            }
            XCTAssertEqual(tracker.inFlightCount, 1)
            XCTAssertTrue(tracker.isPromptInFlight)
        }

        XCTAssertEqual(tracker.inFlightCount, 0)
    }

    func testObserversHearOnlyTheFirstPromptGoingUpAndTheLastComingDown() async {
        let tracker = SelfInitiatedPromptTracker()
        let recorder = Recorder()
        tracker.observe { recorder.record($0) }

        await tracker.withPrompt {
            XCTAssertEqual(recorder.changes, [true])
            await tracker.withPrompt {}
            XCTAssertEqual(recorder.changes, [true], "a nested prompt is not a change")
        }
        XCTAssertEqual(recorder.changes, [true, false])

        _ = try? await tracker.withPrompt { throw PromptFailed() }
        XCTAssertEqual(recorder.changes, [true, false, true, false])
    }

    func testObserversAreToldAfterTheCountHasChanged() async {
        // `AutoLockController` reads `isPromptInFlight` from inside its
        // observer; it must already reflect the change it is being told
        // about.
        let tracker = SelfInitiatedPromptTracker()
        let recorder = Recorder()
        tracker.observe { inFlight in
            recorder.record(tracker.isPromptInFlight == inFlight)
        }

        await tracker.withPrompt {}

        XCTAssertEqual(recorder.changes, [true, true])
    }
}
