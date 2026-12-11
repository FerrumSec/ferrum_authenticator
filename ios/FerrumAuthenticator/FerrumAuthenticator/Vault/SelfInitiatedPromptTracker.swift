//
//  SelfInitiatedPromptTracker.swift
//  FerrumAuthenticator
//
//  The system UI for Face ID, the device passcode and the camera-permission
//  alert is drawn by iOS itself, outside this process, so raising any of
//  them makes the app resign active exactly as Control Centre, an incoming
//  call or the app switcher do. `AutoLockController` (FR-LK-2) must not
//  treat that as the user leaving: with the default "Immediately" timing it
//  locked the vault underneath the very prompt that was authorising Delete,
//  Show QR code or Export (FR-LK-5), so the action could never run.
//
//  This type is how the shell says "the prompt on screen right now is one I
//  asked for." It counts the prompts currently in flight; `AutoLockController`
//  reads that count when the app resigns active and is told when the first
//  prompt goes up and the last one comes down.
//
//  The count cannot be left raised by mistake: the only way to raise it is
//  `withPrompt`, which lowers it again in a `defer` on every way out of the
//  wrapped call — a normal return, a thrown error (a cancelled or failed
//  authentication) and task cancellation alike. There is deliberately no
//  public "begin"/"end" pair to call out of balance.
//
//  No UIKit here, same as `AutoLockController`, so both can be driven
//  directly from tests.
//

import Foundation

@MainActor
final class SelfInitiatedPromptTracker {
    /// How many system prompts this app has raised and not yet seen
    /// complete. More than one at a time is unusual but legal (it nests).
    private(set) var inFlightCount = 0

    var isPromptInFlight: Bool { inFlightCount > 0 }

    private var observers: [(Bool) -> Void] = []

    /// `nonisolated` only so this can be built as a default argument value;
    /// every other member is main-actor isolated.
    nonisolated init() {}

    /// Runs `body` — the call that puts a system prompt on screen and
    /// returns once the user has dealt with it — with that prompt counted
    /// as in flight for exactly as long as the call takes.
    func withPrompt<T>(_ body: @MainActor () async throws -> T) async rethrows -> T {
        begin()
        defer { end() }
        return try await body()
    }

    /// `observer` is called with `true` when the first prompt goes up and
    /// with `false` when the last one has come down — never for a nested
    /// prompt in between.
    func observe(_ observer: @escaping (Bool) -> Void) {
        observers.append(observer)
    }

    private func begin() {
        inFlightCount += 1
        if inFlightCount == 1 {
            observers.forEach { $0(true) }
        }
    }

    private func end() {
        inFlightCount -= 1
        if inFlightCount == 0 {
            observers.forEach { $0(false) }
        }
    }
}
