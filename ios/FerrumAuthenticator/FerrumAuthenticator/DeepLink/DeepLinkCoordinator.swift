//
//  DeepLinkCoordinator.swift
//  FerrumAuthenticator
//
//  Sprint S6, FR-AC-7: "opening an otpauth:// link from another app (Safari,
//  Mail, etc.) should land on the same Confirm-entry screen a QR scan
//  uses — same validation, same duplicate detection." iOS hands a tapped
//  `otpauth://` link to the app via `.onOpenURL`/`UIApplicationDelegate`
//  once the app is registered for that scheme (see `Info.plist`'s
//  `CFBundleURLTypes`); this is the one piece of shared state that lets
//  the app-root-level `.onOpenURL` handler (which has no `NavigationPath`
//  of its own) tell `CodeListView` (which owns the add-account flow's path,
//  per its own header note) "push Confirm entry for this draft" the next
//  time it's in a position to.
//
//  Invariant I3: `handle(url:)` below does exactly what `AddAccountView
//  .handleScannedString`/`QRScannerView`'s callback already do for a
//  scanned string — hands the raw string straight to `parseOtpauth`, the
//  same core entry point, with the same error mapping
//  (`AddAccountErrorMessage`). The only "parsing" done in Swift here is
//  reading `URL.absoluteString`, a standard Foundation API property, and
//  checking `url.scheme` to reject anything that isn't `otpauth` before
//  ever touching the core — neither is hand-parsing the URI's own contents
//  (query items, label, secret).
//
//  A link can arrive while the app is locked (the system can launch/
//  foreground Ferrum and deliver the URL before the user has unlocked
//  anything) — `pendingDraft`/`pendingErrorMessage` are held here,
//  independent of `VaultSession.isUnlocked`, until `CodeListView` actually
//  appears and consumes them (see its own `.onChange(of: deepLink
//  .pendingDraft)`), rather than being parsed-and-discarded if the Code
//  list isn't on screen yet.
//
//  A held link stays held across a lock (owner's decision, 2026-12-11,
//  the same on Android). The pending draft carries the link's secret, and
//  everything else of that kind is given up the moment the vault locks
//  (`VaultSession.lock()`, `SecretHolders.swift`) — this is the one
//  deliberate exception, and this type is deliberately *not* a
//  `SecretHolder`. A link opened while Ferrum is locked has to lead to
//  Confirm entry after the next unlock, also when the user cancels Face
//  ID, leaves and comes back first — and under "Immediately" every one of
//  those departures locks again. So the draft is dropped in exactly two
//  ways: it is consumed (handed to Confirm entry, or replaced by an error
//  for a link that does not parse), or the process ends. Once consumed it
//  is an account waiting on Confirm entry like any other
//  (`PendingEntryDrafts`), and that *is* dropped by a lock.
//

import Foundation

@MainActor
final class DeepLinkCoordinator: ObservableObject {
    /// Set once a valid `otpauth://` link has been handled and is waiting
    /// for `CodeListView` to push Confirm entry for it. Consumed (set back
    /// to `nil`) by whoever pushes it, so the same link is never pushed
    /// twice (e.g. if `CodeListView` is recreated after a lock/unlock
    /// cycle before the draft was consumed).
    @Published private(set) var pendingDraft: FfiEntryDraft?

    /// A link that failed to parse — shown once, the same way
    /// `AddAccountView`'s own scan-error banner is, then cleared.
    @Published private(set) var pendingErrorMessage: String?

    /// `url.scheme` is checked (not the link's query/path) before this
    /// does anything else — a link for some other scheme reaching this
    /// app at all would be an iOS routing bug, not something to silently
    /// treat as an opaque otpauth candidate.
    func handle(url: URL) {
        guard url.scheme?.lowercased() == "otpauth" else { return }

        do {
            let draft = try parseOtpauth(uri: url.absoluteString)
            pendingErrorMessage = nil
            pendingDraft = draft
        } catch let error as FfiParseError {
            pendingDraft = nil
            pendingErrorMessage = AddAccountErrorMessage.message(for: error)
        } catch {
            // Not something the core's parser is expected to throw — and
            // whatever it is, its own description stays off the screen.
            pendingDraft = nil
            pendingErrorMessage = VaultFailureMessage.couldNotReadLink
        }
    }

    /// Called once `CodeListView` has pushed (or shown the error for) the
    /// pending link, so the same draft/error isn't delivered twice.
    func consumePendingDraft() {
        pendingDraft = nil
    }

    func consumePendingErrorMessage() {
        pendingErrorMessage = nil
    }
}
