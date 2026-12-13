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
//  A link is also held for an import (owner's decision, 2026-12-13:
//  "hold the link"; the same rule as Android's): while an import call is
//  in the core, while it is asking which accounts to keep, and while what
//  came of it — its result, or why there was none — is on the screen that
//  started it (`ImportActivity`). It used to open at once, on top of
//  whatever was there: over the choices screen, which ended the import;
//  over a backup being imported, whose screen then gave the call up; over
//  a result nobody had read. Now nothing is handed over until the
//  questions are backed out of or the screen showing what came of the
//  import is left (`takePendingDraft()`); then the link opens as it would
//  have. A lock while both wait ends the import, as a lock does, and
//  leaves the link held as above: after the unlock it leads to Confirm
//  entry.
//
//  And a link is held while something this app has put up covers the code
//  list's stack — Settings, a sheet, the system's file picker
//  (`CodeListCovers`; review, 2026-12-13). Confirm entry is pushed onto
//  that stack, and pushed under a sheet it cannot be seen: the link used
//  to be taken all the same, which moved it from here, where a lock keeps
//  it, to the pending drafts, where a lock wipes it — and a lock then
//  lost it before the user had seen anything. A link is taken only when
//  Confirm entry can be seen.
//

import Combine
import Foundation

@MainActor
final class DeepLinkCoordinator: ObservableObject {
    /// Set once a valid `otpauth://` link has been handled and is waiting
    /// for `CodeListView` to push Confirm entry for it. Handed over — and
    /// forgotten in the same step — by `takePendingDraft()`, so the same
    /// link is never pushed twice (e.g. if `CodeListView` is recreated
    /// after a lock/unlock cycle before the draft was taken).
    @Published private(set) var pendingDraft: FfiEntryDraft?

    /// A link that failed to parse — shown once, the same way
    /// `AddAccountView`'s own scan-error banner is, then cleared.
    @Published private(set) var pendingErrorMessage: String?

    /// An import is at a point a link waits for (`ImportActivity`), or
    /// something covers the code list's stack (`CodeListCovers`): nothing
    /// is handed over until neither is so. `CodeListView` watches this and
    /// asks again when it changes.
    @Published private(set) var isHoldingLinks: Bool

    private var importsHold: Bool
    private var somethingCovers: Bool
    private var watching: Set<AnyCancellable> = []

    init(activity: ImportActivity = .shared, covers: CodeListCovers = .shared) {
        importsHold = activity.holdsLinks
        somethingCovers = covers.anyIsUp
        isHoldingLinks = activity.holdsLinks || covers.anyIsUp
        activity.$holdsLinks.sink { [weak self] holds in
            self?.importsHold = holds
            self?.settle()
        }.store(in: &watching)
        covers.$anyIsUp.sink { [weak self] isUp in
            self?.somethingCovers = isUp
            self?.settle()
        }.store(in: &watching)
    }

    private func settle() {
        let holds = importsHold || somethingCovers
        if holds != isHoldingLinks {
            isHoldingLinks = holds
        }
    }

    /// `url.scheme` is checked (not the link's query/path) before this
    /// does anything else — a link for some other scheme reaching this
    /// app at all would be an iOS routing bug, not something to silently
    /// treat as an opaque otpauth candidate.
    ///
    /// A second link that arrives while one is held takes its place: the
    /// latest one is the one that opens (the same on Android). That
    /// includes a second link that cannot be read — its error is what is
    /// then held.
    func handle(url: URL) {
        guard url.scheme?.lowercased() == "otpauth" else { return }

        do {
            let draft = try Core.entryDraft(fromLink: url.absoluteString)
            pendingErrorMessage = nil
            pendingDraft = draft
        } catch let error as FfiParseError {
            pendingDraft = nil
            pendingErrorMessage = AddAccountErrorMessage.message(for: error)
        } catch {
            // Not one of the parser's own errors: the core broke the call
            // off ("Something went wrong. Try again.") — or, should
            // anything else ever arrive here, this flow's own fixed
            // sentence. Its own description stays off the screen.
            pendingDraft = nil
            pendingErrorMessage = VaultFailureMessage.message(for: error, otherwise: VaultFailureMessage.couldNotReadLink)
                ?? VaultFailureMessage.couldNotReadLink
        }
    }

    /// Hands the pending link's draft over **once** — returns it and
    /// forgets it in the same step — and only while links are not being
    /// held; otherwise returns `nil` and keeps it. Whoever gets it shows
    /// Confirm entry.
    func takePendingDraft() -> FfiEntryDraft? {
        guard !isHoldingLinks, let draft = pendingDraft else { return nil }
        pendingDraft = nil
        return draft
    }

    /// The same for what there is to say about a link that could not be
    /// read: held with the links, said once.
    func takePendingErrorMessage() -> String? {
        guard !isHoldingLinks, let message = pendingErrorMessage else { return nil }
        pendingErrorMessage = nil
        return message
    }
}
