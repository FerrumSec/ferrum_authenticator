//
//  SheetDismissalLock.swift
//  FerrumAuthenticator
//
//  Whether the sheet a screen is in may be swiped away right now.
//
//  Import can be reached inside the Settings sheet. Two things there run
//  off the main actor and take a moment: opening a backup (its key is
//  derived from the passphrase) and carrying out an import that asked.
//  While either is out, the Back button is hidden — but the sheet itself
//  could still be swiped down, and the import then landed in the vault
//  with no screen left to say so (found in review, 2026-12-12).
//
//  `interactiveDismissDisabled` is what prevents that, and it is applied
//  where it is documented to work: on the content the sheet is rooted in,
//  by the view that presents that content (`SettingsView`). The screens
//  that know an import is out are pushed several levels down inside that
//  sheet's navigation stack; whether the same modifier, applied down
//  there, reaches the sheet cannot be told from the source. So they do
//  not apply it. They hold this lock instead, which `SettingsView` owns,
//  watches, and hands down to them through `ImportView`.
//
//  It only ever stops a *swipe*. A sheet that is dismissed by the app
//  itself is not held up by it — in particular not by the vault locking,
//  which takes the code list and everything presented from it away.
//
//  Where Import is not in a sheet (reached from Add account, on the code
//  list's own stack) there is nothing to lock, and no lock is handed down.
//
//  No UI and nothing secret: tested without a device
//  (`SheetDismissalLockTests`).
//

import Combine
import Foundation

@MainActor
final class SheetDismissalLock: ObservableObject {
    /// One reason for the sheet to stay: taken with `hold()`, given back
    /// with `release(_:)`.
    struct Hold: Hashable, Sendable {
        private let id = UUID()
    }

    /// The sheet is not to be swiped away: something is holding it.
    @Published private(set) var isLocked = false

    private var holds: Set<Hold> = []

    init() {}

    /// Keeps the sheet from being swiped away until the hold is released.
    func hold() -> Hold {
        let hold = Hold()
        holds.insert(hold)
        update()
        return hold
    }

    /// Gives a hold back. Once is enough; again does nothing.
    func release(_ hold: Hold) {
        holds.remove(hold)
        update()
    }

    private func update() {
        let locked = !holds.isEmpty
        if locked != isLocked {
            isLocked = locked
        }
    }
}
