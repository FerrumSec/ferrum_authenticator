//
//  ImportDesk.swift
//  FerrumAuthenticator
//
//  One import screen's own say in whether a link from another app waits
//  (`ImportActivity`) — and the one way that screen's import state is
//  changed.
//
//  The state is the screen's start gate (`ImportStartGate`; for the
//  scanned codes, `MigrationScan`, which has one inside). It used to live
//  in the view as a value. It lives here now, and can only be changed
//  through `update`, which tells `ImportActivity` what the screen holds in
//  the same step — not when the view is next drawn. A link is handed over
//  by whoever asks first after the flag drops, so the flag must never be
//  down between two states that both hold it.
//
//  What a screen holds a link for:
//
//  - its import call being in the core — while the screen is on the
//    display. A screen that has been left gives its call up (the backup's
//    import cancels its task), and holds nothing for it;
//  - its import waiting for the user's choices. The holder of the waiting
//    imports says the same; this screen keeps saying it so that nothing
//    drops in the step in which the choices end and their result becomes
//    this screen's to show;
//  - what came of its last import being on it: a result, or the core's
//    reason for none — until the screen is left, or the next import is
//    started from it.
//
//  **Left** is the screen going off the display for any reason but one:
//  its own choices screen having been pushed over it. From there it comes
//  back, and what the choices ended in is shown on it then. Anything else
//  — Back, its own "Done", the Settings sheet closing, another screen on
//  top — is the user having left it, and it holds nothing from then on.
//
//  A lock takes everything (`wipe`): the screens that are unlocked go with
//  it, and so does what they held. The link itself stays with
//  `DeepLinkCoordinator` and opens after the unlock.
//
//  If a desk goes without any of that having happened, what it said goes
//  with it (`deinit`).
//
//  **A desk announces what would be drawn differently, and nothing
//  else.** The scanner hands the screen every camera frame that has a
//  code in it, and the screen asks its desk each time whether to import
//  it — almost always to be told no. `state` is therefore not
//  `@Published`, which announces every write whether or not anything is
//  different: the desk compares, and announces only a state its screen
//  would draw differently (`ImportScreenState.isDrawnDifferently`). For
//  the scan that leaves out its own bookkeeping — when a code that was
//  put aside was last in view, which changes with every frame and is
//  drawn nowhere. (Review, 2026-12-13: as first written this redrew the
//  scanner screen for every frame of a code that was merely in view.)
//

import Combine
import Foundation
import SwiftUI

/// What an import screen's state has to say for a desk to keep
/// `ImportActivity` told. `Equatable`, so that a desk can tell a change
/// from a call that changed nothing.
protocol ImportScreenState: Equatable {
    /// An import this screen started is under way: from the moment it may
    /// no longer be started twice until its call has come back.
    var isImporting: Bool { get }
    /// An import this screen started is waiting for the user's choices.
    var isAwaitingChoices: Bool { get }
    /// What came of the last import this screen started is on it.
    var showsOutcome: Bool { get }
    /// The screen has been left: nothing of an import is on it any more.
    mutating func left()
    /// The vault has locked: an import that was waiting has gone with it,
    /// and so has everything that was on the screen.
    mutating func vaultLocked()
    /// Whether a screen drawn from this state would look different from
    /// one drawn from `other`. Unless a state says otherwise: whether the
    /// two differ at all.
    func isDrawnDifferently(from other: Self) -> Bool
}

extension ImportScreenState {
    func isDrawnDifferently(from other: Self) -> Bool {
        self != other
    }
}

@MainActor
final class ImportDesk<State: ImportScreenState>: ObservableObject, SecretHolder {
    /// The screen's import state. Read freely; changed only by `update`
    /// (and by the screen being left, or the vault locking). Announced to
    /// the screen by hand, when the screen would be drawn differently and
    /// only then (`set`).
    private(set) var state: State

    /// Whether the screen is on the display, as it last said.
    private var isOnScreen = false

    private let activity: ImportActivity
    private let name = UUID()

    init(_ state: State, activity: ImportActivity = .shared, registry: SecretHolderRegistry = .shared) {
        self.state = state
        self.activity = activity
        registry.register(self)
    }

    deinit {
        // Gone with its screen: whatever it still said goes with it.
        let activity = activity
        let name = name
        Task { @MainActor in
            activity.report(screen: name, holdsLinks: false)
        }
    }

    /// Whether a link is to wait for this screen now.
    var holdsLinks: Bool {
        state.isAwaitingChoices || state.showsOutcome || (state.isImporting && isOnScreen)
    }

    /// Changes the screen's import state — the one way — and tells
    /// `ImportActivity` what the screen holds after it, in the same step.
    @discardableResult
    func update<Answer>(_ change: (inout State) -> Answer) -> Answer {
        // Off the display with its own questions up, the screen is coming
        // back: what they end in is its to show. Off the display for any
        // other reason it has been left, and nothing that arrives for it
        // now is "on the screen".
        let comesBack = !isOnScreen && state.isAwaitingChoices
        var next = state
        let answer = change(&next)
        if !isOnScreen, !comesBack {
            next.left()
        }
        set(next)
        report()
        return answer
    }

    /// Takes `next` for the state, telling the screen — before it changes,
    /// as an `ObservableObject` does — if and only if the screen would be
    /// drawn differently from it.
    private func set(_ next: State) {
        if next.isDrawnDifferently(from: state) {
            objectWillChange.send()
        }
        state = next
    }

    /// The screen is on the display.
    func appeared() {
        isOnScreen = true
        report()
    }

    /// The screen has gone off the display. Behind its own questions it
    /// is coming back; otherwise it has been left.
    func disappeared() {
        isOnScreen = false
        if !state.isAwaitingChoices {
            var next = state
            next.left()
            set(next)
        }
        report()
    }

    /// The vault is locking (`SecretHolder`; there is nothing secret here,
    /// and this is the one list of what a lock has to reach). The screen
    /// goes with the lock, and holds nothing from now on.
    func wipe() {
        isOnScreen = false
        var next = state
        next.vaultLocked()
        set(next)
        report()
    }

    private func report() {
        activity.report(screen: name, holdsLinks: holdsLinks)
    }
}

extension View {
    /// Keeps `desk` told of this screen coming on and going off the
    /// display.
    func attended<State>(by desk: ImportDesk<State>) -> some View {
        onAppear { desk.appeared() }
            .onDisappear { desk.disappeared() }
    }
}
