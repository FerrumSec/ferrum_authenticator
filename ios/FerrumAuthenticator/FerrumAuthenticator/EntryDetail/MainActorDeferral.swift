//
//  MainActorDeferral.swift
//  FerrumAuthenticator
//
//  Bug fix (Favourite toggle hang): `EntryDetailView`'s Favourite `Toggle`
//  used to call `session.setFavorite` — which mutates `VaultSession`'s
//  `@Published var entries` via `refreshEntries()` — synchronously from
//  inside the `Toggle`'s own `Binding(get:set:)` setter. SwiftUI invokes
//  that setter mid-gesture, inside the same update pass driving the
//  Toggle's own implicit spring animation; publishing an `ObservableObject`
//  change from within that pass is a known SwiftUI/Combine reentrancy
//  trap ("Publishing changes from within view updates is not allowed").
//  On a real device/Simulator this didn't just log a warning — paired with
//  this screen's `GeometryReader`-based progress bar (`codeCard`), it
//  turned into a view update that never converged: the Favourite mutation
//  itself reached the Rust core and persisted (confirmed by a force-
//  restart showing the correct favorited state), but the view hierarchy
//  kept re-deriving and re-updating afterward and the UI never became
//  responsive again — exactly the frozen, mid-interpolation knob reported.
//
//  `run(_:)` below is the fix, pulled out as a plain, unit-testable
//  function rather than logic only reachable by actually tapping a hosted
//  `Toggle` — same reasoning as `HotpGenerateControl`/`EntryReorder`'s own
//  header notes: it schedules `action` on a freshly created `Task` bound
//  to the main actor instead of running it inline, so by the time `action`
//  actually runs, the call stack that scheduled it (the Toggle's own
//  gesture-driven transaction) has already returned and SwiftUI is no
//  longer mid-update — publishing `entries` at that point is safe again.
//

import Foundation

enum MainActorDeferral {
    /// Schedules `action` to run on the main actor on a later run-loop
    /// turn — after the caller's own synchronous call stack has already
    /// unwound — rather than running it inline. See this file's header for
    /// why that distinction is the actual fix, not just a style choice.
    @MainActor
    static func run(_ action: @escaping @MainActor () -> Void) {
        Task { @MainActor in
            action()
        }
    }
}
