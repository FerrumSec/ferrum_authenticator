//
//  ImportActivity.swift
//  FerrumAuthenticator
//
//  Whether an import is at a point that something outside the Import
//  screens has to wait for — the one thing about imports that anything
//  else in the app needs to know.
//
//  What needs to know is the opening of an `otpauth://` link from another
//  app (owner's decision, 2026-12-13: "hold the link"). A link lands on
//  Confirm entry wherever the user is, and Confirm entry goes on top. So
//  a link waits — as it waits behind the Lock screen — while any of three
//  things is so, the same three as on Android
//  (`ImportChoicesController.holdsLinks`):
//
//  - **an import call is in the core.** Its answer — a result to show, or
//    questions to ask — has no other screen to arrive on. (The backup's
//    import leaves the main actor for its key derivation; its screen
//    gives the call up when it is covered.)
//  - **the questions are up**, or their answers are being carried out.
//    Confirm entry on top of them would cover the choices screen, and
//    that ends the import.
//  - **what came of an import is on the screen that started it** — its
//    result, or why it could not be carried out; of an import that went
//    straight in as much as of one that asked first. Covered at once, it
//    would never be seen.
//
//  The link is handed over when the questions are backed out of, or when
//  the screen showing what came of the import is left
//  (`DeepLinkCoordinator`).
//
//  **It does not wait for the shell's own reading of a picked file**, nor
//  for the camera: nothing has reached the core then. (On iOS that
//  reading happens within the one step that then calls the core, so there
//  is no moment in it at which a link could be handed over at all: what a
//  link finds when that step is over is a file that could not be read —
//  nothing held — or one of the three above. And while the system's file
//  picker is up a link does wait, though not for this: Confirm entry
//  could not be seen underneath it — `CodeListCovers`.)
//
//  Two kinds of reporter, each for its own part:
//
//  - the holder of the waiting imports (`WaitingImports`), for the
//    questions — every change of what it holds;
//  - each screen an import is started from (`ImportDesk`), for its call
//    and for what came of it.
//
//  One flag. Nothing of an import is here: no id, no question, no name —
//  so there is nothing to wipe on a lock (the reporters withdraw what they
//  said: `WaitingImports.wipe`, `ImportDesk.wipe`), and nothing that could
//  survive a restart. There is one vault per process, and so one of these
//  (`shared`); tests make their own.
//

import Combine
import Foundation

@MainActor
final class ImportActivity: ObservableObject {
    static let shared = ImportActivity()

    /// A link from another app waits while this is so: an import call is
    /// in the core, questions are up or being carried out, or what came of
    /// an import is on the screen that started it.
    @Published private(set) var holdsLinks = false

    /// The holders that have an import whose questions are not done.
    private var holdersWithQuestions: Set<UUID> = []
    /// The screens that have a call in the core or show what came of one.
    private var screensHolding: Set<UUID> = []

    init() {}

    /// A holder says whether it holds an import whose questions are not
    /// done. `holder` is that holder's own name for itself.
    func report(_ holder: UUID, hasQuestions: Bool) {
        if hasQuestions {
            holdersWithQuestions.insert(holder)
        } else {
            holdersWithQuestions.remove(holder)
        }
        settle()
    }

    /// A screen an import is started from says whether a link is to wait
    /// for it (`ImportDesk.holdsLinks`). `screen` is that screen's own
    /// name for itself.
    func report(screen: UUID, holdsLinks holds: Bool) {
        if holds {
            screensHolding.insert(screen)
        } else {
            screensHolding.remove(screen)
        }
        settle()
    }

    private func settle() {
        let holds = !holdersWithQuestions.isEmpty || !screensHolding.isEmpty
        if holds != holdsLinks {
            holdsLinks = holds
        }
    }
}
