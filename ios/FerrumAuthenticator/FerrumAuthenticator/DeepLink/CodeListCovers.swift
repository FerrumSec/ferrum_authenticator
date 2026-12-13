//
//  CodeListCovers.swift
//  FerrumAuthenticator
//
//  Whether something this app has put up is covering the code list's
//  stack of screens — which is where a link from another app lands.
//
//  `CodeListView` opens a link by pushing Confirm entry onto its own
//  stack. If Settings is up, or a sheet over one of the stack's screens,
//  or the system's file picker, that push happens *underneath*: the user
//  sees nothing, and the link has by then left `DeepLinkCoordinator`
//  (which a lock keeps) for the pending drafts (which a lock wipes). A
//  lock at that moment — "Immediately" locks on every departure — and the
//  link was gone without ever having been shown (review, 2026-12-13).
//
//  So a link is taken only when Confirm entry can be seen: it waits while
//  anything listed here is up, and is handed over when the last of them
//  goes (`DeepLinkCoordinator`). What is listed: the Settings sheet; Entry
//  detail's Edit and Show-QR sheets; the plain-text export sheet; and the
//  system's pickers for a file to import and a place to save an export —
//  every `.sheet`, `.fileImporter` and `.fileExporter` on the stack, each
//  by `coveringTheCodeList(while:)` beside it.
//
//  Not listed, and so not waited for: an alert or a confirmation dialog
//  (short-lived, and a push under one is seen as soon as it is answered),
//  and the system's own prompts.
//
//  One flag and a set of names that mean nothing. A lock leaves it as it
//  is, and what it says may then be stale — the screens that said it are
//  gone. The next code list to come on the display clears it
//  (`codeListAppeared`): nothing an earlier one had over it can still be
//  up. There is one code list per process, and so one of these
//  (`shared`); tests make their own.
//

import Combine
import SwiftUI

@MainActor
final class CodeListCovers: ObservableObject {
    static let shared = CodeListCovers()

    /// Something is up over the code list's stack: Confirm entry, pushed
    /// now, could not be seen.
    @Published private(set) var anyIsUp = false

    private var up: Set<UUID> = []

    init() {}

    /// A cover says whether it is up. `cover` is its own name for itself.
    func report(_ cover: UUID, isUp: Bool) {
        if isUp {
            up.insert(cover)
        } else {
            up.remove(cover)
        }
        settle()
    }

    /// A code list has just come on the display — at launch, or after an
    /// unlock. Whatever an earlier one had over it went with it.
    func codeListAppeared() {
        up = []
        settle()
    }

    private func settle() {
        let any = !up.isEmpty
        if any != anyIsUp {
            anyIsUp = any
        }
    }
}

extension View {
    /// Says that this view has something up over the code list's stack
    /// for as long as `isUp` — the flag its `.sheet`, `.fileImporter` or
    /// `.fileExporter` is presented by. A link from another app waits for
    /// it to go (`CodeListCovers`).
    func coveringTheCodeList(while isUp: Bool, in covers: CodeListCovers = .shared) -> some View {
        modifier(CoversTheCodeList(isUp: isUp, covers: covers))
    }
}

private struct CoversTheCodeList: ViewModifier {
    let isUp: Bool
    let covers: CodeListCovers
    @State private var name = UUID()

    func body(content: Content) -> some View {
        content
            .onChange(of: isUp, initial: true) { _, isUp in
                covers.report(name, isUp: isUp)
            }
            // The view that put it up has gone, and what it put up with
            // it.
            .onDisappear {
                covers.report(name, isUp: false)
            }
    }
}
