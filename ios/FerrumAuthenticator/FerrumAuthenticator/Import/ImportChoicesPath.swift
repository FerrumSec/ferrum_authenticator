//
//  ImportChoicesPath.swift
//  FerrumAuthenticator
//
//  The choices screen and the navigation path: how its route is pushed,
//  where it is found, and how it is taken off again.
//
//  The path is shared with whichever stack pushed Import, and other things
//  are pushed onto it without asking — an `otpauth://` link opened from
//  another app puts Confirm entry on top of whatever is there. So nothing
//  about the choices screen's place in it is worked out by counting.
//  Until 2026-12-12 it was: the screen remembered how deep the path had
//  been when it appeared and popped "back to there", which could take a
//  screen that was not its own with it (Confirm entry, over a choices
//  screen whose import had ended), and did nothing at all for a screen
//  that was pushed and never appeared.
//
//  **By identity instead.** A route carries its import's token and nothing
//  else, and two routes are equal only if their tokens are. A
//  `NavigationPath` cannot be looked into, but two paths can be compared,
//  and that is enough: the last thing in a path is this route exactly when
//  replacing the last thing with this route leaves the path equal to what
//  it was. From that: where the route is (`place(of:)`), and taking it off
//  only if it is the last thing there (`removeIfOnTop`) — never anything
//  else, and never anything if it is not where it is expected.
//
//  The same goes for the screens an import is started from. Their "Done"
//  used to take "the last element" off the path, whatever it was; it
//  takes off that screen's own routes or nothing (`leave(_:)`,
//  `ImportSourceScreen`).
//
//  No view here. `NavigationPath` is a value; this is tested on the value,
//  without a device (`ImportChoicesPathTests`).
//

import SwiftUI

extension NavigationPath {
    /// Whether the path ends with exactly these things, in this order.
    /// (For one thing: whether it is the last thing in the path.)
    func ends(with routes: [any Hashable]) -> Bool {
        guard !routes.isEmpty, count >= routes.count else { return false }
        var rebuilt = self
        rebuilt.removeLast(routes.count)
        for route in routes {
            rebuilt.append(route)
        }
        return rebuilt == self
    }

    /// Takes `routes` off the path if — and only if — they are the last
    /// things in it, in that order. Anything else is left exactly as it
    /// is: a screen pushed over this one is not this one's to pop, and a
    /// route that is no longer there has nothing to be taken off.
    @discardableResult
    mutating func removeIfOnTop(these routes: [any Hashable]) -> Bool {
        guard ends(with: routes) else { return false }
        removeLast(routes.count)
        return true
    }

    /// Where `route` is in the path.
    func place(of route: ImportChoicesRoute) -> ImportRoutePlace {
        var rest = self
        var onTop = true
        while !rest.isEmpty {
            if rest.ends(with: [route]) {
                return onTop ? .onTop : .covered
            }
            rest.removeLast()
            onTop = false
        }
        return .absent
    }

    /// Takes a choices screen's route off the path if — and only if — it
    /// is the last thing in it.
    @discardableResult
    mutating func removeIfOnTop(_ route: ImportChoicesRoute) -> Bool {
        removeIfOnTop(these: [route])
    }

    /// "Done" on an import source's screen: back to the Import list, by
    /// taking off that screen's own routes — and nothing at all if they
    /// are not the last things in the path. A "Done" that was tapped a
    /// moment before something else was pushed (the choices screen, for a
    /// scanned code that asks; Confirm entry, for a link opened from
    /// another app) used to pop whatever had become the last element.
    @discardableResult
    mutating func leave(_ screen: ImportSourceScreen) -> Bool {
        removeIfOnTop(these: screen.routes)
    }
}

extension WaitingImports {
    /// Shows the choices screen for an import that asked: holds what the
    /// shell needs of it — together with the way to tell the core to drop
    /// it, in the opening of the vault it belongs to — and pushes the
    /// screen, by token. `onEnd` is told how it ended, once.
    ///
    /// From here on the import is this holder's to see dropped. It does
    /// not depend on the screen that is being pushed ever appearing.
    ///
    /// `onEnd` should capture bindings, not the view that starts the
    /// import: it is kept by this holder for as long as the import waits.
    @discardableResult
    func ask(
        importId: UInt64,
        conflicts: [FfiImportConflict],
        rest: FfiImportForecast,
        in session: VaultSession,
        path: Binding<NavigationPath>,
        onEnd: @escaping @MainActor (ImportChoicesEnd) -> Void
    ) -> SecretToken {
        let token = hold(
            WaitingImport(importId: importId, conflicts: conflicts, rest: rest, onEnd: onEnd),
            dropInCore: session.dropOfImport(importId)
        )
        path.wrappedValue.append(ImportChoicesRoute(token: token))
        return token
    }

    /// Settles every import held against `path` — including one whose
    /// screen never appeared, which nothing else would reach.
    func settleAll(in path: NavigationPath) {
        settleAll { token in path.place(of: ImportChoicesRoute(token: token)) }
    }
}

extension View {
    /// Keeps `waitingImports` settled against `path` from this view: every
    /// time the path changes, and every time what the holder holds
    /// changes.
    ///
    /// The second is not a refinement of the first. A route that is
    /// pushed and taken off again before anything is drawn leaves the
    /// path exactly as it was: a watcher of the path is told of nothing,
    /// and the screen the route was for never existed, so none of its own
    /// hooks run. Only the holder shows that anything happened.
    ///
    /// Applied by `ImportView`, which owns the holder, and by every screen
    /// an import is started from: a view is only sure to be told of a
    /// change while it is the one on screen, and in the case above that is
    /// the screen that started the import. Settling twice changes nothing
    /// more (`WaitingImports.settle`).
    func settlingImports(_ waitingImports: WaitingImports, in path: Binding<NavigationPath>) -> some View {
        modifier(SettlesWaitingImports(waitingImports: waitingImports, path: path))
    }
}

private struct SettlesWaitingImports: ViewModifier {
    @ObservedObject var waitingImports: WaitingImports
    @Binding var path: NavigationPath

    func body(content: Content) -> some View {
        content
            .onChange(of: path) { _, newPath in
                waitingImports.settleAll(in: newPath)
            }
            .onChange(of: waitingImports.contents) { _, _ in
                waitingImports.settleAll(in: path)
            }
    }
}
