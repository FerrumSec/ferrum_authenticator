//
//  ImportChoicesPathTests.swift
//  FerrumAuthenticatorTests
//
//  The choices screen and the navigation path it is pushed onto
//  (`ImportChoicesPath.swift`), on the path value itself — no view, no
//  device. Held here:
//
//  - a route is found by its token, wherever it is in the path: on top,
//    covered, or not there;
//  - it is taken off only when it is the last thing in the path, and then
//    nothing else is — a screen pushed over the choices is not popped
//    with it, and a path it is not on top of is left exactly as it was;
//  - the two sequences found in review (2026-12-12) in which the screen
//    used to pop one that was not its own, played through on a path with
//    the holder's decisions (`WaitingImports`): a swipe back from Confirm
//    entry that has only begun, and a resolve that comes back while the
//    choices screen is covered.
//
//  All of it rests on one property of `NavigationPath`: two paths are
//  equal exactly when they hold equal things in the same order. That is
//  checked first, since the path cannot be looked into.
//

import SwiftUI
import XCTest
@testable import FerrumAuthenticator

final class ImportChoicesPathTests: XCTestCase {

    private func route() -> ImportChoicesRoute {
        ImportChoicesRoute(token: SecretToken())
    }

    /// A path as it is when Import was reached from the code list: the
    /// Import screen, one of its sources — and whatever `more` adds.
    private func path(_ more: any Hashable...) -> NavigationPath {
        var path = NavigationPath()
        path.append(BackupFlowRoute.importFlow)
        path.append("a source screen")
        for element in more {
            path.append(element)
        }
        return path
    }

    // MARK: What the rest stands on

    func testTwoPathsAreEqualExactlyWhenTheyHoldEqualThingsInTheSameOrder() {
        let mine = route()
        XCTAssertEqual(path(mine), path(mine))
        XCTAssertEqual(path(mine, "Confirm entry"), path(mine, "Confirm entry"))
        XCTAssertNotEqual(path(mine), path(route()), "another import's route is another thing")
        XCTAssertNotEqual(path(mine), path(mine, "Confirm entry"))
        XCTAssertNotEqual(path(mine, "Confirm entry"), path("Confirm entry", mine))
        XCTAssertNotEqual(path(mine), path("a string"), "nor is something of another type")
        XCTAssertNotEqual(path(mine), path())
        XCTAssertEqual(path(), path())
        // Two routes are equal only by their tokens.
        XCTAssertEqual(mine, ImportChoicesRoute(token: mine.token))
        XCTAssertNotEqual(mine, route())
    }

    // MARK: Where a route is

    func testARouteIsFoundByItsTokenWhereverItIsInThePath() {
        let mine = route()
        let other = route()

        XCTAssertEqual(path(mine).place(of: mine), .onTop)
        XCTAssertEqual(path(mine, "Confirm entry").place(of: mine), .covered)
        XCTAssertEqual(path(mine, "Confirm entry", 7, other).place(of: mine), .covered, "however much is over it")
        XCTAssertEqual(path(other, mine).place(of: mine), .onTop)
        XCTAssertEqual(path(other, mine).place(of: other), .covered)

        XCTAssertEqual(path().place(of: mine), .absent)
        XCTAssertEqual(path(other).place(of: mine), .absent, "another import's screen is not this one")
        XCTAssertEqual(path("Confirm entry").place(of: mine), .absent)
        XCTAssertEqual(NavigationPath().place(of: mine), .absent)

        // A route alone in a path, and first in one.
        var alone = NavigationPath()
        alone.append(mine)
        XCTAssertEqual(alone.place(of: mine), .onTop)
        alone.append("over it")
        XCTAssertEqual(alone.place(of: mine), .covered)

        // Looking does not change the path.
        let looked = path(mine, "Confirm entry")
        _ = looked.place(of: mine)
        _ = looked.place(of: other)
        XCTAssertEqual(looked, path(mine, "Confirm entry"))
        XCTAssertEqual(looked.count, 4)
    }

    // MARK: Taking it off

    func testARouteOnTopIsTakenOffAndNothingElse() {
        let mine = route()
        var onTop = path(mine)
        XCTAssertTrue(onTop.removeIfOnTop(mine))
        XCTAssertEqual(onTop, path(), "back on the screen that started the import")
        // Once.
        XCTAssertFalse(onTop.removeIfOnTop(mine))
        XCTAssertEqual(onTop, path())
    }

    func testARouteThatIsNotOnTopIsLeftWhereItIsAndSoIsEverythingElse() {
        let mine = route()
        let other = route()
        let unchanged: [NavigationPath] = [
            // Covered: what is over it is not this screen's to pop.
            path(mine, "Confirm entry"),
            path(mine, other),
            // Not there.
            path(),
            path(other),
            path("Confirm entry"),
            NavigationPath(),
        ]
        for original in unchanged {
            var changed = original
            XCTAssertFalse(changed.removeIfOnTop(mine))
            XCTAssertEqual(changed, original)
            XCTAssertEqual(changed.count, original.count)
        }
    }

    func testOfTwoImportsScreensEachTakesOffOnlyItsOwn() {
        let first = route()
        let second = route()
        var both = path(first, second)
        XCTAssertFalse(both.removeIfOnTop(first), "the first is covered by the second")
        XCTAssertTrue(both.removeIfOnTop(second))
        XCTAssertEqual(both, path(first))
        XCTAssertTrue(both.removeIfOnTop(first))
        XCTAssertEqual(both, path())
    }

    // MARK: A screen an import is started from leaves by its own routes

    /// The path with Import reached from the code list, and `screen` shown
    /// as `ImportView` and `ThirdPartyImportView` push it.
    private func path(showing screen: ImportSourceScreen) -> NavigationPath {
        var path = NavigationPath()
        path.append(BackupFlowRoute.importFlow)
        for route in screen.routes {
            path.append(route)
        }
        return path
    }

    private var importList: NavigationPath {
        var path = NavigationPath()
        path.append(BackupFlowRoute.importFlow)
        return path
    }

    private let everySourceScreen: [ImportSourceScreen] = [
        .ferrumVault, .googleMigration, .cxf, .plainList, .otherApp(.aegis), .otherApp(.twofas), .otherApp(.proton), .ente,
    ]

    func testEachSourceScreenSitsOnTheRoutesThatArePushedToShowIt() {
        // One level under the Import list, pushed by `ImportView`…
        XCTAssertEqual(ImportSourceScreen.ferrumVault.routes.map { AnyHashable($0) }, [AnyHashable(ImportRoute.ferrumVault)])
        XCTAssertEqual(
            ImportSourceScreen.googleMigration.routes.map { AnyHashable($0) }, [AnyHashable(ImportRoute.googleMigration)]
        )
        XCTAssertEqual(ImportSourceScreen.cxf.routes.map { AnyHashable($0) }, [AnyHashable(ImportRoute.cxf)])
        XCTAssertEqual(ImportSourceScreen.plainList.routes.map { AnyHashable($0) }, [AnyHashable(ImportRoute.plainList)])
        // …or two: "Other authenticator apps", then the app.
        for source in ThirdPartySource.allCases {
            XCTAssertEqual(
                ImportSourceScreen.otherApp(source).routes.map { AnyHashable($0) },
                [AnyHashable(ImportRoute.otherApps), AnyHashable(ThirdPartyRoute.source(source))], "\(source)"
            )
        }
        XCTAssertEqual(
            ImportSourceScreen.ente.routes.map { AnyHashable($0) },
            [AnyHashable(ImportRoute.otherApps), AnyHashable(ThirdPartyRoute.ente)]
        )
        // No two of them sit on the same routes.
        let all = everySourceScreen.map { screen in screen.routes.map { AnyHashable($0) } }
        XCTAssertEqual(Set(all).count, everySourceScreen.count)
    }

    func testDoneOnASourceScreenGoesBackToTheImportListAndNoFurther() {
        for screen in everySourceScreen {
            var path = path(showing: screen)
            XCTAssertEqual(path.count, 1 + screen.routes.count)
            XCTAssertTrue(path.leave(screen), "\(screen)")
            XCTAssertEqual(path, importList, "\(screen)")
            // Once: a second "Done" takes nothing more off.
            XCTAssertFalse(path.leave(screen), "\(screen)")
            XCTAssertEqual(path, importList, "\(screen)")
        }
    }

    func testDoneOnASourceScreenThatIsNotOnTopTakesNothingOff() {
        // Review, 2026-12-13: the Google scanner's "Done" took "the last
        // element" off the path — and a moment after a scanned code asked,
        // that was the choices screen's route.
        let choices = route()
        for screen in everySourceScreen {
            var covered = path(showing: screen)
            covered.append(choices)
            let before = covered
            XCTAssertFalse(covered.leave(screen), "\(screen)")
            XCTAssertEqual(covered, before, "the choices screen is not popped: \(screen)")
            XCTAssertEqual(covered.place(of: choices), .onTop)

            // Nor is Confirm entry, pushed by a link from another app.
            var underALink = path(showing: screen)
            underALink.append("Confirm entry")
            let beforeTheTap = underALink
            XCTAssertFalse(underALink.leave(screen), "\(screen)")
            XCTAssertEqual(underALink, beforeTheTap)

            // And a screen that is not this one is not left by this one's
            // "Done".
            for other in everySourceScreen where other != screen {
                var theirs = path(showing: other)
                let untouched = theirs
                XCTAssertFalse(theirs.leave(screen), "\(screen) from \(other)")
                XCTAssertEqual(theirs, untouched)
            }
        }
        var empty = NavigationPath()
        XCTAssertFalse(empty.leave(.plainList))
        XCTAssertTrue(empty.isEmpty)
    }

    func testRoutesAreTakenOffOnlyAsAWholeAndInTheirOrder() {
        let aegis = ImportSourceScreen.otherApp(.aegis)
        // Only the last of the two is there.
        var half = importList
        half.append(ThirdPartyRoute.source(.aegis))
        let halfBefore = half
        XCTAssertFalse(half.leave(aegis))
        XCTAssertEqual(half, halfBefore)
        // Both, the wrong way round.
        var reversed = importList
        reversed.append(ThirdPartyRoute.source(.aegis))
        reversed.append(ImportRoute.otherApps)
        let reversedBefore = reversed
        XCTAssertFalse(reversed.leave(aegis))
        XCTAssertEqual(reversed, reversedBefore)
        // Another app's screen under "Other authenticator apps".
        var proton = path(showing: .otherApp(.proton))
        let protonBefore = proton
        XCTAssertFalse(proton.leave(aegis))
        XCTAssertEqual(proton, protonBefore)
        // Nothing to take off is nothing taken off.
        var path = path(showing: aegis)
        XCTAssertFalse(path.removeIfOnTop(these: []))
        XCTAssertFalse(path.ends(with: []))
        XCTAssertEqual(path, self.path(showing: aegis))
        XCTAssertTrue(path.ends(with: aegis.routes))
        XCTAssertTrue(path.ends(with: [ThirdPartyRoute.source(.aegis)]))
        XCTAssertFalse(path.ends(with: [ImportRoute.otherApps]))
    }

    @MainActor
    func testAStrayDoneOnTheScannerLeavesTheChoicesScreenWhereItIs() {
        // The sequence itself, on a path: a scanned code asks, its
        // choices screen is pushed, and a "Done" tapped a moment earlier
        // arrives. The scanner says it may not finish; and were it asked
        // to leave all the same, its own route is not on top.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        var heard: [ImportChoicesEnd] = []
        var scan = MigrationScan()
        var path = path(showing: .googleMigration)
        XCTAssertTrue(scan.begin(111, at: Date()))
        scan.asked(111, MigrationScan.Findings(unsupported: 0, batchIndex: 0, batchSize: 1))
        let route = ask(waiting, onto: &path) { heard.append($0) }
        let pushed = path

        XCTAssertFalse(scan.mayFinish)
        XCTAssertFalse(path.leave(.googleMigration))

        XCTAssertEqual(path, pushed)
        XCTAssertEqual(path.place(of: route), .onTop)
        waiting.settleAll(in: path)
        XCTAssertEqual(waiting.phase(of: route.token), .choosing, "the import is still there to be answered")
        XCTAssertEqual(heard, [])
    }

    // MARK: The two sequences from review, on a path

    /// An import held as an import screen holds it, with its route pushed
    /// onto `path`.
    @MainActor
    private func ask(
        _ waiting: WaitingImports, onto path: inout NavigationPath, heard: @escaping @MainActor (ImportChoicesEnd) -> Void
    ) -> ImportChoicesRoute {
        let settings = FfiConflictSettings(otpType: .totp, algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil)
        let conflict = FfiImportConflict(
            entryId: "x", issuer: "Demo Cloud", account: "alex-dev", onPhone: settings, inFile: settings,
            differs: [.note], fileNote: "n"
        )
        let token = waiting.hold(
            WaitingImport(importId: 1, conflicts: [conflict], rest: FfiImportForecast(toAdd: 0, toSkip: 0), onEnd: heard),
            dropInCore: {}
        )
        let route = ImportChoicesRoute(token: token)
        path.append(route)
        return route
    }

    /// What the screen does with what it is told.
    private func act(on settle: WaitingImports.Settle, _ route: ImportChoicesRoute, in path: inout NavigationPath) {
        if settle == .removeOwnRoute {
            path.removeIfOnTop(route)
        }
    }

    @MainActor
    func testASwipeBackFromConfirmEntryThatIsLetGoOfLeavesBothScreensInThePath() {
        // Trigger A. Confirm entry was pushed over the choices; the user
        // starts to swipe back, the choices screen appears under it — and
        // the swipe is let go of. Both screens used to be popped.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        var heard: [ImportChoicesEnd] = []
        var path = path()
        let route = ask(waiting, onto: &path) { heard.append($0) }
        act(on: waiting.appeared(route.token, place: path.place(of: route)), route, in: &path)

        path.append("Confirm entry")
        act(on: waiting.settle(route.token, place: path.place(of: route)), route, in: &path)
        act(on: waiting.disappeared(route.token, place: path.place(of: route)), route, in: &path)
        let covered = path

        // The swipe begins: the choices screen is on screen, and the path
        // still has Confirm entry in it.
        act(on: waiting.appeared(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertEqual(path, covered, "nothing is popped")
        XCTAssertEqual(heard, [], "and nothing is said")
        // …and is let go of.
        act(on: waiting.disappeared(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertEqual(path, covered)
        XCTAssertEqual(heard, [])

        // Carried through the next time: the stack takes Confirm entry
        // off, and only then does the choices screen go — its own route,
        // and no more.
        act(on: waiting.appeared(route.token, place: path.place(of: route)), route, in: &path)
        path.removeLast()
        act(on: waiting.settle(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertEqual(path, self.path(), "on the screen that started the import")
        XCTAssertEqual(heard, [.failed("This import was interrupted. Import the file again.")])
    }

    @MainActor
    func testAResolveThatComesBackWhileTheScreenIsCoveredPopsNothingThatIsNotItsOwn() {
        // Trigger B. The screen is covered while the import is being
        // carried out; the result arrives. It used to pop "back to where
        // it was": Confirm entry, and itself.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        var heard: [ImportChoicesEnd] = []
        var path = path()
        let route = ask(waiting, onto: &path) { heard.append($0) }
        act(on: waiting.appeared(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertTrue(waiting.beginResolve(route.token))

        path.append("Confirm entry")
        act(on: waiting.settle(route.token, place: path.place(of: route)), route, in: &path)
        act(on: waiting.disappeared(route.token, place: path.place(of: route)), route, in: &path)
        let covered = path

        let report = FfiMergeReport(added: 1, updated: 0, skipped: 0)
        waiting.resolved(route.token, .success(report))
        act(on: waiting.settle(route.token, place: path.place(of: route)), route, in: &path)

        XCTAssertEqual(heard, [.imported(report)], "the screen that started the import has its result")
        XCTAssertEqual(path, covered, "Confirm entry is where it was, and so is everything under it")

        // Back from Confirm entry: the choices screen has nothing left to
        // ask and goes, by its own route.
        path.removeLast()
        act(on: waiting.appeared(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertEqual(path, self.path())
        // And had the path been reset instead, there is nothing of its to
        // take off, and nothing is.
        var reset = NavigationPath()
        XCTAssertFalse(reset.removeIfOnTop(route))
        XCTAssertTrue(reset.isEmpty)
    }

    @MainActor
    func testAnImportThatIsCarriedOutOnTopGoesBackExactlyOneScreen() {
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        var heard: [ImportChoicesEnd] = []
        var path = path()
        let route = ask(waiting, onto: &path) { heard.append($0) }
        act(on: waiting.appeared(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertTrue(waiting.beginResolve(route.token))
        waiting.resolved(route.token, .success(FfiMergeReport(added: 2, updated: 0, skipped: 0)))

        act(on: waiting.settle(route.token, place: path.place(of: route)), route, in: &path)

        XCTAssertEqual(path, self.path())
        XCTAssertEqual(heard.count, 1)
        // The path's change and the screen's going are settled too, and
        // change nothing more.
        act(on: waiting.settle(route.token, place: path.place(of: route)), route, in: &path)
        act(on: waiting.disappeared(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertEqual(path, self.path())
        XCTAssertEqual(waiting.count, 0)
    }

    @MainActor
    func testAStartingScreenThatPoppedFurtherItselfIsNotPoppedAgain() {
        // The screen that started the import may go back itself when it
        // is told how the import ended. Whatever it left is then not the
        // choices screen's to take off.
        let waiting = WaitingImports(registry: SecretHolderRegistry())
        var path = path()
        let box = PathHolder()
        let route = ask(waiting, onto: &path) { _ in box.poppedByStartingScreen = true }
        act(on: waiting.appeared(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertTrue(waiting.beginResolve(route.token))

        waiting.resolved(route.token, .success(FfiMergeReport(added: 1, updated: 0, skipped: 0)))
        XCTAssertTrue(box.poppedByStartingScreen)
        // What the starting screen did: back to the Import list.
        path.removeLast(2)
        let left = path

        act(on: waiting.settle(route.token, place: path.place(of: route)), route, in: &path)
        XCTAssertEqual(path, left)
        XCTAssertEqual(path.count, 1)
    }

    @MainActor
    private final class PathHolder {
        var poppedByStartingScreen = false
    }
}
