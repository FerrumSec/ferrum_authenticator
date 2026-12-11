//
//  PrivacyCoverWindowTests.swift
//  FerrumAuthenticatorTests
//
//  FR-LK-3 / I8: the switcher-privacy cover used to be a SwiftUI overlay on
//  the root view, underneath every sheet and alert the app presents. These
//  tests exercise the real replacement — `WindowPrivacyCover`, a `UIWindow`
//  of its own — inside the host app's real window scene, and pin the
//  properties that make it a cover and not a hazard:
//
//  - it is visible, synchronously, the moment `raise` returns;
//  - it sits above `UIWindow.Level.alert`, so above anything presented;
//  - it never becomes the key window, so raising and lowering it leaves
//    the key window and the first responder alone;
//  - it follows the app's appearance setting;
//  - it is gone again after `lower`;
//  - it can tell when something presented is still underneath it.
//
//  What this cannot show is the app-switcher snapshot itself: that is an
//  on-device check.
//

import SwiftUI
import UIKit
import XCTest
@testable import FerrumAuthenticator

@MainActor
final class PrivacyCoverWindowTests: XCTestCase {

    /// A cover that is taken down again when the test ends, pass or fail,
    /// so no test can leave the host app covered.
    private func makeCover() -> WindowPrivacyCover {
        let cover = WindowPrivacyCover()
        addTeardownBlock { @MainActor in
            cover.lower()
        }
        return cover
    }

    /// A window of the test's own in the host scene, removed when the test
    /// ends.
    private func makeWindow(in scene: UIWindowScene, root: UIViewController) -> UIWindow {
        let window = UIWindow(windowScene: scene)
        window.rootViewController = root
        addTeardownBlock { @MainActor in
            root.dismiss(animated: false)
            window.isHidden = true
            window.windowScene = nil
        }
        return window
    }

    private func hostScene() throws -> UIWindowScene {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return try XCTUnwrap(scenes.first, "these tests need the host app's window scene")
    }

    /// Lets UIKit finish whatever it queued for the current turn.
    private func letUIKitSettle() {
        RunLoop.main.run(until: Date().addingTimeInterval(0.1))
    }

    /// Runs the main run loop until `condition` holds, or `timeout` passes.
    /// For what UIKit finishes on its own schedule: presenting and
    /// dismissing a sheet take a few tenths of a second even when not
    /// animated.
    @discardableResult
    private func waitUntil(timeout: TimeInterval = 3, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition(), Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        return condition()
    }

    func testRaisingPutsAVisibleWindowAboveTheAlertLevelSynchronously() throws {
        let scene = try hostScene()
        let cover = makeCover()
        XCTAssertFalse(cover.isRaised)
        XCTAssertTrue(cover.raisedWindows.isEmpty)

        cover.raise(appearance: .system)

        // No waiting, no run-loop turn: the system may snapshot as soon as
        // the resign-active handler returns.
        XCTAssertTrue(cover.isRaised)
        XCTAssertEqual(cover.raisedWindows.count, 1, "one cover for the app's one scene")
        let window = try XCTUnwrap(cover.raisedWindows.first)
        XCTAssertTrue(window.windowScene === scene)
        XCTAssertTrue(scene.windows.contains(window), "it is really in the scene, not just allocated")
        XCTAssertFalse(window.isHidden)
        XCTAssertGreaterThan(window.windowLevel.rawValue, UIWindow.Level.alert.rawValue)
        XCTAssertEqual(window.bounds.size, scene.coordinateSpace.bounds.size, "it must cover the whole scene")
    }

    func testTheCoverIsOpaqueAndHostsThePrivacyCard() throws {
        _ = try hostScene()
        let cover = makeCover()

        cover.raise(appearance: .system)

        let window = try XCTUnwrap(cover.raisedWindows.first)
        let background = try XCTUnwrap(
            window.backgroundColor,
            "an opaque colour of its own, so nothing shows through before SwiftUI has drawn"
        )
        XCTAssertEqual(background.cgColor.alpha, 1)
        XCTAssertTrue(window.rootViewController is UIHostingController<PrivacyOverlayView>)
    }

    func testRaisingAndLoweringNeverChangesTheKeyWindow() throws {
        let scene = try hostScene()
        let cover = makeCover()
        let keyBefore = scene.keyWindow

        cover.raise(appearance: .system)

        let window = try XCTUnwrap(cover.raisedWindows.first)
        XCTAssertFalse(window.canBecomeKey)
        XCTAssertFalse(window.isKeyWindow)
        XCTAssertTrue(scene.keyWindow === keyBefore)

        cover.lower()
        letUIKitSettle()

        XCTAssertTrue(scene.keyWindow === keyBefore, "taking the cover down must not move key status")
    }

    func testTheFirstResponderSurvivesTheCoverGoingUpAndComingDown() throws {
        // A text field being edited (the passphrase fields, the pasted
        // import text) must still be the first responder afterwards.
        let scene = try hostScene()
        let cover = makeCover()
        let hostKeyWindow = scene.keyWindow
        addTeardownBlock { @MainActor in
            hostKeyWindow?.makeKey()
        }
        let controller = UIViewController()
        let field = UITextField(frame: CGRect(x: 0, y: 0, width: 200, height: 44))
        controller.view.addSubview(field)
        let window = makeWindow(in: scene, root: controller)
        window.makeKeyAndVisible()
        try XCTSkipUnless(
            field.becomeFirstResponder(),
            "the host app could not make a text field first responder in this run"
        )

        cover.raise(appearance: .system)
        letUIKitSettle()
        XCTAssertTrue(field.isFirstResponder)
        XCTAssertTrue(window.isKeyWindow)

        cover.lower()
        letUIKitSettle()
        XCTAssertTrue(field.isFirstResponder)
        XCTAssertTrue(window.isKeyWindow)

        field.resignFirstResponder()
    }

    func testTheCoverFollowsTheAppsAppearanceSetting() throws {
        _ = try hostScene()
        let cover = makeCover()

        cover.raise(appearance: .dark)
        XCTAssertEqual(cover.raisedWindows.first?.overrideUserInterfaceStyle, .dark)
        cover.lower()

        cover.raise(appearance: .light)
        XCTAssertEqual(cover.raisedWindows.first?.overrideUserInterfaceStyle, .light)
        cover.lower()

        cover.raise(appearance: .system)
        XCTAssertEqual(cover.raisedWindows.first?.overrideUserInterfaceStyle, .unspecified)
    }

    func testRaisingTwiceDoesNotStackASecondWindow() throws {
        // Resign-active followed by did-enter-background raises it twice.
        _ = try hostScene()
        let cover = makeCover()

        cover.raise(appearance: .light)
        let first = try XCTUnwrap(cover.raisedWindows.first)
        cover.raise(appearance: .dark)

        XCTAssertEqual(cover.raisedWindows.count, 1)
        XCTAssertTrue(cover.raisedWindows.first === first)
        XCTAssertEqual(first.overrideUserInterfaceStyle, .dark)
    }

    func testLoweringRemovesTheWindowFromTheScene() throws {
        let scene = try hostScene()
        let cover = makeCover()

        cover.raise(appearance: .system)
        let window = try XCTUnwrap(cover.raisedWindows.first)
        cover.lower()

        XCTAssertFalse(cover.isRaised)
        XCTAssertTrue(cover.raisedWindows.isEmpty)
        XCTAssertTrue(window.isHidden)
        XCTAssertFalse(scene.windows.contains(window))

        // And it can go up again afterwards.
        cover.raise(appearance: .system)
        XCTAssertEqual(cover.raisedWindows.count, 1)
    }

    func testItReportsWhatIsStillPresentedUnderneathAndTakesItOffScreenAtOnce() throws {
        // A sheet presented from one of the app's windows — here a window
        // of the test's own, so the host app's real screen is left alone.
        let scene = try hostScene()
        let cover = makeCover()
        try XCTSkipIf(cover.hasModalContentBehindCover, "the host app is already presenting something")
        let presenter = UIViewController()
        let window = makeWindow(in: scene, root: presenter)
        window.isHidden = false
        letUIKitSettle()

        let sheet = UIViewController()
        presenter.present(sheet, animated: false)
        letUIKitSettle()
        try XCTSkipIf(presenter.presentedViewController == nil, "UIKit would not present in the host app in this run")

        cover.raise(appearance: .system)
        XCTAssertTrue(cover.hasModalContentBehindCover, "the sheet counts; the cover's own window must not hide it")

        cover.dismissModalContentBehindCover()

        // No waiting, no run-loop turn. UIKit takes a few tenths of a
        // second to finish removing a sheet even when told not to animate
        // (the sheet is still presented at this point, which is what made
        // an earlier version of this test fail) — so what makes it safe to
        // lower the cover is that the sheet cannot be seen any more.
        XCTAssertEqual(
            sheet.presentationController?.containerView?.isHidden, true,
            "the whole presentation — sheet, dimming, shadow — is off screen before the call returns"
        )
        XCTAssertEqual(sheet.viewIfLoaded?.isHidden, true)

        // And it really is removed shortly afterwards.
        XCTAssertTrue(waitUntil { !cover.hasModalContentBehindCover }, "UIKit completes the removal it was asked for")
        XCTAssertNil(presenter.presentedViewController)
    }

    func testASheetPresentedOverASheetIsTakenOffScreenAndRemovedToo() throws {
        // Settings is a sheet, and Export inside it presents again: each
        // presentation has a container of its own in the window.
        let scene = try hostScene()
        let cover = makeCover()
        try XCTSkipIf(cover.hasModalContentBehindCover, "the host app is already presenting something")
        let presenter = UIViewController()
        let window = makeWindow(in: scene, root: presenter)
        window.isHidden = false
        letUIKitSettle()

        let first = UIViewController()
        presenter.present(first, animated: false)
        try XCTSkipIf(
            !waitUntil { presenter.presentedViewController === first && !first.isBeingPresented },
            "UIKit would not present in the host app in this run"
        )
        let second = UIViewController()
        first.present(second, animated: false)
        try XCTSkipIf(
            !waitUntil { first.presentedViewController === second && !second.isBeingPresented },
            "UIKit would not present a second sheet in the host app in this run"
        )

        cover.raise(appearance: .system)
        cover.dismissModalContentBehindCover()

        XCTAssertEqual(first.presentationController?.containerView?.isHidden, true)
        XCTAssertEqual(
            second.presentationController?.containerView?.isHidden, true,
            "the sheet on top is the one that would be seen: it must be off screen at once as well"
        )

        XCTAssertTrue(waitUntil { !cover.hasModalContentBehindCover }, "UIKit completes the removal it was asked for")
        XCTAssertNil(presenter.presentedViewController)
    }

    func testTheCoversOwnWindowIsNeverCountedAsPresentedContent() throws {
        _ = try hostScene()
        let cover = makeCover()
        try XCTSkipIf(cover.hasModalContentBehindCover, "the host app is already presenting something")

        cover.raise(appearance: .system)

        XCTAssertFalse(cover.hasModalContentBehindCover)
    }
}
