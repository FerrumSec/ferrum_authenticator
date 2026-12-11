//
//  PrivacyCoverWindow.swift
//  FerrumAuthenticator
//
//  FR-LK-3 / I8: the app-switcher privacy cover, in a window of its own.
//
//  The cover used to be a SwiftUI `.overlay` on `RootView`. Sheets and
//  alerts are presented *above* the view that presents them, so that
//  overlay sat underneath every one of them: the seed QR sheet, the edit
//  sheet, Settings (and with it Export and Import, including the pasted
//  `otpauth://` text in the plain-list importer) and every alert were left
//  in the app-switcher snapshot. A `UIWindow` at a level above
//  `UIWindow.Level.alert` is above anything the app can present.
//
//  The window shows the same `PrivacyOverlayView` as before, follows the
//  app's appearance setting, and never becomes the key window — so putting
//  it up and taking it down leaves the key window and the first responder
//  (and with it the keyboard) exactly where they were.
//
//  Residual, unchanged from before and inherent to iOS: this blanks the
//  switcher snapshot, it does not block screenshots (PRD threat T-05).
//

import SwiftUI
import UIKit

final class PrivacyCoverWindow: UIWindow {
    /// Above `.alert`, the highest level anything presented by this app
    /// (sheets, alerts, the system file pickers hosted in its windows)
    /// reaches.
    static let coverLevel = UIWindow.Level(rawValue: UIWindow.Level.alert.rawValue + 1)

    /// The cover must never take key status: a window that was never key
    /// cannot hand it on to the wrong window, or drop the first responder,
    /// when it goes away.
    override var canBecomeKey: Bool { false }

    override init(windowScene: UIWindowScene) {
        super.init(windowScene: windowScene)
        windowLevel = Self.coverLevel
        // Opaque from the first frame, before SwiftUI has drawn anything:
        // whatever else happens, the snapshot shows this colour and not the
        // screen behind it.
        backgroundColor = UIColor(named: "ThemeBackground") ?? .systemBackground
        let host = UIHostingController(rootView: PrivacyOverlayView())
        host.view.backgroundColor = .clear
        rootViewController = host
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("PrivacyCoverWindow is only ever created in code")
    }
}

/// The production `PrivacyCovering`: one `PrivacyCoverWindow` per connected
/// window scene. The app declares a single scene
/// (`UIApplicationSupportsMultipleScenes` is false), so in practice that is
/// the one active scene; covering every connected scene just means there is
/// no "which one is active right now" question to get wrong inside the
/// resign-active handler.
///
/// The windows exist only while the cover is up. A hidden window would keep
/// `HeroMarkView`'s looping animation alive for as long as the app runs.
@MainActor
final class WindowPrivacyCover: PrivacyCovering {
    private var windows: [PrivacyCoverWindow] = []

    private(set) var isRaised = false

    init() {}

    func raise(appearance: AppearanceMode) {
        isRaised = true
        let style = appearance.userInterfaceStyle
        for scene in Self.windowScenes() {
            if let existing = windows.first(where: { $0.windowScene === scene }) {
                existing.overrideUserInterfaceStyle = style
                continue
            }
            let window = PrivacyCoverWindow(windowScene: scene)
            // The same override `preferredColorScheme` puts on the app's
            // own window, so the cover matches the Appearance setting.
            window.overrideUserInterfaceStyle = style
            // `isHidden = false`, not `makeKeyAndVisible()`: visible, never
            // key.
            window.isHidden = false
            // Lay the SwiftUI content out now rather than at the next
            // display pass — the caller is the resign-active handler, and
            // the system may snapshot as soon as that returns.
            window.layoutIfNeeded()
            windows.append(window)
        }
    }

    func lower() {
        isRaised = false
        for window in windows {
            window.isHidden = true
            window.rootViewController = nil
            window.windowScene = nil
        }
        windows.removeAll()
    }

    var hasModalContentBehindCover: Bool {
        Self.appWindows().contains { $0.rootViewController?.presentedViewController != nil }
    }

    func dismissModalContentBehindCover() {
        for window in Self.appWindows() {
            guard let root = window.rootViewController, root.presentedViewController != nil else { continue }
            // UIKit does not remove a sheet at once, even when told not to
            // animate: measured on iOS 26.5, `presentedViewController` is
            // still set — and the sheet still drawn — 0.1 s after
            // `dismiss(animated: false)`, and gone by 0.5 s. So first hide
            // every presentation in the chain (a sheet presented over a
            // sheet has a container of its own): from this line on nothing
            // of them can be seen, whenever the dismissal itself completes.
            var presented = root.presentedViewController
            while let controller = presented {
                controller.presentationController?.containerView?.isHidden = true
                controller.viewIfLoaded?.isHidden = true
                presented = controller.presentedViewController
            }
            root.dismiss(animated: false)
        }
    }

    private static func windowScenes() -> [UIWindowScene] {
        UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    }

    /// Every window in the app's scenes except the covers themselves.
    private static func appWindows() -> [UIWindow] {
        windowScenes().flatMap(\.windows).filter { !($0 is PrivacyCoverWindow) }
    }

    /// Test-only introspection: the windows this cover currently has up.
    #if DEBUG
    var raisedWindows: [PrivacyCoverWindow] { windows }
    #endif
}

private extension AppearanceMode {
    var userInterfaceStyle: UIUserInterfaceStyle {
        switch self {
        case .system: return .unspecified
        case .light: return .light
        case .dark: return .dark
        }
    }
}
