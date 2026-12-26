//
//  FerrumAuthenticatorApp.swift
//  FerrumAuthenticator
//
//  Sprint S3 ("Shell MVP"): wired up Onboarding, Add account, Confirm
//  entry, Code list.
//
//  Sprint S4 ("Lock and hardening"): adds `AppSettings` (FR-ST-1's lock
//  timing/hidden codes/clipboard expiry/appearance) and `AppLockCoordinator`
//  (FR-LK-2/FR-LK-3's auto-lock timer and switcher-privacy overlay) as two
//  more app-root-owned `@StateObject`s, handed down next to `session` so
//  every screen reads live settings rather than a snapshot taken once at
//  launch (FR-ST-1's "takes effect without a restart"). `AppLockCoordinator`
//  is built in `init()`, not as a default `@StateObject` initial value,
//  because it needs `session` and `settings` to already exist — SwiftUI
//  property wrappers don't guarantee construction order across properties
//  of the same type otherwise.
//
//  Lottie decision, revisited post-S4 after real on-device user feedback
//  that the hero mark looked wrong (the app-icon PNG placeholder, square
//  dark background and all, standing in for a standalone animated mark):
//  still *not* wired up with `lottie-ios`. This project's `project.pbxproj`
//  has zero `XCRemoteSwiftPackageReference`/`XCSwiftPackageProductDependency`
//  entries to date — confirmed directly this pass, not assumed from S3 —
//  so adding one isn't a small diff on an existing pattern, it's
//  hand-authoring that whole reference graph plus a `Package.resolved` the
//  build must satisfy without ever going through Xcode's own resolver UI,
//  a materially riskier edit than this session's other hand-edited build
//  settings. `HeroMarkView` (`Theme/HeroMarkView.swift`) is a native
//  SwiftUI reconstruction instead — same silhouette and motion as the
//  Quar scene graph's "Hero mark" group (bob, pulsing glow, rotating
//  ticks), no background square, real `Reduce Motion` fallback — used on
//  both Onboarding and Lock now that the PNG placeholder is retired from
//  both. Wiring the real Lottie file remains a clean follow-up for
//  whoever has interactive Xcode access to add the package the normal way.
//

import SwiftUI

@main
struct FerrumAuthenticatorApp: App {
    @StateObject private var session: VaultSession
    @StateObject private var settings: AppSettings
    @StateObject private var lockCoordinator: AppLockCoordinator
    @StateObject private var deepLinkCoordinator = DeepLinkCoordinator()

    init() {
        let session = VaultSession(temporaryFiles: .system())
        // What an export's save sheet may have left behind when the app
        // was last closed (`TemporaryFiles`).
        session.temporaryFiles.empty()
        // Before the first screen is chosen: what is actually on this
        // device? A phone with no vault file and no key material is a
        // first run even if a restore brought the "onboarding done" flag
        // along (the session clears it, and the stale biometric baseline
        // with it), and a vault that can no longer be opened is reported
        // on the Lock screen straight away. Two Keychain existence queries
        // and one file lookup — nothing is prompted for or released.
        session.assessDevice()
        let settings = AppSettings()
        _session = StateObject(wrappedValue: session)
        _settings = StateObject(wrappedValue: settings)
        _lockCoordinator = StateObject(
            wrappedValue: AppLockCoordinator(settings: settings, session: session)
        )
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(session)
                .environmentObject(settings)
                .environmentObject(lockCoordinator)
                .environmentObject(deepLinkCoordinator)
                // FR-AC-7: iOS delivers a tapped `otpauth://` link (Safari,
                // Mail, …) here once the app is registered for that scheme
                // (`Info.plist`'s `CFBundleURLTypes`) — routed through the
                // same `parseOtpauth`/Confirm-entry path a QR scan uses, via
                // `DeepLinkCoordinator` (see its own header note for why a
                // shared piece of state, not a direct push, is needed here).
                .onOpenURL { url in
                    deepLinkCoordinator.handle(url: url)
                }
        }
    }
}
