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
//  Lottie decision carried over from S3, still applicable to S4's Lock
//  screen (the other place `assets/lottie/hero-mark.json` is used): *not*
//  wired up with `lottie-ios` this sprint either. Reasoning, stated
//  explicitly per the task's own instruction not to silently skip it:
//  adding a remote Swift Package dependency means hand-editing
//  `project.pbxproj` to add `XCRemoteSwiftPackageReference`/
//  `XCSwiftPackageProductDependency` entries (there is no interactive
//  Xcode UI available in this environment to add it the normal way) and
//  then resolving that package graph over the network during the build —
//  real integration work, and risk, that neither sprint's actual job
//  needs. The static PNG mark (`assets/app-icon/ferrum-authenticator-icon-1024.png`,
//  exported from the same Quar project, not hand-drawn) stands in on both
//  Onboarding and Lock instead. Wiring the real Lottie animation is a
//  clean follow-up, ideally done with Xcode's own package UI by someone
//  with interactive access.
//

import SwiftUI

@main
struct FerrumAuthenticatorApp: App {
    @StateObject private var session: VaultSession
    @StateObject private var settings: AppSettings
    @StateObject private var lockCoordinator: AppLockCoordinator
    @StateObject private var deepLinkCoordinator = DeepLinkCoordinator()

    init() {
        let session = VaultSession()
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
