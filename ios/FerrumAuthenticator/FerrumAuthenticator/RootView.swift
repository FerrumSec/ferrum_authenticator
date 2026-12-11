//
//  RootView.swift
//  FerrumAuthenticator
//
//  Sprint S3 routed between Onboarding, a minimal unlock gate, and the
//  Code list. Sprint S4 swaps the minimal gate for the real `LockScreenView`
//  (`s2`). `AppLockCoordinator` (constructed once at the app root — see
//  `FerrumAuthenticatorApp` — and handed down as an `@EnvironmentObject`
//  alongside `session`/`settings`) drives the screenshot-taken banner
//  below. `onboardingComplete` is a plain `UserDefaults` flag — not
//  sensitive data, just "has this device seen onboarding," so
//  `@AppStorage` is fine here unlike the vault key itself
//  (`ios-platform-security`'s "SwiftUI state hygiene" note is about
//  secrets, not this flag).
//
//  2026-12-11: that flag no longer decides the route by itself. Being a
//  preference, it is restored to a new iPhone along with the rest of them,
//  while the vault file and its key are not — so the new phone used to
//  skip onboarding and unlock into an empty vault. The route is now
//  `LaunchRoute.decide` over the flag *and* what `VaultSession` found on
//  the device (`deviceAssessment`, first read in `FerrumAuthenticatorApp`'s
//  `init`): nothing on the device means onboarding whatever the flag says,
//  and a vault that can no longer be opened means the Lock screen, which
//  explains it and offers the way out.
//
//  The FR-LK-3 switcher-privacy cover is *not* drawn here any more. It
//  used to be an `.overlay` on this view, which every sheet and alert the
//  app presents sat on top of; it now lives in its own window above the
//  alert level (`PrivacyCoverWindow`), raised and lowered by
//  `AppLockCoordinator`.
//

import SwiftUI

struct RootView: View {
    @EnvironmentObject private var session: VaultSession
    @EnvironmentObject private var settings: AppSettings
    @EnvironmentObject private var lockCoordinator: AppLockCoordinator

    @AppStorage(OnboardingFlag.defaultsKey)
    private var onboardingComplete = false

    var body: some View {
        Group {
            switch LaunchRoute.decide(
                assessment: session.deviceAssessment,
                onboardingComplete: onboardingComplete
            ) {
            case .onboarding:
                OnboardingView {
                    onboardingComplete = true
                }
            case .vault:
                if session.isUnlocked {
                    CodeListView()
                } else {
                    LockScreenView()
                }
            }
        }
        .environmentObject(session)
        .environmentObject(settings)
        .preferredColorScheme(settings.appearance.colorScheme)
        .overlay(alignment: .top) {
            if lockCoordinator.screenshotWarningVisible {
                screenshotWarningBanner
            }
        }
    }

    private var screenshotWarningBanner: some View {
        Text("A screenshot was taken. Ferrum can't block screenshots on iOS — avoid sharing screens with codes visible.")
            .font(.footnote)
            .foregroundStyle(FerrumTheme.warningText)
            .multilineTextAlignment(.center)
            .padding(12)
            .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
            .padding(.horizontal, 20)
            .padding(.top, 8)
            .onTapGesture {
                lockCoordinator.dismissScreenshotWarning()
            }
    }
}

#Preview {
    let session = VaultSession()
    let settings = AppSettings()
    return RootView()
        .environmentObject(session)
        .environmentObject(settings)
        .environmentObject(AppLockCoordinator(settings: settings, session: session))
}
