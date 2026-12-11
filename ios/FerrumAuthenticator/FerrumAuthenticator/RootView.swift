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

    @AppStorage("com.ferrumsec.authenticator.onboardingComplete")
    private var onboardingComplete = false

    var body: some View {
        Group {
            if !onboardingComplete {
                OnboardingView {
                    onboardingComplete = true
                }
            } else if !session.isUnlocked {
                LockScreenView()
            } else {
                CodeListView()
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
