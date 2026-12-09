//
//  RootView.swift
//  FerrumAuthenticator
//
//  Sprint S3 routed between Onboarding, a minimal unlock gate, and the
//  Code list. Sprint S4 swaps the minimal gate for the real `LockScreenView`
//  (`s2`) and adds the FR-LK-3 switcher-privacy overlay, driven by
//  `AppLockCoordinator` (constructed once at the app root — see
//  `FerrumAuthenticatorApp` — and handed down as an `@EnvironmentObject`
//  alongside `session`/`settings`): it sits in an `.overlay` above
//  everything else in this view so it covers the Code list, Add account,
//  Confirm entry — any screen — equally, without each of them needing its
//  own copy of this logic. `onboardingComplete` is a plain `UserDefaults`
//  flag — not sensitive data, just "has this device seen onboarding," so
//  `@AppStorage` is fine here unlike the vault key itself
//  (`ios-platform-security`'s "SwiftUI state hygiene" note is about
//  secrets, not this flag).
//

import SwiftUI

struct RootView: View {
    @EnvironmentObject private var session: VaultSession
    @EnvironmentObject private var settings: AppSettings
    @EnvironmentObject private var lockCoordinator: AppLockCoordinator

    @AppStorage("com.funwayhq.FerrumAuthenticator.onboardingComplete")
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
        .overlay {
            if lockCoordinator.isPrivacyOverlayVisible {
                PrivacyOverlayView()
            }
        }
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
