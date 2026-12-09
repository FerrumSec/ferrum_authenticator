//
//  RootView.swift
//  FerrumAuthenticator
//
//  Sprint S3: routes between the three states this sprint's screens cover —
//  first-run Onboarding, the minimal unlock gate (see `UnlockGateView`'s own
//  header comment for why that's not the real Lock screen yet), and the
//  Code list. `onboardingComplete` is a plain `UserDefaults` flag — not
//  sensitive data, just "has this device seen onboarding," so `@AppStorage`
//  is fine here unlike the vault key itself (`ios-platform-security`'s
//  "SwiftUI state hygiene" note is about secrets, not this flag).
//

import SwiftUI

struct RootView: View {
    @EnvironmentObject private var session: VaultSession
    @AppStorage("com.funwayhq.FerrumAuthenticator.onboardingComplete")
    private var onboardingComplete = false

    var body: some View {
        Group {
            if !onboardingComplete {
                OnboardingView {
                    onboardingComplete = true
                }
            } else if !session.isUnlocked {
                UnlockGateView()
            } else {
                CodeListView()
            }
        }
        .environmentObject(session)
    }
}

#Preview {
    RootView()
        .environmentObject(VaultSession())
}
