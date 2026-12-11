//
//  PrivacyOverlayView.swift
//  FerrumAuthenticator
//
//  Sprint S4, FR-LK-3: the blank, branded card swapped over everything on
//  `willResignActiveNotification`, before the system takes the app
//  switcher snapshot. Deliberately shows no issuer, account, code, or
//  search text — just the mark and the app name, matching the Lock
//  screen's own idle look so there's no visible "jump" between the two.
//
//  Hosted in `PrivacyCoverWindow` (a window above the alert level), not in
//  an `.overlay` on `RootView` — an overlay there is underneath every
//  sheet and alert.
//

import SwiftUI

struct PrivacyOverlayView: View {
    var body: some View {
        VStack(spacing: 20) {
            // The real animated mark (same `HeroMarkView` Onboarding/Lock
            // use), not the retired `HeroMarkPlaceholder` static asset (the
            // square app-icon PNG with its dark background baked in) —
            // caught live: it showed as a black square behind the lock on
            // the app-switcher card. No animation runs here anyway (the
            // `.transaction { $0.animation = nil }` below and this view's
            // own near-zero lifetime before the switcher snapshot is taken
            // mean only its static first frame is ever actually seen), but
            // its silhouette is the transparent one, not the baked-in icon.
            HeroMarkView()
            Text("Ferrum Authenticator")
                .font(.title3.weight(.semibold))
                .foregroundStyle(FerrumTheme.titleText)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(FerrumTheme.background.ignoresSafeArea())
        .accessibilityHidden(true)
        // No animation: this must be in place the instant it's added, not
        // mid-fade, when the system snapshot is taken.
        .transaction { $0.animation = nil }
    }
}

#Preview {
    PrivacyOverlayView()
}
