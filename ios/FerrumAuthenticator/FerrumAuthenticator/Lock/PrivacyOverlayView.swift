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

import SwiftUI

struct PrivacyOverlayView: View {
    var body: some View {
        VStack(spacing: 20) {
            Image("HeroMarkPlaceholder")
                .resizable()
                .scaledToFit()
                .frame(width: 96, height: 96)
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
