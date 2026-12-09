//
//  UnlockGateView.swift
//  FerrumAuthenticator
//
//  Sprint S3: shown after onboarding is complete but before the vault has
//  been unlocked for this launch (e.g. a fresh app relaunch). This is
//  deliberately *not* the PRD's dedicated Lock screen (`s2` artboard, with
//  its own Face ID icon and copy) — building that real screen, auto-lock
//  timing, and switcher privacy is S4's job (FR-LK-1 through FR-LK-3). This
//  view exists only so S3 has *some* functional gate in front of the Code
//  list on every launch, not just during first-run onboarding — without
//  it, a relaunch would show the code list with no authentication at all,
//  which is a worse state than a plain, undesigned unlock button.
//

import SwiftUI

struct UnlockGateView: View {
    @EnvironmentObject private var session: VaultSession
    @State private var isAuthenticating = false

    var body: some View {
        VStack(spacing: 20) {
            Spacer()
            Image("HeroMarkPlaceholder")
                .resizable()
                .scaledToFit()
                .frame(width: 120, height: 120)
            Text("Ferrum Authenticator")
                .font(.title2.weight(.semibold))
                .foregroundStyle(FerrumTheme.titleText)
            Text("Locked")
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)

            if let error = session.lastError {
                Text(error.message)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
                    .multilineTextAlignment(.center)
                    .padding(12)
                    .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                    .padding(.horizontal, 28)
            }

            Spacer()

            Button {
                Task {
                    isAuthenticating = true
                    _ = await session.unlock()
                    isAuthenticating = false
                }
            } label: {
                if isAuthenticating {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text("Unlock")
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(isAuthenticating)
            .padding(.horizontal, 28)
            .padding(.bottom, 36)
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .task {
            // Attempt automatically on first appearance so most launches
            // only need one Face ID glance, not an extra tap.
            if !session.isUnlocked {
                isAuthenticating = true
                _ = await session.unlock()
                isAuthenticating = false
            }
        }
    }
}

#Preview {
    UnlockGateView()
        .environmentObject(VaultSession())
}
