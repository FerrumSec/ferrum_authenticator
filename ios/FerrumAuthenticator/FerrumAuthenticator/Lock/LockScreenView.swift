//
//  LockScreenView.swift
//  FerrumAuthenticator
//
//  Sprint S4 (`s2` "Lock" artboard, read live via the Quar MCP tools):
//  replaces S3's `UnlockGateView` placeholder with the real designed
//  screen — title "Ferrum Authenticator", subtitle "Locked", a Face ID
//  icon in a green-stroked circle (`FaceIDIcon`, exported from this exact
//  artboard's "Face ID button > Face ID icon" group), "Unlock with Face
//  ID" as the primary action, "Use device passcode" as a secondary accent
//  link, and a footer caption "Codes stay hidden until you unlock."
//
//  Both buttons call the same `VaultSession.unlock()` — `VaultKeyStore`'s
//  access control (`.biometryCurrentSet, .or, .devicePasscode`) makes
//  `LAContext`'s biometric prompt itself offer the passcode fallback
//  automatically (FR-LK-1); "Use device passcode" is this screen's second,
//  explicit affordance for the exact same system prompt, matching the
//  design's two call-to-actions rather than a different code path.
//
//  FR-LK-6 and FR-LK-4 each get their own distinct message and action
//  here, per `VaultSessionError` — never folded into one generic "try
//  again."
//
//  The hero mark is `HeroMarkView` — a native SwiftUI reconstruction of the
//  same animated mark Onboarding uses (`s2`'s "Hero mark" group is
//  byte-identical to `s1`'s, per `assets/README.md`), not the Lottie file
//  directly; see `HeroMarkView`'s own header for the current Lottie-vs-
//  native decision and why.
//

import SwiftUI

struct LockScreenView: View {
    @EnvironmentObject private var session: VaultSession
    @State private var isAuthenticating = false

    var body: some View {
        VStack(spacing: 0) {
            Spacer()

            heroMark

            Text("Ferrum Authenticator")
                .font(.title2.weight(.bold))
                .foregroundStyle(FerrumTheme.titleText)
                .padding(.top, 12)

            Text("Locked")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(FerrumTheme.secondaryText)
                .padding(.top, 4)

            if let error = session.lastError {
                Text(error.message)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
                    .multilineTextAlignment(.center)
                    .padding(12)
                    .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                    .padding(.horizontal, 28)
                    .padding(.top, 20)
            }

            Spacer()

            // FR-LK-6: a device with no passcode at all has nothing for
            // either button to authenticate against — showing them anyway
            // would just repeat the same refusal. Replace both with the
            // one actionable instruction instead.
            if session.lastError != .devicePasscodeNotSet {
                faceIDButton
                    .padding(.bottom, 16)

                Text("Unlock with Face ID")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)

                Button(passcodeButtonTitle) {
                    attemptUnlock()
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(FerrumTheme.accent)
                .disabled(isAuthenticating)
                .padding(.top, 10)
            }

            Spacer()

            Text("Codes stay hidden until you unlock")
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText.opacity(0.8))
                .padding(.bottom, 36)
        }
        // The real bug behind the white left/right margins found on both a
        // real device and the Simulator: `ignoresSafeArea()` only waives
        // safe-area insets, it does not make a view fill the screen's
        // width. With no `ScrollView`/`NavigationStack` ancestor to impose
        // full width (unlike every other screen, each hosted in one or the
        // other), this VStack's own width came from its widest child --
        // `HeroMarkView`'s fixed 330pt halo -- so `.background()` only
        // painted that narrower, centered column, leaving the window's
        // plain white background showing on both sides. Invisible in dark
        // mode (the window's default background and this app's dark
        // `FerrumTheme.background` are both near-black); glaring in light
        // mode (pure white next to `#f4f6f8`). Confirmed by exact pixel
        // sampling on a real iPhone 13 Pro screenshot and reproduced the
        // same way on the Simulator, not just eyeballed.
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(FerrumTheme.background.ignoresSafeArea())
        .task {
            // Most launches should only need one Face ID glance, not an
            // extra tap — but never auto-retry FR-LK-6/FR-LK-4's distinct
            // states, since those need the user to read the message first.
            if !session.isUnlocked, session.lastError == nil {
                attemptUnlock()
            }
        }
    }

    private var passcodeButtonTitle: String {
        session.lastError == .biometryEnrollmentChanged ? "Continue with device passcode" : "Use device passcode"
    }

    private var faceIDButton: some View {
        Button(action: attemptUnlock) {
            ZStack {
                Circle()
                    .fill(FerrumTheme.card)
                    .frame(width: 88, height: 88)
                Circle()
                    .strokeBorder(FerrumTheme.accent, lineWidth: 2)
                    .frame(width: 88, height: 88)
                if isAuthenticating {
                    ProgressView().tint(FerrumTheme.accent)
                } else {
                    Image("FaceIDIcon")
                        .renderingMode(.template)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 34, height: 34)
                        .foregroundStyle(FerrumTheme.accent)
                }
            }
        }
        .buttonStyle(.plain)
        .disabled(isAuthenticating)
        .accessibilityLabel("Unlock with Face ID")
    }

    private var heroMark: some View {
        HeroMarkView()
    }

    private func attemptUnlock() {
        guard !isAuthenticating else { return }
        // FR-LK-4: once the user has seen the specific "your biometrics
        // changed" message, acknowledge it so the retry succeeds via the
        // access control's device-passcode branch instead of reporting the
        // same distinct error forever.
        let acknowledging = session.lastError == .biometryEnrollmentChanged
        Task {
            isAuthenticating = true
            _ = await session.unlock(acknowledgingEnrollmentChange: acknowledging)
            isAuthenticating = false
        }
    }
}

#Preview {
    LockScreenView()
        .environmentObject(VaultSession())
}
