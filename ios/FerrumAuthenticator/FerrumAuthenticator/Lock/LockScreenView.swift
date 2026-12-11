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
//  2026-12-11 (owner's decision): a vault that can no longer be opened on
//  this iPhone gets a state of its own here instead of "try again" for
//  ever. When `VaultSession` reports `.vaultUnopenable` — and only then;
//  a failed, cancelled or locked-out authentication never does — the
//  unlock controls are replaced by a plain explanation and one destructive
//  action, "Erase vault and start over", behind a confirmation that names
//  what is lost and what is not (`UnopenableVaultCopy`). Erasing ends at
//  onboarding (`RootView` routes there once nothing is left), from where
//  Import is reachable.
//
//  That state is not in the Quar file (`s2` has no error state of any
//  kind), so it is assembled from what this screen and the others already
//  use: the same header, the warning card, and Entry detail's destructive
//  text button. Two deliberate choices:
//
//  - The confirmation is a second step on the screen itself, not an
//    `.alert`. While the vault is locked, `AppLockCoordinator` treats
//    anything presented as left over from the unlocked app: on every
//    return to the foreground it holds the privacy cover for two seconds
//    and then has it dismissed from UIKit's side, which would take this
//    confirmation away behind SwiftUI's back. Nothing is presented from
//    the Lock screen, so that rule stays true without an exception.
//  - It scrolls. The explanation is several sentences long and has to
//    survive the largest accessibility text sizes without clipping
//    (FR-AX-2); the ordinary locked layout is unchanged.
//

import SwiftUI

struct LockScreenView: View {
    @EnvironmentObject private var session: VaultSession
    @State private var isAuthenticating = false
    @State private var isConfirmingErase = false
    @State private var eraseFailed = false
    @AccessibilityFocusState private var confirmationHasFocus: Bool

    var body: some View {
        Group {
            if case .vaultUnopenable(let reason) = session.lastError {
                unopenableContent(reason)
            } else {
                lockedContent
            }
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
            // The same goes for a vault that cannot be opened: it is in
            // `lastError` before this screen appears, and nothing is
            // prompted for.
            if !session.isUnlocked, session.lastError == nil {
                attemptUnlock()
            }
        }
    }

    // MARK: Locked (the `s2` artboard)

    private var lockedContent: some View {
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
    }

    // MARK: A vault that can no longer be opened

    private func unopenableContent(_ reason: VaultUnopenableReason) -> some View {
        ScrollView {
            VStack(spacing: 0) {
                heroMark

                Text("Ferrum Authenticator")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(FerrumTheme.titleText)
                    .padding(.top, 12)

                Text("Locked")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .padding(.top, 4)

                VStack(alignment: .leading, spacing: 10) {
                    Text(UnopenableVaultCopy.headline)
                        .font(.subheadline.weight(.bold))
                        .accessibilityAddTraits(.isHeader)
                    Text(UnopenableVaultCopy.explanation(for: reason))
                        .font(.footnote)
                    Text(UnopenableVaultCopy.consequence)
                        .font(.footnote)
                }
                .foregroundStyle(FerrumTheme.warningText)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
                .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.warningBorder, lineWidth: 1))
                .padding(.horizontal, 28)
                .padding(.top, 20)

                if isConfirmingErase {
                    eraseConfirmation
                        .padding(.horizontal, 28)
                        .padding(.top, 16)
                } else {
                    Button(UnopenableVaultCopy.eraseButton) {
                        eraseFailed = false
                        isConfirmingErase = true
                    }
                    .font(.body.weight(.semibold))
                    .foregroundStyle(FerrumTheme.destructive)
                    .padding(.top, 24)
                }

                if eraseFailed {
                    Text(UnopenableVaultCopy.eraseFailed)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.warningText)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 28)
                        .padding(.top, 12)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.bottom, 36)
        }
    }

    /// The explicit confirmation: what is lost, what is not, and the two
    /// answers. Cancel comes first and is the larger target.
    private var eraseConfirmation: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(UnopenableVaultCopy.confirmationTitle)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(FerrumTheme.titleText)
                .accessibilityAddTraits(.isHeader)
                .accessibilityFocused($confirmationHasFocus)

            Text(UnopenableVaultCopy.confirmationMessage)
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)

            Button(UnopenableVaultCopy.cancelButton) {
                isConfirmingErase = false
            }
            .buttonStyle(FerrumPrimaryButtonStyle())

            Button(UnopenableVaultCopy.confirmButton) {
                eraseConfirmed()
            }
            .font(.body.weight(.semibold))
            .foregroundStyle(FerrumTheme.destructive)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
        // VoiceOver: the question replaces the button that was just
        // activated, so move focus to it rather than leave it on nothing.
        .onAppear { confirmationHasFocus = true }
    }

    private func eraseConfirmed() {
        isConfirmingErase = false
        // On success the session has nothing left to report and `RootView`
        // replaces this screen with onboarding.
        eraseFailed = !session.eraseUnopenableVault()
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
