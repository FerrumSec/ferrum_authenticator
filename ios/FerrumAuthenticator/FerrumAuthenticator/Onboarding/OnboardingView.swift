//
//  OnboardingView.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-ON-1 (`s1` "Onboarding" artboard): three steps — offline
//  promise, app lock setup, backup explanation — ending on the empty Code
//  list. Per FR-ON-1's acceptance test, "only the app lock step cannot be
//  skipped": step 1 and step 3 always let the user continue; step 2 calls
//  `VaultSession.unlock()` (Face ID/Touch ID/passcode via `VaultKeyStore`)
//  for the first time ever on this device, and Continue stays disabled
//  until that succeeds. This step doubles as this sprint's de facto lock
//  gate (there is no dedicated Lock screen build this sprint — see
//  `RootView`/`UnlockGateView`).
//
//  Step 1's copy matches the `s1` artboard exactly (confirmed S4 via live
//  Quar MCP access, not just the flattened PNG S3 had). The Quar file has
//  exactly one frame of this screen's 3-dot pager (step 1 active) — steps
//  2 and 3 have no design data at all, so their copy stays this agent's
//  own reasonable draft from the PRD's "First run" flow text and FR-LK-6's
//  wording, same as S3 left it.
//
//  S4 fix from the live scene graph: the dots pager sits low on the
//  screen, between the content and the primary button (`s1`'s three dot
//  shapes are at y=-275, below the "Network permission: none" chip at
//  y=-183.5 and above the Continue button at y=-329) — S3's guess (no
//  design access) had put it at the very top, under the status bar.
//  Moved to match.
//
//  2026-12-11 (owner's decision): step 3 now also says that codes do not
//  come back with a restore and how to get them back
//  (`OnboardingCopy.restoreNote`). It is on that step because the Quar
//  file leaves it free — `s1` is step 1 only, and its copy is matched
//  exactly, so a line added there would be a departure from the design —
//  and because it is the step about backups. It is shown to everyone, not
//  only when a restore is detected: a restored iPhone is indistinguishable
//  from a new one once its stale preferences are cleared, and the sentence
//  is true and useful either way.
//
//  With that line step 3 no longer fits the shortest iPhones, or any
//  iPhone at the larger text sizes, so each step's content now scrolls
//  when — and only when — it does not fit (`ViewThatFits`); at the sizes
//  where it fits, the layout is the same centred one as before (FR-AX-2:
//  nothing clips at the largest accessibility size).
//
//  2026-12-12 (owner's wording): step 2, the step that sets the lock up,
//  now also says what removing the iPhone's passcode does
//  (`OnboardingCopy.passcodeNote`). It is a second paragraph directly
//  under the step's existing one, in that paragraph's own style (body,
//  secondary text, centred), above the "App lock is set up" line. Not in
//  the Quar file — `s1` is step 1 only. The step scrolls when it no longer
//  fits, like step 3; the button is outside what scrolls and never moves.
//

import SwiftUI

struct OnboardingView: View {
    let onFinished: () -> Void

    @EnvironmentObject private var session: VaultSession
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var step = 0
    @State private var isAuthenticating = false
    @State private var isConfirmingStartOver = false
    @State private var startOverFailed = false

    private let stepCount = 3

    var body: some View {
        VStack(spacing: 0) {
            // Centred when it fits, scrolling when it does not.
            ViewThatFits(in: .vertical) {
                stepContent
                ScrollView {
                    stepContent
                        .padding(.vertical, 16)
                }
            }
            .frame(maxHeight: .infinity)

            dots
                .padding(.bottom, 20)

            footer
                .padding(.horizontal, 28)
                .padding(.bottom, 24)
        }
        // Same root cause and fix as `LockScreenView` (see its own comment
        // here): no `ScrollView`/`NavigationStack` ancestor forces this
        // VStack to full width, so it hugged `HeroMarkView`'s 330pt halo
        // instead of the screen's actual width, leaving the window's white
        // background visible as margins on both sides (invisible in dark
        // mode, glaring in light mode).
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(FerrumTheme.background.ignoresSafeArea())
    }

    private var stepContent: some View {
        Group {
            switch step {
            case 0: offlinePromiseStep
            case 1: appLockStep
            default: backupExplanationStep
            }
        }
        .padding(.horizontal, 28)
        .transition(.opacity)
    }

    private var dots: some View {
        HStack(spacing: 6) {
            ForEach(0..<stepCount, id: \.self) { index in
                Capsule()
                    .fill(index == step ? FerrumTheme.accent : FerrumTheme.secondaryText.opacity(0.3))
                    .frame(width: index == step ? 22 : 6, height: 6)
            }
        }
    }

    // MARK: Step 1 — offline promise

    private var offlinePromiseStep: some View {
        VStack(spacing: 20) {
            heroMark

            Text("Your codes never leave this phone")
                .font(.title.bold())
                .foregroundStyle(FerrumTheme.titleText)
                .multilineTextAlignment(.center)

            Text("No account. No cloud. No network access. Codes are created and stored on this device only.")
                .font(.body)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)

            HStack(spacing: 8) {
                Circle()
                    .fill(FerrumTheme.accent)
                    .frame(width: 8, height: 8)
                Text("Network permission: none")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(FerrumTheme.accent)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(FerrumTheme.successBackground, in: Capsule())
            .overlay(Capsule().strokeBorder(FerrumTheme.successBorder, lineWidth: 1))
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Network permission: none")
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: Step 2 — app lock setup (cannot be skipped)

    private var appLockStep: some View {
        VStack(spacing: 20) {
            heroMark

            Text("Protect your codes with a lock")
                .font(.title.bold())
                .foregroundStyle(FerrumTheme.titleText)
                .multilineTextAlignment(.center)

            Text("Ferrum uses Face ID, Touch ID, or your device passcode to unlock your vault. Nothing is stored until this is set up.")
                .font(.body)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)

            Text(OnboardingCopy.passcodeNote)
                .font(.body)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)

            if session.isUnlocked {
                Label("App lock is set up", systemImage: "checkmark.seal.fill")
                    .foregroundStyle(FerrumTheme.accent)
                    .font(.footnote.weight(.medium))
            } else if let error = session.lastError {
                Text(error.message)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
                    .multilineTextAlignment(.center)
                    .padding(12)
                    .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
            }

            // A reinstall can land here with a key in the Keychain that
            // the Secure Enclave no longer honours: setting up the lock
            // then fails every time. With no vault file on this iPhone
            // there is nothing to lose, and the session offers the way
            // out (see `StartOverOfferView`).
            if !session.isUnlocked, session.startOverOffered {
                StartOverOfferView(isConfirming: $isConfirmingStartOver, failed: $startOverFailed)
            }
        }
        // An offer that is withdrawn takes its half-answered question
        // with it.
        .onChange(of: session.startOverOffered) { _, offered in
            if !offered {
                isConfirmingStartOver = false
                startOverFailed = false
            }
        }
    }

    // MARK: Step 3 — backup explanation

    private var backupExplanationStep: some View {
        VStack(spacing: 20) {
            heroMark

            Text("Back up before you need it")
                .font(.title.bold())
                .foregroundStyle(FerrumTheme.titleText)
                .multilineTextAlignment(.center)

            Text("Ferrum has no account and no cloud. If this phone is lost without a backup, your codes are gone for good — Ferrum cannot recover them. Export creates an encrypted backup file only you control.")
                .font(.body)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)

            Text(OnboardingCopy.restoreNote)
                .font(.footnote)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(12)
                .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
        }
    }

    /// The animated mark (`s1`'s "Hero mark" group) — see `HeroMarkView`'s
    /// own header for the current Lottie-vs-native decision (still native
    /// SwiftUI, re-checked this pass: this Xcode project still has zero
    /// Swift Package references to build on). This replaces the earlier
    /// static-PNG-of-the-app-icon placeholder (S3/S4), which was the actual
    /// app icon artwork — square, dark background baked in — not a
    /// standalone hero mark.
    private var heroMark: some View {
        HeroMarkView()
    }

    private var footer: some View {
        VStack(spacing: 12) {
            Button {
                primaryAction()
            } label: {
                if isAuthenticating {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text(primaryButtonTitle)
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(isAuthenticating)

            // `s1`'s "Import from another app" secondary link — step 1
            // only. The app lock step (FR-LK-1) still can't be skipped
            // (FR-ON-1), so this advances the same as Continue; the PRD's
            // restore flow ("finish onboarding, then Add, Import") puts
            // the actual file picker after onboarding, not before the
            // vault key exists.
            if step == 0 {
                Button {
                    primaryAction()
                } label: {
                    Text("Import from another app")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(FerrumTheme.secondaryText)
                }
                .disabled(isAuthenticating)
            }
        }
    }

    private var primaryButtonTitle: String {
        switch step {
        case 0: return "Continue"
        case 1: return session.isUnlocked ? "Continue" : "Set up app lock"
        default: return "Get started"
        }
    }

    private func primaryAction() {
        switch step {
        case 0:
            withAnimation(reduceMotion ? nil : .default) { step = 1 }
        case 1:
            if session.isUnlocked {
                withAnimation(reduceMotion ? nil : .default) { step = 2 }
            } else {
                Task {
                    isAuthenticating = true
                    _ = await session.unlock()
                    isAuthenticating = false
                }
            }
        default:
            onFinished()
        }
    }
}

#Preview {
    OnboardingView(onFinished: {})
        .environmentObject(VaultSession())
}
