//
//  StartOverOfferView.swift
//  FerrumAuthenticator
//
//  The way out when unlocking keeps failing and there is nothing on this
//  iPhone to lose (security review, 2026-12-11). After an erase-all and a
//  restore onto the *same* iPhone, the Keychain rows of Ferrum's key can
//  come back while the vault file does not. If the Secure Enclave no
//  longer honours that key, every unlock fails for ever — and reinstalling
//  the app does not clear the Keychain. With no vault file there are no
//  accounts stored here at all, so the key protects nothing and can simply
//  be set up again.
//
//  Shown only while `VaultSession.startOverOffered` is true: an unlock
//  failed for a reason other than the user cancelling or a biometric
//  lockout, *and* the vault file is definitely absent. On the Lock screen
//  that sits under the ordinary unlock controls, which stay exactly as
//  they are; onboarding's app-lock step shows it too, because a reinstall
//  lands there with the same dead key.
//
//  Two steps on the screen itself, like the erase on the Lock screen and
//  for the same reason (nothing may be presented while the vault is
//  locked — see `LockScreenView`'s header). The device is read again
//  before the question is put, and `VaultSession` and `VaultEraser` each
//  read it once more before anything is removed.
//
//  Which step it is on belongs to the screen showing it, not to this view
//  (`isConfirming`, `failed` are bindings). Onboarding lays its step out
//  twice — once as is, once in a scroll view — and shows whichever fits
//  (`ViewThatFits`); the question is taller than the offer, so asking it
//  can be the very thing that switches to the other copy, and a copy with
//  state of its own would come up showing the offer again.
//
//  Not in the Quar file. Built from what the Lock screen's own dead-end
//  state already uses: a card, the primary button for the safe answer and
//  a plain text button for the other.
//

import SwiftUI

struct StartOverOfferView: View {
    @EnvironmentObject private var session: VaultSession
    @Binding var isConfirming: Bool
    @Binding var failed: Bool
    @AccessibilityFocusState private var confirmationHasFocus: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if isConfirming {
                Text(StartOverCopy.confirmationTitle)
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(FerrumTheme.titleText)
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityFocused($confirmationHasFocus)
                    // VoiceOver: the question replaces the button that was
                    // just activated, so move focus to it.
                    .onAppear { confirmationHasFocus = true }

                Text(StartOverCopy.confirmationMessage)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)

                Button(StartOverCopy.cancelButton) {
                    isConfirming = false
                }
                .buttonStyle(FerrumPrimaryButtonStyle())

                Button(StartOverCopy.confirmButton) {
                    isConfirming = false
                    // On success the session has nothing left to report and
                    // the offer goes with it: from the Lock screen
                    // `RootView` moves to onboarding; on onboarding's own
                    // lock step, setting the lock up can be tried again.
                    failed = !session.startOverWithNothingStored()
                }
                .font(.body.weight(.semibold))
                .foregroundStyle(FerrumTheme.destructive)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
            } else {
                Text(StartOverCopy.offer)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)

                Button(StartOverCopy.button) {
                    failed = false
                    // Read the device again before putting the question:
                    // if a vault file has appeared, or the passcode has
                    // gone, the offer is withdrawn and this view with it.
                    session.assessDevice()
                    if session.startOverOffered {
                        isConfirming = true
                    }
                }
                .font(.body.weight(.semibold))
                .foregroundStyle(FerrumTheme.accent)
                .frame(maxWidth: .infinity)
            }

            if failed {
                Text(StartOverCopy.failed)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
    }
}
