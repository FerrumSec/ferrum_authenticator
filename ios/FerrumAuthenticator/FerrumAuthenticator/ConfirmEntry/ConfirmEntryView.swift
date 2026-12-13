//
//  ConfirmEntryView.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-AC-5 (`s5` "Confirm entry" artboard): the only screen that
//  can turn an `FfiEntryDraft` into a saved `FfiEntry`. Nothing has been
//  written to the vault by the time this view appears — not the QR scan,
//  not manual-entry validation — and nothing is written here either unless
//  the user taps Save. `generate(params:unixTime:)` is used only to preview
//  the current code for display, exactly like the reference design's
//  "Current code" row; that preview is never saved or treated as proof the
//  entry was added.
//
//  Sprint S4 design cross-check (`s5`, read live via Quar MCP): the real
//  artboard is *one* rounded card (cornerRadius 18) holding the avatar/
//  issuer/account header and the detail rows together — S3 (no design
//  access) had split them into a separate floating header above a
//  second, smaller-radius card. Merged into one here. The avatar's fill
//  also varies per entry in the live design (sampled as a GitHub-specific
//  `#262b33`/`#c9cdd2` pair, matching the Code list's own GitHub row
//  exactly) rather than a flat color — switched to the same
//  `AvatarPalette.color(for:)` the Code list already uses, so both
//  screens vary an entry's avatar color the same way. The Cancel button's
//  border is `#1f2833` in the live design, not a translucent tint of
//  `secondaryText`.
//
//  Sprint S6, FR-AC-6: both routes that reach this screen (a QR scan via
//  `AddAccountView`, and an `otpauth://` link from another app via
//  `DeepLinkCoordinator`) funnel through here before anything is saved, so
//  this is the one place duplicate detection needs wiring. `Save account`
//  first calls `VaultSession.findDuplicate` (entirely a Rust-side
//  secret+issuer+account comparison, invariant I3 — this view never
//  compares secrets itself); on a match it shows "Keep both"/"Cancel"
//  instead of silently adding a second copy or silently refusing to add
//  one. "Keep both" runs the exact same `addEntry` call a non-duplicate
//  save does.
//
//  2026-12-11: the draft — which carries the account's secret — no longer
//  travels inside the navigation path. This screen is pushed with a token
//  and looks the draft up in `PendingEntryDrafts`, where `VaultSession
//  .lock()` can drop it at once. It is the draft's last use, so when this
//  screen goes away (saved, cancelled, or backed out of) the draft is
//  released; if the vault locks underneath it, the draft is gone and the
//  screen has nothing left to show.
//

import SwiftUI

struct ConfirmEntryView: View {
    let token: SecretToken
    @Binding var path: NavigationPath

    @EnvironmentObject private var pendingDrafts: PendingEntryDrafts

    var body: some View {
        Group {
            if let draft = pendingDrafts.value(for: token) {
                ConfirmEntryContent(draft: draft, path: $path)
            } else {
                // The draft was dropped under this screen — the vault
                // locked. There is nothing left to confirm, and the Lock
                // screen is about to replace this one.
                FerrumTheme.background.ignoresSafeArea()
            }
        }
        .navigationTitle("Confirm account")
        .navigationBarTitleDisplayMode(.inline)
        // After the pop has finished, not before: releasing the draft
        // while this screen is still sliding away would blank it mid-way.
        .onDisappear { pendingDrafts.release(token) }
    }
}

/// The screen itself, for a draft that is there.
private struct ConfirmEntryContent: View {
    let draft: FfiEntryDraft
    @Binding var path: NavigationPath

    @EnvironmentObject private var session: VaultSession

    @State private var previewCode: String?
    @State private var saveErrorMessage: String?
    @State private var isSaving = false
    @State private var duplicateEntry: FfiEntry?
    @State private var showDuplicateConfirmation = false

    private let previewTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                VStack(spacing: 0) {
                    header
                        .padding(.top, 20)
                        .padding(.bottom, 16)
                    Divider().overlay(FerrumTheme.cardStroke)
                    detailRow(label: "Type", value: otpTypeDisplay)
                    detailRow(label: "Algorithm", value: algorithmDisplay)
                    detailRow(label: draft.otpType == .totp ? "Digits and period" : "Digits and counter", value: digitsAndPeriodDisplay)
                    if let previewCode {
                        Divider().overlay(FerrumTheme.cardStroke)
                        detailRow(label: "Current code", value: CodeFormatting.grouped(previewCode), valueIsCode: true)
                    }
                }
                .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 18))
                .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))

                Text("Nothing is saved until you confirm.")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)

                if let saveErrorMessage {
                    Text(saveErrorMessage)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.warningText)
                        .padding(10)
                        .frame(maxWidth: .infinity)
                        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                }

                Button {
                    save()
                } label: {
                    if isSaving {
                        ProgressView().tint(FerrumTheme.onAccent)
                    } else {
                        Text("Save account")
                    }
                }
                .buttonStyle(FerrumPrimaryButtonStyle())
                .disabled(isSaving)

                Button("Cancel") {
                    path = NavigationPath()
                }
                .buttonStyle(FerrumSecondaryButtonStyle())
            }
            .padding()
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .onAppear(perform: refreshPreview)
        .onReceive(previewTimer) { _ in refreshPreview() }
        .alert(
            "You may already have this account",
            isPresented: $showDuplicateConfirmation
        ) {
            Button("Cancel", role: .cancel) {
                duplicateEntry = nil
            }
            Button("Keep both") {
                duplicateEntry = nil
                performSave()
            }
        } message: {
            Text("An account that looks the same \u{2014} \(duplicateDisplayName) \u{2014} is already in your vault. Add this one as well?")
        }
    }

    /// FR-AC-6: the existing entry `findDuplicate` matched, shown by
    /// issuer/account only — `FfiEntry` has no `secret` field at all, so
    /// there is nothing sensitive in this label even in principle.
    private var duplicateDisplayName: String {
        guard let duplicateEntry else { return "" }
        return duplicateEntry.issuer?.isEmpty == false ? duplicateEntry.issuer! : duplicateEntry.account
    }

    private var header: some View {
        let label = draft.issuer?.isEmpty == false ? draft.issuer! : draft.account
        return VStack(spacing: 8) {
            Circle()
                .fill(AvatarPalette.color(for: label))
                .frame(width: 56, height: 56)
                .overlay(
                    Text(String((draft.issuer?.first ?? draft.account.first ?? "?")).uppercased())
                        .font(.title2.weight(.semibold))
                        .foregroundStyle(FerrumTheme.titleText)
                )
            Text(draft.issuer?.isEmpty == false ? draft.issuer! : draft.account)
                .font(.title3.weight(.semibold))
                .foregroundStyle(FerrumTheme.titleText)
            if draft.issuer?.isEmpty == false {
                Text(draft.account)
                    .font(.subheadline)
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func detailRow(label: String, value: String, valueIsCode: Bool = false) -> some View {
        HStack {
            Text(label)
                .foregroundStyle(FerrumTheme.secondaryText)
            Spacer()
            Text(value)
                .foregroundStyle(valueIsCode ? FerrumTheme.accent : FerrumTheme.titleText)
                .font(valueIsCode ? .body.monospaced().weight(.semibold) : .body)
                // Sprint S7, FR-AX-1: the preview code uses the same
                // digit-by-digit speech attribute `CodeRowView`/
                // `EntryDetailView` use, not just spacing — see
                // `CodeFormatting.spelledOutAttributed`'s own doc comment.
                .accessibilityLabel(
                    valueIsCode
                        ? Text(CodeFormatting.spelledOutAttributed(value.filter(\.isNumber)))
                        : Text(value)
                )
        }
        .padding(16)
    }

    private var otpTypeDisplay: String {
        draft.otpType == .totp ? "Time-based (TOTP)" : "Counter-based (HOTP)"
    }

    private var algorithmDisplay: String {
        switch draft.algorithm {
        case .sha1: return "SHA-1"
        case .sha256: return "SHA-256"
        case .sha512: return "SHA-512"
        }
    }

    private var digitsAndPeriodDisplay: String {
        if draft.otpType == .totp {
            return "\(draft.digits) digits, \(draft.periodSecs ?? 30) s"
        } else {
            return "\(draft.digits) digits, counter \(draft.counter ?? 0)"
        }
    }

    private func refreshPreview() {
        let params = FfiCodeParams(
            otpType: draft.otpType,
            secretBase32: draft.secretBase32,
            algorithm: draft.algorithm,
            digits: draft.digits,
            periodSecs: draft.periodSecs,
            counter: draft.counter
        )
        let now = UInt64(Date().timeIntervalSince1970)
        // No code — the row's own "no code yet" look — also when the core
        // breaks the call off: there is no room here for a sentence.
        previewCode = try? Core.previewCode(params: params, unixTime: now).code
    }

    /// FR-AC-6: checks for a duplicate before anything is written. A
    /// match pauses here and shows the Keep both/Cancel alert instead of
    /// adding anything — and so does a check the core did not answer,
    /// which says so and adds nothing (`ConfirmEntrySave`). The check
    /// itself is synchronous and local (no FFI round trip slower than the
    /// rest of this screen's already-synchronous `addEntry` call), so
    /// there's no separate loading state for it.
    private func save() {
        saveErrorMessage = nil
        act(on: ConfirmEntrySave.save(draft, in: session))
    }

    /// "Keep both", after the question about a duplicate.
    private func performSave() {
        isSaving = true
        saveErrorMessage = nil
        act(on: ConfirmEntrySave.addAnyway(draft, in: session))
    }

    private func act(on step: ConfirmEntrySave.Step) {
        switch step {
        case .askAboutDuplicate(let duplicate):
            duplicateEntry = duplicate
            showDuplicateConfirmation = true
        case .added:
            // FR-AC-5: Save returns to the (now non-empty) Code list.
            path = NavigationPath()
        case .notAdded(let message):
            isSaving = false
            // `nil` — nothing shown — if the vault locked under the save:
            // the Lock screen is already replacing this one.
            saveErrorMessage = message
        }
    }
}

struct FerrumSecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.medium))
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(
                RoundedRectangle(cornerRadius: 14)
                    .stroke(FerrumTheme.cardStroke, lineWidth: 1.2)
            )
            .foregroundStyle(FerrumTheme.titleText)
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}
