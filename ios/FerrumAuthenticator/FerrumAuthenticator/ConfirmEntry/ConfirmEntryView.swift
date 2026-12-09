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

import SwiftUI

struct ConfirmEntryView: View {
    let draft: FfiEntryDraft
    @Binding var path: NavigationPath

    @EnvironmentObject private var session: VaultSession

    @State private var previewCode: String?
    @State private var saveErrorMessage: String?
    @State private var isSaving = false

    private let previewTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                header

                VStack(spacing: 0) {
                    detailRow(label: "Type", value: otpTypeDisplay)
                    Divider().overlay(FerrumTheme.secondaryText.opacity(0.2))
                    detailRow(label: "Algorithm", value: algorithmDisplay)
                    Divider().overlay(FerrumTheme.secondaryText.opacity(0.2))
                    detailRow(label: draft.otpType == .totp ? "Digits and period" : "Digits and counter", value: digitsAndPeriodDisplay)
                    if let previewCode {
                        Divider().overlay(FerrumTheme.secondaryText.opacity(0.2))
                        detailRow(label: "Current code", value: CodeFormatting.grouped(previewCode), valueIsCode: true)
                    }
                }
                .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))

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
        .navigationTitle("Confirm account")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: refreshPreview)
        .onReceive(previewTimer) { _ in refreshPreview() }
    }

    private var header: some View {
        VStack(spacing: 8) {
            Circle()
                .fill(FerrumTheme.card)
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
                .accessibilityLabel(valueIsCode ? CodeFormatting.spelledOutForAccessibility(value.filter(\.isNumber)) : value)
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
        previewCode = try? generate(params: params, unixTime: now).code
    }

    private func save() {
        isSaving = true
        saveErrorMessage = nil
        do {
            try session.addEntry(draft: draft)
            // FR-AC-5: Save returns to the (now non-empty) Code list.
            path = NavigationPath()
        } catch {
            isSaving = false
            saveErrorMessage = VaultSessionError.from(error).message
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
                    .stroke(FerrumTheme.secondaryText.opacity(0.4), lineWidth: 1)
            )
            .foregroundStyle(FerrumTheme.titleText)
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}
