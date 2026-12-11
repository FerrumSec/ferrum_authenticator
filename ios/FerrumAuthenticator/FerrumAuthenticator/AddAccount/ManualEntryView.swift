//
//  ManualEntryView.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-AC-2: "enter setup key" by hand. Every field this screen
//  collects is handed to `validateManualEntry` — the same validation path
//  `parseOtpauth` uses underneath (per that function's doc comment) — so
//  manual entry and QR entry can never silently drift on what counts as a
//  valid secret, digit count, or period. Nothing is normalized or range-
//  checked in Swift (invariant I3); a failure is shown inline, right on
//  this form, and nothing is saved (FR-AC-2's acceptance test).
//
//  2026-12-11: the typed secret key is held in a `SecretText`, not in plain
//  `@State`, so the vault locking drops it at once (`VaultSession.lock()`).
//  It is deliberately *not* cleared when Confirm entry is pushed on top of
//  this form — going back to correct a typo must not mean typing the key
//  again — and goes with this screen when the flow ends, whichever way.
//  The validated draft, which carries the same secret, is handed on
//  through `PendingEntryDrafts`, never through the navigation path.
//

import SwiftUI

struct ManualEntryView: View {
    @Binding var path: NavigationPath

    @EnvironmentObject private var pendingDrafts: PendingEntryDrafts

    @State private var issuer = ""
    @State private var account = ""
    @StateObject private var secret = SecretText()
    @State private var otpType: FfiOtpType = .totp
    @State private var algorithm: FfiAlgorithm = .sha1
    @State private var digits = 6
    @State private var period = 30
    @State private var counter = 0

    @State private var inlineErrorMessage: String?

    private static let digitChoices = [6, 7, 8]
    private static let periodChoices = [15, 30, 60, 90, 120, 300]

    var body: some View {
        Form {
            Section("Account") {
                TextField("Issuer (e.g. GitHub)", text: $issuer)
                    .textInputAutocapitalization(.words)
                TextField("Account (e.g. alex-dev)", text: $account)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Secret key", text: $secret.text)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.body.monospaced())
                    .accessibilityHint("Base32 secret key. Spaces and lower case are fine.")
            }

            Section("Type") {
                Picker("Type", selection: $otpType) {
                    Text("Time-based (TOTP)").tag(FfiOtpType.totp)
                    Text("Counter-based (HOTP)").tag(FfiOtpType.hotp)
                }
                .pickerStyle(.segmented)

                Picker("Algorithm", selection: $algorithm) {
                    Text("SHA-1").tag(FfiAlgorithm.sha1)
                    Text("SHA-256").tag(FfiAlgorithm.sha256)
                    Text("SHA-512").tag(FfiAlgorithm.sha512)
                }

                Picker("Digits", selection: $digits) {
                    ForEach(Self.digitChoices, id: \.self) { value in
                        Text("\(value) digits").tag(value)
                    }
                }

                if otpType == .totp {
                    Picker("Period", selection: $period) {
                        ForEach(Self.periodChoices, id: \.self) { value in
                            Text("\(value) s").tag(value)
                        }
                    }
                } else {
                    Stepper("Starting counter: \(counter)", value: $counter, in: 0...Int.max)
                }
            }

            if let inlineErrorMessage {
                Section {
                    Text(inlineErrorMessage)
                        .foregroundStyle(FerrumTheme.warningText)
                        .accessibilityLabel("Entry error: \(inlineErrorMessage)")
                }
                .listRowBackground(FerrumTheme.warningBackground)
            }

            Section {
                Button("Continue") {
                    validate()
                }
                .buttonStyle(FerrumPrimaryButtonStyle())
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
        }
        .navigationTitle("Enter setup key")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func validate() {
        do {
            // FR-AC-2 / invariant I3: Base32 normalization and digit/period
            // range checks happen only inside this call (in Rust) — this
            // view does not pre-validate anything itself.
            let draft = try validateManualEntry(
                otpType: otpType,
                issuer: issuer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : issuer,
                account: account,
                secretBase32: secret.text,
                algorithm: algorithm,
                digits: UInt32(digits),
                periodSecs: otpType == .totp ? UInt64(period) : nil,
                counter: otpType == .hotp ? UInt64(counter) : nil
            )
            inlineErrorMessage = nil
            path.append(AddAccountRoute.confirm(pendingDrafts.hold(draft)))
        } catch let error as FfiParseError {
            // Rejected inline, right here — nothing is saved.
            inlineErrorMessage = AddAccountErrorMessage.message(for: error)
        } catch {
            // Not something the core's validation is expected to throw —
            // and whatever it is, its own description stays off the screen.
            inlineErrorMessage = VaultFailureMessage.couldNotCheckDetails
        }
    }
}

#Preview {
    NavigationStack {
        ManualEntryView(path: .constant(NavigationPath()))
    }
    .environmentObject(PendingEntryDrafts())
}
