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

import SwiftUI

struct ManualEntryView: View {
    @Binding var path: NavigationPath

    @State private var issuer = ""
    @State private var account = ""
    @State private var secret = ""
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
                TextField("Secret key", text: $secret)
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
                secretBase32: secret,
                algorithm: algorithm,
                digits: UInt32(digits),
                periodSecs: otpType == .totp ? UInt64(period) : nil,
                counter: otpType == .hotp ? UInt64(counter) : nil
            )
            inlineErrorMessage = nil
            path.append(AddAccountRoute.confirm(draft))
        } catch let error as FfiParseError {
            // Rejected inline, right here — nothing is saved.
            inlineErrorMessage = AddAccountErrorMessage.message(for: error)
        } catch {
            inlineErrorMessage = error.localizedDescription
        }
    }
}

#Preview {
    NavigationStack {
        ManualEntryView(path: .constant(NavigationPath()))
    }
}
