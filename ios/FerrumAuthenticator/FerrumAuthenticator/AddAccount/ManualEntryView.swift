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
//  2026-12-12: the issuer, the account name and the key each have a length
//  limit in the core (`FORMAT.md` §3a). A field over its limit says so in a
//  row of its own directly under it, as soon as it is — typed or pasted —
//  and Continue stays off until it is not. Nothing is ever cut to fit: a
//  shortened key would give wrong codes, and a shortened name would lose
//  what was pasted. The counting is `EntryFieldLimit`'s, which counts as
//  the core does; this is still not validation of what a field *says* —
//  that stays with `validateManualEntry`, on Continue.
//

import SwiftUI
import UIKit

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
        // The fields that are over their limits right now, measured on
        // exactly what `validate()` hands to the core.
        let overLimit = EntryFieldLimit.fieldsOverLimit(
            issuer: issuer, account: account, secretKey: secret.text
        )
        Form {
            Section("Account") {
                TextField("Issuer (e.g. GitHub)", text: $issuer)
                    .textInputAutocapitalization(.words)
                if overLimit.contains(.issuer) {
                    tooLongRow(.issuer)
                }
                TextField("Account (e.g. alex-dev)", text: $account)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                if overLimit.contains(.account) {
                    tooLongRow(.account)
                }
                TextField("Secret key", text: $secret.text)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.body.monospaced())
                    .accessibilityHint("Base32 secret key. Spaces and lower case are fine.")
                if overLimit.contains(.secretKey) {
                    tooLongRow(.secretKey)
                }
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
                // Off while a field is over its limit — the row under that
                // field says which, and why. Dimmed as well: the shared
                // button style draws a disabled button like an enabled one.
                .disabled(!overLimit.isEmpty)
                .opacity(overLimit.isEmpty ? 1 : 0.5)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
        }
        .navigationTitle("Enter setup key")
        .navigationBarTitleDisplayMode(.inline)
        // A row that appears under a field is silent to someone who is
        // not looking at it: VoiceOver is told when a field goes over.
        .onChange(of: overLimit) { before, now in
            if let field = now.first(where: { !before.contains($0) }) {
                UIAccessibility.post(notification: .announcement, argument: field.tooLongMessage)
            }
        }
    }

    /// The sentence under a field that is over its limit, in this form's
    /// own error colours (the same as the row a refused Continue shows).
    private func tooLongRow(_ field: EntryFieldLimit) -> some View {
        Text(field.tooLongMessage)
            .foregroundStyle(FerrumTheme.warningText)
            .listRowBackground(FerrumTheme.warningBackground)
    }

    private func validate() {
        do {
            // FR-AC-2 / invariant I3: Base32 normalization and digit/period
            // range checks happen only inside this call (in Rust) — this
            // view judges nothing of what a field says. (It counts each
            // field's length, so that Continue is off for a text the core
            // would refuse as too long: `EntryFieldLimit`.)
            let draft = try Core.entryDraft(
                otpType: otpType,
                issuer: EntryFieldLimit.optionalText(issuer),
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
            // Not one of the validation's own errors: the core broke the
            // call off ("Something went wrong. Try again.") — or, should
            // anything else ever arrive here, this screen's own fixed
            // sentence. Its own description stays off the screen.
            inlineErrorMessage = VaultFailureMessage.message(
                for: error, otherwise: VaultFailureMessage.couldNotCheckDetails
            ) ?? VaultFailureMessage.couldNotCheckDetails
        }
    }
}

#Preview {
    NavigationStack {
        ManualEntryView(path: .constant(NavigationPath()))
    }
    .environmentObject(PendingEntryDrafts())
}
