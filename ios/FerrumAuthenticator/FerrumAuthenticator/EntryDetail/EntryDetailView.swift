//
//  EntryDetailView.swift
//  FerrumAuthenticator
//
//  Sprint S6 (`s6` "Entry detail" artboard, read live via Quar MCP): back
//  chevron + title + "Edit" link, a code card (big code, progress bar,
//  "New code in N s"), a Copy button, a DETAILS card (Issuer, Account,
//  Favourite toggle), an ADVANCED card ("Show QR code" row, Parameters
//  row), and "Delete account" with its "Deleting can lock you out of
//  <issuer>." warning underneath.
//
//  CORE GAP (reported in this sprint's hand-back): `VaultHandleProtocol`
//  has no way to (a) update an existing entry's issuer/account/note
//  (FR-OR-3), (b) set its favorite flag or persist a new order (FR-OR-2),
//  (c) delete an entry (FR-OR-4), or (d) read a saved entry's secret/
//  otpauth URI back out for re-display as a QR code (FR-OR-5) —
//  `FfiEntry` deliberately has no `secret` field (see that type's own doc
//  comment: "a seed should cross this boundary only on add, import,
//  export, or show-as-QR" — but no `VaultHandle` method actually
//  implements that fourth case yet). Per this sprint's task instructions,
//  building a local-only workaround for any of these (filtering the row
//  out of `session.entries` to fake a delete, toggling `favorite` in a
//  `@State` copy, etc.) was deliberately not done — none of those would
//  survive `refreshEntries()`, a restart, or an export/import round trip,
//  and would be actively misleading (e.g. a user believing an account was
//  deleted when its secret is still in the vault).
//
//  Instead, every one of those four actions is built *up to* the missing
//  call: Edit opens a real form (issuer/account/note, never the secret or
//  generated code, matching FR-OR-3's own acceptance test), Delete shows
//  the required warning and re-authenticates (FR-OR-4/FR-LK-5), the
//  Favourite toggle attempts to persist immediately, and Show QR code
//  re-authenticates (FR-OR-5/FR-LK-5) — and each one's final step reports
//  `EntryDetailCoreGap`'s specific message instead of pretending to
//  succeed. This is deliberately more work than disabling the controls
//  outright, so the re-authentication/warning/form UX this sprint asked
//  for is actually in place and ready the moment the core gains the
//  needed call.
//

import SwiftUI

struct EntryDetailRoute: Hashable {
    let entryID: String
}

/// The specific, user-facing explanation shown once each blocked action's
/// own re-authentication/confirmation step has already succeeded — naming
/// the missing capability precisely rather than a generic "not supported."
enum EntryDetailCoreGap {
    static let edit =
        "Editing an account isn't available in this build yet — the vault core has no call to update "
        + "a saved entry's issuer, account name, or note."
    static let favorite =
        "Marking an account as a favorite isn't available in this build yet — the vault core has no "
        + "call to update a saved entry's favorite flag."
    static let delete =
        "Deleting an account isn't available in this build yet — the vault core has no call to delete "
        + "a saved entry."
    static let showQr =
        "Showing this account as a QR code isn't available in this build yet — the vault core has no "
        + "way to read a saved entry's secret back out for re-display."
}

struct EntryDetailView: View {
    let entryID: String
    @Binding var path: NavigationPath

    @EnvironmentObject private var session: VaultSession
    @EnvironmentObject private var settings: AppSettings

    @State private var now = Date()
    @State private var code: FfiCode?
    @State private var justCopied = false
    @State private var showEditSheet = false
    @State private var showDeleteConfirmation = false
    @State private var actionMessage: String?
    @State private var isPerformingAction = false

    private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var entry: FfiEntry? {
        session.entries.first { $0.id == entryID }
    }

    var body: some View {
        Group {
            if let entry {
                content(for: entry)
            } else {
                // Can legitimately happen once delete exists and this
                // screen is still on screen when it runs; today it would
                // only mean the entry vanished from under this screen some
                // other way (e.g. a fresh import's merge rules touching
                // the same id) — either way, pop rather than show a blank
                // detail screen for an id that no longer resolves.
                ProgressView()
                    .onAppear { path.removeLast() }
            }
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Text(entry.map(displayTitle) ?? "")
                    .font(.headline)
                    .foregroundStyle(FerrumTheme.titleText)
            }
            ToolbarItem(placement: .navigationBarTrailing) {
                Button("Edit") {
                    showEditSheet = true
                }
                .foregroundStyle(FerrumTheme.accent)
                .accessibilityHint("Edit isn't available in this build yet.")
            }
        }
        .onAppear(perform: refreshCode)
        .onReceive(ticker) { date in
            now = date
            refreshCode()
        }
        .sheet(isPresented: $showEditSheet) {
            if let entry {
                EntryEditSheet(entry: entry) { message in
                    showEditSheet = false
                    actionMessage = message
                }
            }
        }
        .alert(
            "Delete this account?",
            isPresented: $showDeleteConfirmation
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Delete", role: .destructive) { confirmDelete() }
        } message: {
            Text("Deleting \(entry.map(displayTitle) ?? "this account") can lock you out of it permanently if you haven't saved its setup key or a backup elsewhere. This can't be undone.")
        }
    }

    private func displayTitle(_ entry: FfiEntry) -> String {
        entry.issuer?.isEmpty == false ? entry.issuer! : entry.account
    }

    @ViewBuilder
    private func content(for entry: FfiEntry) -> some View {
        ScrollView {
            VStack(spacing: 20) {
                codeCard(entry)
                copyButton

                if let actionMessage {
                    Text(actionMessage)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.warningText)
                        .padding(10)
                        .frame(maxWidth: .infinity)
                        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                }

                sectionLabel("DETAILS")
                detailsCard(entry)

                sectionLabel("ADVANCED")
                advancedCard(entry)

                deleteSection(entry)
            }
            .padding()
        }
    }

    // MARK: Code card

    private func codeCard(_ entry: FfiEntry) -> some View {
        VStack(spacing: 10) {
            Text(code.map { CodeFormatting.grouped($0.code) } ?? "\u{2014}")
                .font(.system(size: 40, weight: .semibold, design: .monospaced))
                .foregroundStyle(FerrumTheme.titleText)
                .accessibilityLabel(code.map { CodeFormatting.spelledOutForAccessibility($0.code) } ?? "No code yet")

            Text(entry.account)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)

            if entry.otpType == .totp, let secondsRemaining, let periodSecs = entry.periodSecs, periodSecs > 0 {
                GeometryReader { geometry in
                    ZStack(alignment: .leading) {
                        RoundedRectangle(cornerRadius: 2).fill(Color(hex: 0x1D2A21))
                        RoundedRectangle(cornerRadius: 2)
                            .fill(FerrumTheme.accent)
                            .frame(width: geometry.size.width * CGFloat(secondsRemaining) / CGFloat(periodSecs))
                    }
                }
                .frame(height: 4)

                Text("New code in \(secondsRemaining) s")
                    .font(.caption)
                    .foregroundStyle(FerrumTheme.labelText)
                    .accessibilityLabel(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: secondsRemaining))
            } else {
                Text("Counter-based code")
                    .font(.caption)
                    .foregroundStyle(FerrumTheme.labelText)
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 18))
        .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
    }

    private var secondsRemaining: Int? {
        guard let code else { return nil }
        return max(0, Int(code.validUntil) - Int(now.timeIntervalSince1970))
    }

    private var copyButton: some View {
        Button(action: copy) {
            HStack {
                Image(justCopied ? "CheckmarkIcon" : "CopyIcon")
                    .renderingMode(.template)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 16, height: 14)
                Text(justCopied ? "Copied" : "Copy code")
                    .font(.body.weight(.bold))
            }
            .foregroundStyle(FerrumTheme.accent)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(Color(hex: 0x0B2212), in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Color(hex: 0x1C5A2A), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .disabled(code == nil)
    }

    // MARK: Details card (Issuer, Account, Favourite)

    private func detailsCard(_ entry: FfiEntry) -> some View {
        VStack(spacing: 0) {
            detailRow(label: "Issuer", value: entry.issuer?.isEmpty == false ? entry.issuer! : "\u{2014}")
            Divider().overlay(FerrumTheme.cardStroke)
            detailRow(label: "Account", value: entry.account)
            Divider().overlay(FerrumTheme.cardStroke)
            favoriteRow(entry)
        }
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
    }

    private func detailRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .foregroundStyle(FerrumTheme.titleText)
            Spacer()
            Text(value)
                .foregroundStyle(FerrumTheme.secondaryText)
        }
        .padding(16)
        .accessibilityElement(children: .combine)
    }

    private func favoriteRow(_ entry: FfiEntry) -> some View {
        HStack {
            Text("Favourite")
                .foregroundStyle(FerrumTheme.titleText)
            Spacer()
            Toggle(
                "",
                isOn: Binding(
                    get: { entry.favorite },
                    set: { _ in toggleFavorite(entry) }
                )
            )
            .labelsHidden()
            .tint(FerrumTheme.accent)
            .disabled(isPerformingAction)
            .accessibilityLabel("Favourite")
            .accessibilityHint("Not available in this build yet.")
        }
        .padding(16)
    }

    // MARK: Advanced card (Show QR, Parameters)

    private func advancedCard(_ entry: FfiEntry) -> some View {
        VStack(spacing: 0) {
            Button {
                showQrTapped()
            } label: {
                HStack {
                    Text("Show QR code")
                        .foregroundStyle(FerrumTheme.titleText)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .foregroundStyle(FerrumTheme.labelText)
                }
                .padding(16)
            }
            .buttonStyle(.plain)
            .accessibilityHint("Not available in this build yet.")

            Divider().overlay(FerrumTheme.cardStroke)
            detailRow(label: "Parameters", value: parametersDisplay(entry))
        }
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
    }

    private func parametersDisplay(_ entry: FfiEntry) -> String {
        let algorithm: String
        switch entry.algorithm {
        case .sha1: algorithm = "SHA-1"
        case .sha256: algorithm = "SHA-256"
        case .sha512: algorithm = "SHA-512"
        }
        if entry.otpType == .totp {
            return "\(algorithm), \(entry.digits) digits, \(entry.periodSecs ?? 30) s"
        }
        return "\(algorithm), \(entry.digits) digits, counter \(entry.counter ?? 0)"
    }

    // MARK: Delete

    private func deleteSection(_ entry: FfiEntry) -> some View {
        VStack(spacing: 6) {
            Button("Delete account") {
                showDeleteConfirmation = true
            }
            .font(.body.weight(.semibold))
            .foregroundStyle(FerrumTheme.destructive)
            .disabled(isPerformingAction)

            Text("Deleting can lock you out of \(displayTitle(entry)).")
                .font(.caption)
                .foregroundStyle(FerrumTheme.labelText)
                .multilineTextAlignment(.center)
        }
        .padding(.top, 8)
    }

    // MARK: Actions

    private func refreshCode() {
        code = try? session.currentCode(entryId: entryID)
    }

    private func copy() {
        guard let code else { return }
        ClipboardCopier.copy(code: code.code, expiryInterval: settings.clipboardExpiry.seconds)
        justCopied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            justCopied = false
        }
    }

    /// FR-OR-2: attempts to persist the toggle immediately (no local-only
    /// state — see file header). Reports `EntryDetailCoreGap.favorite`
    /// since `VaultHandleProtocol` has no call that could make this stick.
    private func toggleFavorite(_ entry: FfiEntry) {
        actionMessage = EntryDetailCoreGap.favorite
    }

    /// FR-OR-5/FR-LK-5: re-authenticates first, same as Export/Show-QR
    /// elsewhere in this shell, then reports the gap — a saved entry's
    /// secret never reaches this screen to begin with (see file header),
    /// so there's nothing to actually encode into a QR image yet.
    private func showQrTapped() {
        isPerformingAction = true
        Task {
            do {
                try await session.withFreshAuthentication(reason: "Confirm it's you to show this account as a QR code") {}
                actionMessage = EntryDetailCoreGap.showQr
            } catch {
                actionMessage = VaultSessionError.from(error).message
            }
            isPerformingAction = false
        }
    }

    /// FR-OR-4/FR-LK-5: the warning alert above already ran; this
    /// re-authenticates (same action-scoped gate as Export/Show-QR) before
    /// reporting the gap — delete must not happen without re-auth even
    /// though it can't actually happen at all yet.
    private func confirmDelete() {
        isPerformingAction = true
        Task {
            do {
                try await session.withFreshAuthentication(reason: "Confirm it's you to delete this account") {}
                actionMessage = EntryDetailCoreGap.delete
            } catch {
                actionMessage = VaultSessionError.from(error).message
            }
            isPerformingAction = false
        }
    }

    private func sectionLabel(_ text: String) -> some View {
        Text(text)
            .font(.caption.weight(.bold))
            .foregroundStyle(FerrumTheme.labelText)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// FR-OR-3's edit form: issuer, account, note — never the secret or the
/// generated code, matching the acceptance test literally. Attempts to
/// save immediately on submit and reports `EntryDetailCoreGap.edit`, since
/// `VaultHandleProtocol` has no update call yet (see `EntryDetailView`'s
/// header) — built as a real form rather than a disabled link so the
/// field layout/validation shape is ready the moment that call exists.
private struct EntryEditSheet: View {
    let entry: FfiEntry
    let onFinished: (String) -> Void

    @Environment(\.dismiss) private var dismiss

    @State private var issuer: String
    @State private var account: String
    @State private var note: String

    init(entry: FfiEntry, onFinished: @escaping (String) -> Void) {
        self.entry = entry
        self.onFinished = onFinished
        _issuer = State(initialValue: entry.issuer ?? "")
        _account = State(initialValue: entry.account)
        _note = State(initialValue: entry.note ?? "")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Issuer") {
                    TextField("Issuer", text: $issuer)
                }
                Section("Account") {
                    TextField("Account", text: $account)
                }
                Section("Note") {
                    TextField("Note", text: $note, axis: .vertical)
                }
                Section {
                    Text("The secret key and generated code are never changed here.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                }
            }
            .navigationTitle("Edit account")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Save") { onFinished(EntryDetailCoreGap.edit) }
                        .font(.body.weight(.semibold))
                }
            }
        }
    }
}

#Preview {
    NavigationStack {
        EntryDetailView(entryID: "preview", path: .constant(NavigationPath()))
            .environmentObject(VaultSession())
            .environmentObject(AppSettings())
    }
}
