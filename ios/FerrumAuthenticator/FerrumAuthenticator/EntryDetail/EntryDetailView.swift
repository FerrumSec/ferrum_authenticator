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
//  Every action below is wired to the real `VaultHandle` call added this
//  sprint (`updateEntry`/`setFavorite`/`deleteEntry`/`entryOtpauthUri`, all
//  via `VaultSession`'s thin forwards — see that file's own "Sprint S6 —
//  Entry detail actions" section): Edit opens a real form (issuer/account/
//  note, never the secret or generated code, per FR-OR-3's own acceptance
//  test) and persists on Save; Favourite toggles and persists immediately;
//  Delete shows the required warning, re-authenticates (FR-OR-4/FR-LK-5),
//  then actually tombstones the entry — this view's own fallback (`entry ==
//  nil` once `listEntries()` stops returning it) pops back to the Code
//  list, so there's no separate "pop after delete" path to keep in sync;
//  Show QR code re-authenticates (FR-OR-5/FR-LK-5), reads the one sanctioned
//  seed-exit URI back out, and renders it as a QR code with `CoreImage`'s
//  `CIQRCodeGenerator` (a standard, on-device, no-new-dependency filter —
//  the same "no third-party/cloud SDK" discipline `QRScannerView` already
//  follows for scanning), gated further by a live screen-recording check
//  (`EntryQrSheet` below) since iOS has no capture-blocking API, only
//  detection.
//

import CoreImage
import SwiftUI
import UIKit

struct EntryDetailRoute: Hashable {
    let entryID: String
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
    @State private var qrUri: String?
    @State private var showQrSheet = false

    private var entry: FfiEntry? {
        session.entries.first { $0.id == entryID }
    }

    var body: some View {
        // Real bug this session's live testing found: a `Timer.publish(...)
        // .autoconnect()` stored as a plain `let` (the previous `ticker`)
        // only fires reliably if the view struct instance holding it
        // survives long enough to actually receive a tick — but a screen
        // reached via `.navigationDestination`, like this one, can get
        // reconstructed by its parent before that first tick lands
        // (`CodeListView`'s own per-second re-render is a plausible
        // trigger), silently discarding the timer each time and making the
        // countdown and progress bar look frozen. `TimelineView` has no
        // such lifetime dependency — it's driven by SwiftUI's own
        // scheduler, immune to the hosting view being rebuilt — so `now`
        // below is now kept in sync with it via `onChange` instead of a
        // stored Combine timer.
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            Group {
                if let entry {
                    content(for: entry)
                } else {
                    // Reached once `listEntries()` stops returning this id —
                    // either this screen's own successful delete (see
                    // `confirmDelete()` below, which doesn't pop manually and
                    // relies on exactly this branch firing instead) or some
                    // other way the entry vanished from under this screen
                    // (e.g. a fresh import's merge rules touching the same
                    // id). Either way, pop rather than show a blank detail
                    // screen for an id that no longer resolves.
                    ProgressView()
                        .onAppear { if !path.isEmpty { path.removeLast() } }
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
                    .disabled(entry == nil)
                }
            }
            .onAppear(perform: refreshCode)
            .onChange(of: timeline.date) { _, newDate in
                now = newDate
                refreshCode()
            }
            .sheet(isPresented: $showEditSheet) {
            if let entry {
                EntryEditSheet(entry: entry)
                    .environmentObject(session)
            }
        }
        .sheet(isPresented: $showQrSheet, onDismiss: { qrUri = nil }) {
            if let qrUri, let entry {
                EntryQrSheet(uri: qrUri, title: displayTitle(entry))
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
                // Sprint S7, FR-AX-1: same digit-by-digit speech attribute
                // as the Code list row — see
                // `CodeFormatting.spelledOutAttributed`'s doc comment.
                .accessibilityLabel(
                    code.map { Text(CodeFormatting.spelledOutAttributed($0.code)) } ?? Text("No code yet")
                )

            Text(entry.account)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)

            if entry.otpType == .totp, let secondsRemaining, let periodSecs = entry.periodSecs, periodSecs > 0 {
                GeometryReader { geometry in
                    ZStack(alignment: .leading) {
                        RoundedRectangle(cornerRadius: 2).fill(FerrumTheme.trackBackground)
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
                // FR-AC-4: the core now exposes
                // `VaultHandle.generateHotpCode(entryId:)`, which
                // actually advances and persists this entry's counter
                // (previously nothing ever did, so an HOTP code was
                // frozen forever) — augment the static descriptor with
                // the action that drives it, rather than leaving this an
                // inert label.
                HStack(spacing: 10) {
                    Text("Counter-based code")
                        .font(.caption)
                        .foregroundStyle(FerrumTheme.labelText)
                    Spacer(minLength: 0)
                    Button(action: { generateHotpCode(entry) }) {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.clockwise")
                            Text("Generate new code")
                        }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(FerrumTheme.accent)
                    }
                    .buttonStyle(.plain)
                    .disabled(isPerformingAction || !HotpGenerateControl.isEnabled(otpType: entry.otpType, isMasked: false))
                    .accessibilityLabel("Generate new code")
                }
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
            .background(FerrumTheme.successBackground, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.successBorder, lineWidth: 1))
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
                    set: { newValue in toggleFavorite(entry, favorite: newValue) }
                )
            )
            .labelsHidden()
            .tint(FerrumTheme.accent)
            .disabled(isPerformingAction)
            .accessibilityLabel("Favourite")
        }
        .padding(16)
    }

    // MARK: Advanced card (Show QR, Parameters)

    private func advancedCard(_ entry: FfiEntry) -> some View {
        VStack(spacing: 0) {
            Button {
                showQrTapped(entry)
            } label: {
                HStack {
                    Text("Show QR code")
                        .foregroundStyle(FerrumTheme.titleText)
                    Spacer()
                    // FR-LO-1: `chevron.forward` mirrors under a
                    // right-to-left layout direction; `chevron.right`
                    // wouldn't — see `CodeRowView`'s identical fix.
                    Image(systemName: "chevron.forward")
                        .foregroundStyle(FerrumTheme.labelText)
                }
                .padding(16)
            }
            .buttonStyle(.plain)
            .disabled(isPerformingAction)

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

    /// FR-OR-2: persists the toggle immediately via `VaultSession
    /// .setFavorite`. `entry.favorite` itself always reflects
    /// `session.entries`' latest value (see the `Binding`'s `get` above),
    /// so a successful call needs no local `@State` mirror — the next
    /// `refreshEntries()` inside `setFavorite` already updates it.
    private func toggleFavorite(_ entry: FfiEntry, favorite: Bool) {
        isPerformingAction = true
        actionMessage = nil
        do {
            try session.setFavorite(id: entry.id, favorite: favorite)
        } catch {
            actionMessage = VaultSessionError.from(error).message
        }
        isPerformingAction = false
    }

    /// FR-AC-4: the code card's "generate new code" action for an HOTP
    /// entry — the mutating counterpart to this screen's own
    /// `refreshCode()` above, which only ever reads `currentCode`.
    /// `VaultSession.generateHotpCode` persists the advanced counter and
    /// refreshes `session.entries` itself (see that method's own doc
    /// comment); `entry` here is a computed property over
    /// `session.entries` (see `body`'s top), so `entry.counter` — and
    /// therefore the Parameters row's "counter N" text — reflects the new
    /// value automatically on the next body evaluation, with no separate
    /// re-fetch needed. `code` is still updated directly below for the
    /// same immediacy requirement `CodeRowView`'s own action has: the big
    /// code display must not wait for the next 1-second `ticker` tick.
    private func generateHotpCode(_ entry: FfiEntry) {
        isPerformingAction = true
        actionMessage = nil
        do {
            code = try session.generateHotpCode(entryId: entry.id)
        } catch {
            actionMessage = VaultSessionError.from(error).message
        }
        isPerformingAction = false
    }

    /// FR-OR-5/FR-LK-5: re-authenticates first (same action-scoped gate as
    /// Export/Show-QR elsewhere in this shell), then reads the one
    /// sanctioned seed-exit URI back out and hands it to `EntryQrSheet` to
    /// render — `qrUri` is cleared again as soon as that sheet is
    /// dismissed (invariant I2: no incidental caching beyond what's needed
    /// to render the one QR image this action asked for).
    private func showQrTapped(_ entry: FfiEntry) {
        isPerformingAction = true
        actionMessage = nil
        Task {
            do {
                let uri = try await session.withFreshAuthentication(
                    reason: "Confirm it's you to show this account as a QR code"
                ) {
                    try session.entryOtpauthUri(id: entry.id)
                }
                qrUri = uri
                showQrSheet = true
            } catch {
                actionMessage = VaultSessionError.from(error).message
            }
            isPerformingAction = false
        }
    }

    /// FR-OR-4/FR-LK-5: the warning alert above already ran; this
    /// re-authenticates (same action-scoped gate as Export/Show-QR) and
    /// then actually tombstones the entry. No manual pop here — once
    /// `deleteEntry` refreshes `session.entries`, this view's own `entry ==
    /// nil` branch (see `body` above) fires and pops for us, which also
    /// covers the entry disappearing for any other reason consistently.
    private func confirmDelete() {
        guard let entry else { return }
        isPerformingAction = true
        actionMessage = nil
        Task {
            do {
                try await session.withFreshAuthentication(
                    reason: "Confirm it's you to delete this account"
                ) {
                    try session.deleteEntry(id: entry.id)
                }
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
/// generated code, matching the acceptance test literally. Saves via
/// `VaultSession.updateEntry` on submit; a failure keeps the sheet open
/// with an inline error rather than dismissing on top of a save that
/// didn't happen.
private struct EntryEditSheet: View {
    let entry: FfiEntry

    @EnvironmentObject private var session: VaultSession
    @Environment(\.dismiss) private var dismiss

    @State private var issuer: String
    @State private var account: String
    @State private var note: String
    @State private var errorMessage: String?
    @State private var isSaving = false

    init(entry: FfiEntry) {
        self.entry = entry
        _issuer = State(initialValue: entry.issuer ?? "")
        _account = State(initialValue: entry.account)
        _note = State(initialValue: entry.note ?? "")
    }

    private var trimmedAccount: String {
        account.trimmingCharacters(in: .whitespacesAndNewlines)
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
                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(FerrumTheme.warningText)
                    }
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
                    Button("Save") { save() }
                        .font(.body.weight(.semibold))
                        .disabled(isSaving || trimmedAccount.isEmpty)
                }
            }
        }
    }

    private func save() {
        isSaving = true
        errorMessage = nil
        do {
            try session.updateEntry(
                id: entry.id,
                issuer: issuer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : issuer,
                account: account,
                note: note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : note
            )
            isSaving = false
            dismiss()
        } catch {
            isSaving = false
            errorMessage = VaultSessionError.from(error).message
        }
    }
}

/// Renders one entry's `otpauth://` URI (read back via the FR-OR-5/I2
/// sanctioned exit, re-authenticated by the caller before this sheet is
/// ever shown) as a QR code, using `CoreImage`'s own `CIQRCodeGenerator`
/// filter — the system's on-device generator, matching `QRScannerView`'s
/// own "no third-party/cloud SDK" discipline for the scanning side (I1/I6).
///
/// iOS has no API to block screen recording/mirroring, only to detect it
/// (`UIScreen.main.isCaptured` / `.capturedDidChangeNotification` — see
/// `ios-platform-security`). This screen is the one place in the shell
/// that specifically reacts to that: while a recording/mirror is active,
/// the QR image is replaced with an explicit warning instead of staying on
/// screen, and it reappears automatically once the recording stops. This
/// is detection-and-react, not prevention — the warning says so rather
/// than implying iOS blocked the capture.
private struct EntryQrSheet: View {
    let uri: String
    let title: String

    @Environment(\.dismiss) private var dismiss
    @State private var isScreenCaptured = UIScreen.main.isCaptured

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                Text(title)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)

                if isScreenCaptured {
                    screenRecordingWarning
                } else if let image = QRCodeImage.image(for: uri) {
                    Image(uiImage: image)
                        .resizable()
                        .interpolation(.none)
                        .scaledToFit()
                        .frame(width: 220, height: 220)
                        .padding(16)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 16))
                        .accessibilityLabel("QR code for \(title). Scan it with another authenticator app to add this account there.")
                } else {
                    Text("Ferrum couldn't generate a QR code for this account.")
                        .foregroundStyle(FerrumTheme.warningText)
                }

                Text("Anyone who scans this code can generate codes for this account. Keep it private.")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)

                Spacer()
            }
            .padding(.top, 24)
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Account QR code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .foregroundStyle(FerrumTheme.accent)
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
                isScreenCaptured = UIScreen.main.isCaptured
            }
        }
    }

    private var screenRecordingWarning: some View {
        VStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(FerrumTheme.warningText)
                .font(.title2)
            Text("Screen recording detected")
                .font(.headline)
                .foregroundStyle(FerrumTheme.warningText)
            Text("This QR code is hidden while your screen is being recorded or mirrored. Stop recording or mirroring to view it.")
                .font(.footnote)
                .foregroundStyle(FerrumTheme.warningText)
                .multilineTextAlignment(.center)
        }
        .padding(20)
        .frame(width: 220, height: 220)
        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.warningBorder, lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

/// A pure, stateless QR-image generator over `CoreImage`'s system
/// `CIQRCodeGenerator` filter — not nested inside `EntryQrSheet` so it's
/// independently testable (`@testable import` only reaches `internal`
/// declarations, not `private` ones scoped to a different type).
enum QRCodeImage {
    static func image(for string: String, scale: CGFloat = 10) -> UIImage? {
        guard let data = string.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator")
        else { return nil }

        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("Q", forKey: "inputCorrectionLevel")

        guard let outputImage = filter.outputImage else { return nil }
        let transformed = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))

        let context = CIContext()
        guard let cgImage = context.createCGImage(transformed, from: transformed.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}

#Preview {
    NavigationStack {
        EntryDetailView(entryID: "preview", path: .constant(NavigationPath()))
            .environmentObject(VaultSession())
            .environmentObject(AppSettings())
    }
}
