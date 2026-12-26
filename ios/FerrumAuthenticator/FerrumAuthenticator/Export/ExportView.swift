//
//  ExportView.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-EX-1 (`s8` "Export" artboard, read live via the Quar MCP
//  tools): one encrypted `.ferrumvault` file, passphrase entered twice
//  with a live strength meter, handed to the system's own file-save UI —
//  nothing is uploaded anywhere (I1/I2). Matches `s8` layout/copy exactly:
//  header + subtitle naming the account count, labeled passphrase/repeat
//  fields with the match/strength feedback `s8_pass`/`s8_repeat` draw,
//  the "Ferrum cannot recover this passphrase" warning card (`s8_warn`),
//  the Format/Encryption info rows, and the accent "Export encrypted file"
//  button. Both info rows' *and* labels' text sample as `secondaryText`
//  (`#93a0b0`) in the live scene graph — unlike `SettingsInfoRow`'s
//  convention (label in `titleText`), so this screen gets its own row type
//  rather than reusing that one.
//
//  FR-LK-5, as changed on 2026-12-11 (owner's decision: every export asks
//  for authentication again). Each tap on "Export encrypted file" goes
//  through a fresh, action-scoped authentication — independent of whether
//  the app is already unlocked — before anything is sealed:
//  `VaultSession.exportToPassphrase` does it itself, so there is no way to
//  reach the sealing without it. Until then this screen authenticated
//  once, when it appeared, and "Export encrypted file" could then be
//  tapped any number of times by whoever held the phone.
//
//  The prompt on opening the screen is gone. It no longer protected
//  anything — the form shows no secret (the account count is on the code
//  list too), and the one thing worth protecting now has its own prompt —
//  and keeping both would have asked a user who exports once to
//  authenticate twice.
//
//  Sprint S6, FR-EX-3: `s8`'s "Plain-text export" row is now wired up —
//  tapping it presents `PlainTextExportView` as a sheet (its own
//  authentication on each export, its own distinctly-worded
//  unprotected-file warning, its own `otpauth://`-list/CXF choice). A
//  sheet rather than a push because this screen has no `NavigationPath`
//  of its own to push onto (unlike the Import screen's sub-screens, which
//  share one).
//
//  2026-12-11: the passphrase and its repeat are held in `SecretText`s
//  rather than plain `@State`, and are cleared once they have done their
//  job — when a backup has actually been saved — as well as when this
//  screen goes away and, through `VaultSession.lock()`, the moment the
//  vault locks. They are `String`s: cleared means dropped, not
//  overwritten. A cancelled save sheet keeps them, so the export can be
//  tried again without retyping.
//
//  2026-12-12 (owner's wording): `s8_backup_note` — what a backup is for,
//  under the Format/Encryption rows, left-aligned in the secondary text
//  colour as the artboard has it (`ExportCopy.backupNote`; the design file
//  carries the Android wording, this is the iOS form).
//
//  So that the added sentence cannot push the export button off the
//  bottom of a small screen, the two export buttons no longer sit at the
//  end of what scrolls: they stay at the bottom of the screen, where `s8`
//  draws them, and the form scrolls above them. A message about the
//  export stays directly above the button it is about. At the
//  accessibility text sizes the buttons are too tall to keep on screen
//  over a keyboard, and they go back to the end of the form, reached by
//  scrolling, as before.
//
//  2026-12-12, an export the core refuses to write: when accounts in the
//  vault are the reason, they are named in a box of their own at the end
//  of the form (`ExportBlockersNotice`) — up to five, each on one line
//  however long its name, with why under it — and the form scrolls to it.
//  It is in the form and not above the pinned button with the other
//  messages because it can be a dozen lines long.
//
//  And so that the sentence is not itself left under those buttons on an
//  iPhone 13-size screen, the Format and Encryption rows are now drawn as
//  `s8` has them — two plain rows 28 pt apart — and no longer in a card
//  with a divider, which was this screen's own addition and about 57 pt
//  taller. (The heights are worked out from the type sizes, not measured
//  on a device: whether the sentence clears the buttons on an iPhone 13
//  Pro, and how the form and the keyboard share an iPhone SE-size screen,
//  are device checks.)
//
//  2026-12-13, review of `dd948fb`: the count in the first line and
//  whether the two export buttons are on go by what became of the latest
//  read of the list (`ExportAccounts`), not by the list alone. While the
//  core breaks the read off, the buttons stay on and the line names no
//  number; they used to switch off and count "0 accounts" — closing the
//  one way to get the accounts out while the app could not show them.
//

import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct ExportView: View {
    @EnvironmentObject private var session: VaultSession
    @EnvironmentObject private var settings: AppSettings

    @StateObject private var passphrase = SecretText()
    @StateObject private var repeatPassphrase = SecretText()
    @State private var exportErrorMessage: String?
    /// The accounts that kept the last export from being written.
    @State private var exportBlockers: ExportBlockersNotice?
    @State private var isExporting = false
    @State private var exportedData: Data?
    @State private var showFileExporter = false
    @State private var saveConfirmationMessage: String?
    @State private var showPlainTextExport = false

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// What the account count in the first line is written for — the
    /// locale `Text` itself uses (`ExportAccounts.summary`).
    @Environment(\.locale) private var locale

    @FocusState private var focusedField: Field?
    private enum Field { case passphrase, repeatPassphrase }

    /// Whether the export buttons stay at the bottom of the screen (see
    /// the note at the top). Not at the accessibility text sizes.
    private var keepsActionsOnScreen: Bool {
        !dynamicTypeSize.isAccessibilitySize
    }

    var body: some View {
        formContent
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Export backup")
            .navigationBarTitleDisplayMode(.inline)
            // Gone for good: popped, or dismissed with the sheet that
            // hosts it. (Presenting the save sheet or the plain-text sheet
            // over this screen does not count as disappearing.) Only the
            // passphrases are cleared here — never the sealed bytes a save
            // sheet may be working from.
            .onDisappear {
                passphrase.wipe()
                repeatPassphrase.wipe()
            }
            .fileExporter(
                isPresented: $showFileExporter,
                document: FerrumVaultDocument(data: exportedData ?? Data()),
                contentTypes: [.data],
                defaultFilename: "ferrum-backup.ferrumvault",
                onCompletion: handleSaveCompletion,
                onCancellation: saveSheetEnded
            )
            .reportingSaveSheet(isUp: showFileExporter, to: session.temporaryFiles)
            .sheet(isPresented: $showPlainTextExport) {
                PlainTextExportView()
                    .environmentObject(session)
            }
            // A link from another app waits while the save sheet or the
            // plain-text export is up (`CodeListCovers`).
            .coveringTheCodeList(while: showFileExporter || showPlainTextExport)
    }

    // MARK: The `s8` form

    private static let blockersAnchor = "export-blockers"

    private var formContent: some View {
        ScrollViewReader { scroller in
            scrollingForm
                .onChange(of: exportBlockers) { _, notice in
                    guard let notice else { return }
                    // It appears at the end of the form, which may be out
                    // of sight: bring it into view — once it has been laid
                    // out — and say it.
                    Task { @MainActor in
                        withAnimation { scroller.scrollTo(Self.blockersAnchor, anchor: .bottom) }
                    }
                    UIAccessibility.post(notification: .announcement, argument: notice.headline)
                }
        }
    }

    private var scrollingForm: some View {
        ScrollView {
            VStack(spacing: 24) {
                VStack(spacing: 8) {
                    // The count only when the latest read of the list
                    // answered (`ExportAccounts`), written for this
                    // screen's locale.
                    Text(ExportAccounts.summary(accountCount: session.entries.count, reading: session.entriesReading, locale: locale))
                        .font(.subheadline)
                        .foregroundStyle(FerrumTheme.secondaryText)
                        .multilineTextAlignment(.center)
                }

                passphraseSection
                repeatPassphraseSection
                warningCard

                // `s8`: two plain rows the full width of the form, 28 pt
                // apart, with nothing drawn behind them.
                VStack(spacing: 8) {
                    ExportInfoRow(label: "Format", value: ".ferrumvault")
                    ExportInfoRow(label: "Encryption", value: "Argon2id, XChaCha20-Poly1305")
                }

                // `s8_backup_note`: left-aligned, the full width of the
                // form, secondary text.
                Text(ExportCopy.backupNote)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)

                if let exportBlockers {
                    ExportBlockersBox(notice: exportBlockers)
                        .id(Self.blockersAnchor)
                }

                if !keepsActionsOnScreen {
                    exportActions
                }
            }
            .padding()
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if keepsActionsOnScreen {
                exportActions
                    .padding(.horizontal)
                    .padding(.top, 12)
                    .padding(.bottom, 8)
                    // Opaque, down to the bottom edge: the form scrolls
                    // under the buttons, not through them.
                    .background(FerrumTheme.background)
            }
        }
    }

    /// The export button, the plain-text link under it, and — directly
    /// above the button — whatever there is to say about the last export.
    private var exportActions: some View {
        VStack(spacing: 14) {
            if let exportErrorMessage {
                Text(exportErrorMessage)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
                    .padding(10)
                    .frame(maxWidth: .infinity)
                    .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                    .accessibilityLabel("Export error: \(exportErrorMessage)")
            }

            if let saveConfirmationMessage {
                Text(saveConfirmationMessage)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.accent)
                    .frame(maxWidth: .infinity)
            }

            Button {
                exportTapped()
            } label: {
                if isExporting {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text("Export encrypted file")
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(isExporting || !exportIsOffered)

            Button {
                showPlainTextExport = true
            } label: {
                Text("Plain-text export")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
            .disabled(!exportIsOffered)
        }
    }

    /// Off only for a vault the core has said, at its latest read, has no
    /// accounts — not while the list cannot be read (`ExportAccounts`).
    private var exportIsOffered: Bool {
        ExportAccounts.isOffered(accountCount: session.entries.count, reading: session.entriesReading)
    }

    private var passphraseSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("PASSPHRASE")
                .font(.caption2.weight(.bold))
                .foregroundStyle(FerrumTheme.labelText)

            SecureField("At least 12 characters", text: $passphrase.text)
                .textContentType(.newPassword)
                .focused($focusedField, equals: .passphrase)
                .padding(16)
                .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 12))
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(
                            focusedField == .passphrase ? FerrumTheme.accent : FerrumTheme.cardStroke,
                            lineWidth: focusedField == .passphrase ? 1.5 : 1
                        )
                )
                .accessibilityLabel("Passphrase")

            // (One of the calls a panic cannot be caught on — see
            // `CoreBoundary.swift`. Made through `Core` like every other.)
            let strength = Core.strength(ofPassphrase: passphrase.text)
            let display = PassphraseStrengthDisplay.display(for: strength, passphraseLength: passphrase.text.count)
            if !passphrase.text.isEmpty {
                HStack(spacing: 10) {
                    ForEach(0..<display.totalSegments, id: \.self) { index in
                        RoundedRectangle(cornerRadius: 2)
                            .fill(index < display.filledSegments ? FerrumTheme.accent : FerrumTheme.cardStroke)
                            .frame(height: 4)
                    }
                }
                Text(display.caption)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(display.captionColor)
                    .accessibilityLabel("Passphrase strength: \(display.caption)")
            }

            if passphrase.text.count < ExportPassphraseValidation.minimumLength {
                Text(ExportPassphraseValidation.tooShort(min: ExportPassphraseValidation.minimumLength, got: passphrase.text.count).message ?? "")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
        }
    }

    private var repeatPassphraseSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("REPEAT PASSPHRASE")
                .font(.caption2.weight(.bold))
                .foregroundStyle(FerrumTheme.labelText)

            SecureField("Enter it again", text: $repeatPassphrase.text)
                .textContentType(.newPassword)
                .focused($focusedField, equals: .repeatPassphrase)
                .padding(16)
                .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 12))
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(
                            focusedField == .repeatPassphrase ? FerrumTheme.accent : FerrumTheme.cardStroke,
                            lineWidth: focusedField == .repeatPassphrase ? 1.5 : 1
                        )
                )
                .accessibilityLabel("Repeat passphrase")

            if !repeatPassphrase.text.isEmpty {
                if passphrase.text == repeatPassphrase.text {
                    HStack(spacing: 6) {
                        Image("CheckmarkIcon")
                            .renderingMode(.template)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 12, height: 10)
                            .foregroundStyle(FerrumTheme.accent)
                        Text("Passphrases match")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(FerrumTheme.accent)
                    }
                    .accessibilityElement(children: .combine)
                } else {
                    Text("Passphrases don't match")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(FerrumTheme.warningText)
                }
            }
        }
    }

    private var warningCard: some View {
        Text("Ferrum cannot recover this passphrase.\nKeep it in your password manager.")
            .font(.subheadline)
            .foregroundStyle(FerrumTheme.warningText)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .padding(16)
            .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.warningBorder, lineWidth: 1))
    }

    // MARK: Actions

    private func exportTapped() {
        // One export at a time: a second tap while the prompt is up must
        // not queue a second export behind it.
        guard !isExporting else { return }

        // Checked before the prompt — there is no reason to ask for Face
        // ID over a passphrase that will be refused anyway.
        let validation = ExportPassphraseValidation.validate(
            passphrase: passphrase.text, repeated: repeatPassphrase.text
        )
        guard validation == .ok else {
            exportErrorMessage = validation.message
            return
        }

        isExporting = true
        exportErrorMessage = nil
        exportBlockers = nil
        saveConfirmationMessage = nil
        // This task's own copy, for the one call below; it goes when the
        // task ends.
        let passphrase = passphrase.text
        // The export is asked of the vault as it is open now. What comes
        // back — after the Face ID prompt, and after the key derivation,
        // which runs off the main actor — is offered for saving only if
        // the vault is still in this same opening.
        let opening = session.opening
        Task {
            defer { isExporting = false }
            do {
                // FR-LK-5: `exportToPassphrase` authenticates afresh on
                // every call and seals only after that succeeded.
                // FR-EX-1 / invariant I3: the passphrase is handed straight
                // to the core; nothing in this shell derives a key or
                // encrypts anything itself.
                let data = try await session.exportToPassphrase(passphrase: passphrase)
                try session.requireStill(opening)
                exportedData = data
                showFileExporter = true
            } catch {
                // Nothing shown if the vault locked meanwhile. An export
                // the core refused to write is asked about straight away,
                // in this same step: the vault is still the one it refused.
                switch ExportFailureMessage.failure(
                    for: error,
                    blockers: { try session.entriesBlockingExport() },
                    entries: session.entries
                ) {
                case .nothing:
                    break
                case .message(let message):
                    exportErrorMessage = message
                case .blockedByAccounts(let notice):
                    exportBlockers = notice
                }
            }
        }
    }

    private func handleSaveCompletion(_ result: Result<URL, Error>) {
        switch result {
        case .success:
            // FR-EX-2: only a file the user actually saved counts as a
            // backup — cancelling the save sheet must not mark the vault
            // as freshly backed up.
            settings.lastExportTimestamp = Date()
            saveConfirmationMessage = "Backup saved."
            // The passphrase has done its job: the backup it protects
            // exists. Nothing on this screen needs it again.
            passphrase.wipe()
            repeatPassphrase.wipe()
        case .failure(let error):
            // The system save sheet reports the user tapping Cancel as a
            // failure too (`NSUserCancelledError`) — that's not a real
            // error and must not be shown as one.
            let nsError = error as NSError
            if nsError.domain == NSCocoaErrorDomain, nsError.code == NSUserCancelledError {
                break
            }
            exportErrorMessage = ExportFailureMessage.notSaved
        }
        saveSheetEnded()
    }

    /// Saved, failed or cancelled.
    private func saveSheetEnded() {
        exportedData = nil
        session.temporaryFiles.saveSheetFinished()
    }
}

private struct ExportInfoRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
            Spacer()
            Text(value)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(FerrumTheme.secondaryText)
        }
        .accessibilityElement(children: .combine)
    }
}

#Preview {
    NavigationStack {
        ExportView()
            .environmentObject(VaultSession())
            .environmentObject(AppSettings())
    }
}
