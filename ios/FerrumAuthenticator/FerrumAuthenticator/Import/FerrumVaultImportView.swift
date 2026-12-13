//
//  FerrumVaultImportView.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-IM-1: pick a `.ferrumvault` file, enter its passphrase,
//  merge it into this vault. Not a separate artboard in the Quar file (the
//  live `s7` scene graph is the source picker only) — styled with a plain
//  `Form`, the same precedent `ManualEntryView` set for Add account's own
//  secondary, undesigned screens, rather than inventing card styling that
//  belongs to a designer, not this sprint.
//
//  A wrong passphrase (`FfiVaultError.WrongPassphrase`, via
//  `VaultFileErrorMessage`) is worded specifically so the user doesn't
//  read it as corruption — the vault underneath is untouched, matching
//  `VaultHandle.importFerrumvault`'s own doc comment that a failed import
//  never mutates state at all.
//
//  2026-12-11: the passphrase is held in a `SecretText` — cleared once the
//  import has succeeded, when this screen goes away, and (through
//  `VaultSession.lock()`) the moment the vault locks. A `String`: cleared
//  means dropped, not overwritten. A wrong passphrase leaves it in the
//  field to be corrected.
//
//  2026-12-11 (core c4fd747): the import runs off the main actor, inside
//  `VaultSession.importFerrumvault`. Opening a backup means deriving its
//  key from the passphrase — about a second of Argon2id, more for a file
//  that asks for more — and that used to run right here on the main
//  thread: the app froze, the spinner below never drew, and a lock could
//  not happen until it was over. Its report now arrives after a
//  suspension, so it is used only if the vault is still in the opening the
//  import was started in (`VaultSession.requireStill`) and this screen is
//  still there; a vault that locked meanwhile ends the import with no
//  message at all.
//
//  While it runs, this screen cannot be left by the user: the Back button
//  is hidden, which also turns off the swipe back, and — since 2026-12-12,
//  when review found the sheet could still be swiped down — the sheet this
//  screen may be in (Settings) cannot be dismissed by a swipe: the import
//  holds that sheet's lock for as long as its call is out
//  (`SheetDismissalLock`; the modifier itself is on the sheet's root, in
//  `SettingsView`, not on this pushed screen). It can still be *covered*: a link
//  opened from another app puts Confirm entry on top of it. That counts
//  as this screen having gone (the task is cancelled when it disappears):
//  an import that was carried out is in the vault and in the list, with no
//  result screen; one that comes back with questions is dropped in the
//  core, there being nobody to ask (`VaultSession.dropIfWaiting`).
//
//  2026-12-12, two changes with the core's new import result:
//
//  - **What was left out is shown.** A backup's entries that could not be
//    accounts here — no secret a code could come from, a text over its
//    limit, too much data from a later version — used to be folded into
//    the "skipped" count. They now come back as rows, each with its
//    position, name and reason, and are no longer in that count. So this
//    import ends on a result screen like every other file import — the
//    same view, the same wording (`FileImportResultView`) — instead of
//    returning straight to the Import list; "Done" then goes back there.
//  - **The import can ask** (`ImportChoices.swift`): it answers with
//    questions instead of a report when the backup holds accounts the
//    vault already has, with different settings. The result screen is
//    then shown once the choices have been made. If this screen has gone
//    by the time the answer arrives, an import that is waiting is dropped
//    in the core — there is nobody left to ask.
//
//  2026-12-12 (review): whether an import may be started is asked by the
//  button's action itself (`ImportStartGate`) — not while one is in
//  flight, and not while one this screen started is waiting for the
//  user's choices, whatever the button was last drawn as.
//

import SwiftUI
import UniformTypeIdentifiers

struct FerrumVaultImportView: View {
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    /// The lock of the sheet this screen is in, if it is in one: held
    /// while an import call is out, so that the sheet is not swiped away
    /// from under it.
    var sheetLock: SheetDismissalLock?
    @EnvironmentObject private var session: VaultSession

    let onImported: (ImportOutcome) -> Void

    /// The import, once it has been carried out: the result screen.
    @State private var result: FinishedFileImport?
    @State private var pickedFileURL: URL?
    @State private var showFileImporter = false
    @StateObject private var passphrase = SecretText()
    @State private var errorMessage: String?
    /// Whether an import may be started from here now: asked by the
    /// button's action, every time.
    @StateObject private var desk = ImportDesk(ImportStartGate())
    /// The gate as it is now. Changed only through `desk.update`, which
    /// keeps `ImportActivity` told in the same step.
    private var gate: ImportStartGate { desk.state }
    /// The import in progress, so that it can be told this screen has gone.
    @State private var importTask: Task<Void, Never>?

    /// Now resolves to the real `com.ferrumsec.authenticator.ferrumvault`
    /// type declared in `Info.plist`'s `UTExportedTypeDeclarations` —
    /// `UTType(filenameExtension:)` used to return `nil` for this
    /// never-registered extension and fall back to `.data` (the broadest
    /// possible catch-all), so the picker below was never actually scoped
    /// to `.ferrumvault` files the way its name implied. The `?? .data`
    /// here only guards against the lookup somehow failing again (e.g. a
    /// future Info.plist regression); it is not meant to widen the
    /// picker's actual allowed types below on purpose.
    private var ferrumVaultContentType: UTType {
        UTType(filenameExtension: "ferrumvault") ?? .data
    }

    var body: some View {
        Group {
            if let result {
                // A backup's entries are accounts, and are counted as such.
                FileImportResultView(result: result, fileHolds: .accounts) {
                    onImported(
                        ImportOutcome(
                            sourceTitle: "Ferrum vault file",
                            report: result.report,
                            skippedCount: result.skipped.count,
                            totalSeen: result.total,
                            fileHolds: .accounts
                        )
                    )
                    // Back to Import's own root list: this screen's own
                    // route off the path, and nothing if it is not the
                    // last thing in it (`NavigationPath.leave`).
                    path.leave(.ferrumVault)
                }
                .background(FerrumTheme.background.ignoresSafeArea())
            } else {
                form
            }
        }
        .navigationTitle("Ferrum vault file")
        // Whatever this screen's import is left as, it is settled from here
        // too (`settlingImports`).
        .settlingImports(waitingImports, in: $path)
        // And a link from another app waits for what this screen is in the
        // middle of (`ImportDesk`).
        .attended(by: desk)
        // …and for the system's file picker to go (`CodeListCovers`).
        .coveringTheCodeList(while: showFileImporter)
        .navigationBarTitleDisplayMode(.inline)
        // While the key is being derived and the import carried out, the
        // user cannot leave: no Back button (and so no swipe back). And no
        // swiping away the sheet this screen may be in: the import holds
        // that sheet's lock while it is out (`importTapped`).
        .navigationBarBackButtonHidden(gate.isImporting)
        .onDisappear {
            passphrase.wipe()
            // An import still running finishes in the vault or not at all;
            // either way it has no screen left to report to.
            importTask?.cancel()
        }
        .fileImporter(
            isPresented: $showFileImporter,
            // Scoped to just `.ferrumvault` now that it's a real declared
            // UTI (see `ferrumVaultContentType`'s own doc comment) — no
            // `.data` alongside it; unlike `ThirdPartyImportView`'s
            // deliberately broad `.item` (FR-IM-5's "wrong file for this
            // row" case), a `.ferrumvault` file always has this extension
            // since Ferrum itself names it at export time, so there's no
            // equivalent reason to keep this one maximally permissive.
            allowedContentTypes: [ferrumVaultContentType],
            allowsMultipleSelection: false,
            onCompletion: handleFilePicked
        )
    }

    private var form: some View {
        Form {
            Section("File") {
                Button {
                    showFileImporter = true
                } label: {
                    HStack {
                        Text(pickedFileURL?.lastPathComponent ?? "Choose .ferrumvault file")
                            .foregroundStyle(pickedFileURL == nil ? FerrumTheme.accent : FerrumTheme.titleText)
                        Spacer()
                        if pickedFileURL != nil {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(FerrumTheme.accent)
                        }
                    }
                }
            }

            if pickedFileURL != nil {
                Section("Passphrase") {
                    SecureField("The passphrase this file was exported with", text: $passphrase.text)
                        .textContentType(.password)
                        .accessibilityLabel("Passphrase")
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(FerrumTheme.warningText)
                            .accessibilityLabel("Import error: \(errorMessage)")
                    }
                    .listRowBackground(FerrumTheme.warningBackground)
                }

                Section {
                    Button {
                        importTapped()
                    } label: {
                        if gate.isImporting {
                            ProgressView().tint(FerrumTheme.onAccent)
                        } else {
                            Text("Import")
                        }
                    }
                    .buttonStyle(FerrumPrimaryButtonStyle())
                    .disabled(!gate.canBegin(with: .passphrase(passphrase.text)))
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }
        }
    }

    private func handleFilePicked(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            pickedFileURL = urls.first
            errorMessage = nil
        case .failure:
            errorMessage = ImportFailureMessage.couldNotOpenFile
        }
    }

    private func importTapped() {
        // Asked here, against what is true now, not left to how the
        // button was last drawn: a file, and whatever the gate requires —
        // a passphrase, no import in flight, none of this screen's
        // waiting for the user's choices.
        guard let pickedFileURL, desk.update({ $0.begin(with: .passphrase(passphrase.text)) }) else { return }
        errorMessage = nil
        // From here until the call has come back, the sheet this screen
        // may be in is not to be swiped away.
        let sheetLock = sheetLock
        let sheetHold = sheetLock?.hold()

        // I3: this shell only reads raw bytes off disk here — parsing and
        // decrypting the `.ferrumvault` payload happens entirely inside
        // `importFerrumvault`, in Rust. The read refuses a file over the
        // import limit before loading it (`ImportSizeLimit`).
        let data: Data
        do {
            let didStartAccessing = pickedFileURL.startAccessingSecurityScopedResource()
            defer {
                if didStartAccessing { pickedFileURL.stopAccessingSecurityScopedResource() }
            }
            data = try ImportSizeLimit.read(contentsOf: pickedFileURL)
        } catch {
            desk.update { $0.failed(error) }
            if let sheetHold {
                sheetLock?.release(sheetHold)
            }
            errorMessage = ImportFailureMessage.message(for: error)
            return
        }

        // This task's own copy, for the one call below; it goes when the
        // task ends.
        let passphraseText = passphrase.text
        let opening = session.opening
        importTask = Task {
            // However this ends.
            defer {
                if let sheetHold {
                    sheetLock?.release(sheetHold)
                }
            }
            do {
                let imported = try await session.importFerrumvault(bytes: data, passphrase: passphraseText)
                // Back from the key derivation. The result is this
                // screen's to show only if the vault is still in the
                // opening the import was started in…
                try session.requireStill(opening)
                // …and only if this screen is still here. If it is not,
                // an import that was carried out is in the vault and in
                // the list all the same; one that is waiting for choices
                // has nobody left to ask, and is dropped.
                guard !Task.isCancelled else {
                    desk.update { $0.stopped() }
                    session.dropIfWaiting(imported.outcome)
                    return
                }
                // Its one use is over: the core has opened the file.
                passphrase.wipe()
                let total = imported.total
                let skipped = imported.skipped
                switch imported.outcome {
                case .imported(let report):
                    desk.update { $0.imported() }
                    result = FinishedFileImport(report: report, total: total, skipped: skipped)
                case .needsChoices(let importId, let conflicts, let rest):
                    desk.update { $0.asked() }
                    let result = $result
                    let errorMessage = $errorMessage
                    let desk = self.desk
                    waitingImports.ask(
                        importId: importId, conflicts: conflicts, rest: rest, in: session, path: $path
                    ) { end in
                        desk.update { $0.choicesEnded(end) }
                        switch end {
                        case .imported(let report):
                            result.wrappedValue = FinishedFileImport(report: report, total: total, skipped: skipped)
                        case .failed(let message):
                            errorMessage.wrappedValue = message
                        case .cancelled:
                            break
                        }
                    }
                }
            } catch {
                desk.update { $0.failed(error) }
                // One fixed sentence per kind of failure — a wrong
                // passphrase leaves it in the field to be corrected — and
                // none at all if the vault locked under the import
                // (`ImportFailureMessage`).
                errorMessage = ImportFailureMessage.message(for: error)
            }
        }
    }
}

#Preview {
    NavigationStack {
        FerrumVaultImportView(path: .constant(NavigationPath()), waitingImports: WaitingImports(), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
