//
//  CxfImportView.swift
//  FerrumAuthenticator
//
//  Sprint S6, FR-IM-4: the Import screen's "Credential Exchange file" row
//  (`s7_cxf`) — one CXF 1.0 JSON file, picked and handed to
//  `VaultHandle.importCxf` as UTF-8 text. HOTP-shaped credentials come
//  back in `result.skipped` (CXF 1.0 has no HOTP credential type) and are
//  listed individually, same discipline as every other importer this
//  sprint — never just a bare count.
//
//  2026-12-12 (the import that asks): the import can answer with questions
//  instead of a report (`ImportChoices.swift`); the result is then shown
//  once the choices have been made. The result itself is drawn by the one
//  view every file import shares (`FileImportResultView`), which is what
//  this screen's own copy of it already looked like.
//

import SwiftUI
import UniformTypeIdentifiers

struct CxfImportView: View {
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    @EnvironmentObject private var session: VaultSession

    let onImported: (ImportOutcome) -> Void

    @State private var showFileImporter = false
    @State private var errorMessage: String?
    /// Whether an import may be started from here now (`ImportStartGate`):
    /// asked by the button's action and again when a file comes back from
    /// the picker, not left to how the button was last drawn.
    @StateObject private var desk = ImportDesk(ImportStartGate())
    /// The gate as it is now. Changed only through `desk.update`, which
    /// keeps `ImportActivity` told in the same step.
    private var gate: ImportStartGate { desk.state }
    @State private var result: FinishedFileImport?

    var body: some View {
        Group {
            if let result {
                // FR-IM-4: HOTP credentials (CXF has no HOTP type) and any
                // other credential that could not be used are listed one
                // by one, not just counted.
                FileImportResultView(result: result) {
                    onImported(
                        ImportOutcome(
                            sourceTitle: "Credential Exchange file",
                            report: result.report,
                            skippedCount: result.skipped.count,
                            totalSeen: result.total
                        )
                    )
                    // Back to Import's own root list: this screen's own
                    // route off the path, and nothing if it is not the
                    // last thing in it (`NavigationPath.leave`).
                    path.leave(.cxf)
                }
            } else {
                pickerView
            }
        }
        .navigationTitle("Credential Exchange file")
        // Whatever this screen's import is left as, it is settled from here
        // too (`settlingImports`).
        .settlingImports(waitingImports, in: $path)
        // And a link from another app waits for what this screen is in the
        // middle of (`ImportDesk`).
        .attended(by: desk)
        // …and for the system's file picker to go (`CodeListCovers`).
        .coveringTheCodeList(while: showFileImporter)
        .navigationBarTitleDisplayMode(.inline)
        .background(FerrumTheme.background.ignoresSafeArea())
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.json, .item],
            allowsMultipleSelection: false,
            onCompletion: handleFilePicked
        )
    }

    private var pickerView: some View {
        VStack(spacing: 20) {
            Text("Choose a CXF 1.0 JSON file exported from a password manager or another authenticator.")
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)

            if let errorMessage {
                Text(errorMessage)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
                    .padding(10)
                    .frame(maxWidth: .infinity)
                    .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                    .accessibilityLabel("Import error: \(errorMessage)")
            }

            Button {
                // No second file while one is being imported or is waiting
                // for the user's choices.
                guard gate.canBegin(with: .pickedFile) else { return }
                showFileImporter = true
            } label: {
                if gate.isImporting {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text("Choose file")
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(!gate.canBegin(with: .pickedFile))
        }
        .padding()
    }

    private func handleFilePicked(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            importFile(at: url)
        case .failure:
            errorMessage = ImportFailureMessage.couldNotOpenFile
        }
    }

    private func importFile(at url: URL) {
        guard desk.update({ $0.begin(with: .pickedFile) }) else { return }
        errorMessage = nil

        let didStartAccessing = url.startAccessingSecurityScopedResource()
        defer { if didStartAccessing { url.stopAccessingSecurityScopedResource() } }

        do {
            // I3: this shell only reads raw bytes off disk and decodes them
            // as UTF-8 text — parsing the CXF JSON happens entirely inside
            // `importCxf`, in Rust. The read refuses a file over the import
            // limit before loading it, and overwrites the bytes it read
            // once they are decoded (`ImportSizeLimit.readText`).
            guard let text = try ImportSizeLimit.readText(contentsOf: url) else {
                desk.update { $0.stopped() }
                errorMessage = ImportFailureMessage.notReadableText
                return
            }
            let imported = try session.importCxf(text: text)
            let total = imported.total
            let skipped = imported.skipped
            switch imported.outcome {
            case .imported(let report):
                desk.update { $0.imported() }
                self.result = FinishedFileImport(report: report, total: total, skipped: skipped)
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
            // One fixed sentence per kind of failure, and none at all if
            // the vault locked under the import (`ImportFailureMessage`).
            errorMessage = ImportFailureMessage.message(for: error)
        }
    }
}

#Preview {
    NavigationStack {
        CxfImportView(path: .constant(NavigationPath()), waitingImports: WaitingImports(), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
