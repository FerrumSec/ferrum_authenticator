//
//  ThirdPartyImportView.swift
//  FerrumAuthenticator
//
//  Sprint S6, FR-IM-5: the Import screen's "Other authenticator apps" row
//  (`s7_apps`, read live via Quar MCP) is one row covering four sources —
//  "Aegis, 2FAS, Ente Auth, Proton" is literally its own subtitle text in
//  the live artboard — so this is a sub-picker of those four, not four
//  separate top-level Import rows. Each of the four pushes the same
//  generic `ThirdPartySourceImportView` below, parameterized by
//  `ThirdPartySource` — one file picker + result screen shape serves all
//  four since `VaultHandle.importAegis`/`importTwofas`/`importProton` share
//  the exact same `(text: String) throws -> FfiThirdPartyImportResult`
//  signature (only `importEnte` differs, returning the plain-list shape
//  instead, per that method's own doc comment that Ente's wire format is
//  byte-for-byte the plain `otpauth://` list — see `EnteImportView` below).
//
//  Not a separate artboard in the live Quar file (same precedent as
//  `FerrumVaultImportView`'s own note) — plain `Form`/card styling, nothing
//  invented beyond what `s7`'s own rows already establish.
//
//  2026-12-12 (the import that asks): each of these imports can answer
//  with questions instead of a report (`ImportChoices.swift`). The result
//  screen is then shown after the choices have been made, from the report
//  the resolve returns and what the first call already knew — the records
//  it could not use — exactly as for an import that asked nothing. Its
//  result view (`FileImportResultView`) is now also the one a Ferrum
//  backup and a CXF file use.
//

import SwiftUI
import UniformTypeIdentifiers

struct ThirdPartyImportView: View {
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    let onImported: (ImportOutcome) -> Void

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text("Pick which app this export came from.")
                    .font(.subheadline)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .multilineTextAlignment(.center)

                ForEach(ThirdPartySource.allCases) { source in
                    NavigationLink(value: ThirdPartyRoute.source(source)) {
                        ThirdPartySourceRow(title: source.title, subtitle: source.subtitle)
                    }
                }

                NavigationLink(value: ThirdPartyRoute.ente) {
                    ThirdPartySourceRow(title: "Ente Auth", subtitle: "Plaintext export (.txt)")
                }
            }
            .padding()
        }
        .background(FerrumTheme.background.ignoresSafeArea())
        .navigationTitle("Other authenticator apps")
        .navigationBarTitleDisplayMode(.inline)
        .navigationDestination(for: ThirdPartyRoute.self) { route in
            switch route {
            case .source(let source):
                ThirdPartySourceImportView(
                    source: source, path: $path, waitingImports: waitingImports, onImported: onImported
                )
            case .ente:
                EnteImportView(path: $path, waitingImports: waitingImports, onImported: onImported)
            }
        }
    }
}

private struct ThirdPartySourceRow: View {
    let title: String
    let subtitle: String

    var body: some View {
        HStack(spacing: 16) {
            RoundedRectangle(cornerRadius: 10)
                .fill(FerrumTheme.iconBadgeBackground)
                .frame(width: 36, height: 36)
                .overlay(
                    Image("DownloadIcon")
                        .renderingMode(.template)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 16, height: 16)
                        .foregroundStyle(FerrumTheme.accent)
                )
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
                Text(subtitle)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
            Spacer()
            // FR-LO-1: `chevron.forward` mirrors under a right-to-left
            // layout direction; `chevron.right` wouldn't.
            Image(systemName: "chevron.forward")
                .foregroundStyle(FerrumTheme.labelText)
        }
        .padding(16)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
        .contentShape(Rectangle())
    }
}

/// One file picker + result screen, shared by Aegis/2FAS/Proton.
struct ThirdPartySourceImportView: View {
    let source: ThirdPartySource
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
                FileImportResultView(result: result) {
                    onImported(
                        ImportOutcome(
                            sourceTitle: source.title,
                            report: result.report,
                            skippedCount: result.skipped.count,
                            totalSeen: result.total
                        )
                    )
                    // Back to Import's own root list, two levels up —
                    // "Other authenticator apps", and this source: this
                    // screen's own two routes off the path, and nothing
                    // if they are not the last things in it
                    // (`NavigationPath.leave`).
                    path.leave(.otherApp(source))
                }
            } else {
                pickerView
            }
        }
        .navigationTitle(source.title)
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
        // Deliberately broad (`.item`): these exports don't have a
        // registered system UTI (`.2fas`, Aegis/Proton's plain `.json`
        // naming is just a convention), and restricting the picker risks
        // hiding exactly the "wrong file for this row" case FR-IM-5's own
        // acceptance test cares about — the specific `FfiVaultError`
        // mapped below is what actually produces a clear message for that
        // case, not the picker's filter.
        .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.item], allowsMultipleSelection: false, onCompletion: handleFilePicked)
    }

    private var pickerView: some View {
        VStack(spacing: 20) {
            Text("Choose the \(source.title) export file.")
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
            // as UTF-8 text — parsing the Aegis/2FAS/Proton JSON happens
            // entirely inside the core. The read refuses a file over the
            // import limit before loading it, and overwrites the bytes it
            // read once they are decoded (`ImportSizeLimit.readText`).
            guard let text = try ImportSizeLimit.readText(contentsOf: url) else {
                desk.update { $0.stopped() }
                errorMessage = ImportFailureMessage.notReadableText
                return
            }
            let imported: FfiThirdPartyImportResult
            switch source {
            case .aegis: imported = try session.importAegis(text: text)
            case .twofas: imported = try session.importTwofas(text: text)
            case .proton: imported = try session.importProton(text: text)
            }
            settle(imported)
        } catch {
            desk.update { $0.failed(error) }
            // One fixed sentence per kind of failure, and none at all if
            // the vault locked under the import (`ImportFailureMessage`).
            errorMessage = ImportFailureMessage.message(for: error)
        }
    }
}

extension ThirdPartySourceImportView {
    /// The import is done — show the result — or it asks: show the
    /// choices, and the result once they have been made.
    private func settle(_ imported: FfiThirdPartyImportResult) {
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
    }
}

/// Ente Auth's own screen: same file-picker shape, but
/// `VaultSession.importEnte` returns `FfiPlainListImportResult` (bad lines),
/// not `FfiThirdPartyImportResult` (skipped warnings) — see file header.
struct EnteImportView: View {
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    @EnvironmentObject private var session: VaultSession

    let onImported: (ImportOutcome) -> Void

    @State private var showFileImporter = false
    @State private var errorMessage: String?
    /// Whether an import may be started from here now (`ImportStartGate`).
    @StateObject private var desk = ImportDesk(ImportStartGate())
    /// The gate as it is now. Changed only through `desk.update`, which
    /// keeps `ImportActivity` told in the same step.
    private var gate: ImportStartGate { desk.state }
    @State private var result: FinishedListImport?

    var body: some View {
        Group {
            if let result {
                resultView(result)
            } else {
                pickerView
            }
        }
        .navigationTitle("Ente Auth")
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
        .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.item], allowsMultipleSelection: false, onCompletion: handleFilePicked)
    }

    private var pickerView: some View {
        VStack(spacing: 20) {
            Text("Choose Ente Auth's exported .txt file.")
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

    private func resultView(_ result: FinishedListImport) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(ImportSummaryText.countsLine(result.report))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)

                if result.badLines.isEmpty {
                    Text("Every entry imported without a problem.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        if let callout = ImportSummaryText.badLinesCallout(count: result.badLines.count) {
                            Text(callout)
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(FerrumTheme.warningText)
                        }
                        ForEach(result.badLines, id: \.lineNumber) { badLine in
                            Text(ImportSummaryText.badLineDescription(badLine))
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(FerrumTheme.titleText)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 10))
                        }
                    }
                }

                Button("Done") {
                    onImported(
                        ImportOutcome(sourceTitle: "Ente Auth", report: result.report, badLineCount: result.badLines.count)
                    )
                    // Back to Import's own root list, two levels up:
                    // this screen's own two routes off the path, and
                    // nothing if they are not the last things in it
                    // (`NavigationPath.leave`).
                    path.leave(.ente)
                }
                .buttonStyle(FerrumPrimaryButtonStyle())
            }
            .padding()
        }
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
            // Refuses a file over the import limit before loading it, and
            // overwrites the bytes it read once they are decoded
            // (`ImportSizeLimit.readText`).
            guard let text = try ImportSizeLimit.readText(contentsOf: url) else {
                desk.update { $0.stopped() }
                errorMessage = ImportFailureMessage.notReadableText
                return
            }
            let imported = try session.importEnte(text: text)
            let badLines = imported.badLines
            switch imported.outcome {
            case .imported(let report):
                desk.update { $0.imported() }
                self.result = FinishedListImport(report: report, badLines: badLines)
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
                        result.wrappedValue = FinishedListImport(report: report, badLines: badLines)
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

/// The result of a file import — another app's export, a CXF file, a
/// Ferrum backup: the merge counts, plus every entry that was left out,
/// each with its own context and reason, not buried behind a count (same
/// discipline as `PlainListImportView`'s bad-line list).
struct FileImportResultView: View {
    let result: FinishedFileImport
    /// What the file's entries are called: accounts in a Ferrum backup,
    /// credentials in everything else this screen is shown for.
    var fileHolds: ImportSummaryText.FileEntries = .credentials
    let onDone: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(ImportSummaryText.countsLine(result.report))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)

                if result.skipped.isEmpty {
                    Text(ImportSummaryText.nothingSkipped(of: fileHolds))
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        if let callout = ImportSummaryText.skippedCallout(
                            count: result.skipped.count, totalSeen: result.total, of: fileHolds
                        ) {
                            Text(callout)
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(FerrumTheme.warningText)
                        }
                        ForEach(result.skipped, id: \.self) { warning in
                            Text(ImportSummaryText.skippedItemDescription(warning))
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(FerrumTheme.titleText)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 10))
                        }
                    }
                }

                Button("Done", action: onDone)
                    .buttonStyle(FerrumPrimaryButtonStyle())
            }
            .padding()
        }
    }
}

#Preview {
    NavigationStack {
        ThirdPartyImportView(path: .constant(NavigationPath()), waitingImports: WaitingImports(), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
