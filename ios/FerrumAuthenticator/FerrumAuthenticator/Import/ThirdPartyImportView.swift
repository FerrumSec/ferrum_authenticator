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

import SwiftUI
import UniformTypeIdentifiers

/// The four sources behind "Other authenticator apps." `importEnte` is
/// handled by a dedicated small view (`EnteImportView`) since its result
/// type is `FfiPlainListImportResult`, not `FfiThirdPartyImportResult` — see
/// file header.
enum ThirdPartySource: String, Identifiable, CaseIterable {
    case aegis
    case twofas
    case proton

    var id: String { rawValue }

    var title: String {
        switch self {
        case .aegis: return "Aegis"
        case .twofas: return "2FAS"
        case .proton: return "Proton Authenticator"
        }
    }

    var subtitle: String {
        switch self {
        case .aegis: return "Plaintext export (.json)"
        case .twofas: return "Plaintext backup (.2fas)"
        case .proton: return "Export without a password"
        }
    }
}

private enum ThirdPartyRoute: Hashable {
    case source(ThirdPartySource)
    case ente
}

struct ThirdPartyImportView: View {
    @Binding var path: NavigationPath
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
                ThirdPartySourceImportView(source: source, path: $path, onImported: onImported)
            case .ente:
                EnteImportView(path: $path, onImported: onImported)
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
    @EnvironmentObject private var session: VaultSession

    let onImported: (ImportOutcome) -> Void

    @State private var showFileImporter = false
    @State private var errorMessage: String?
    @State private var isImporting = false
    @State private var result: FfiThirdPartyImportResult?

    var body: some View {
        Group {
            if let result {
                ThirdPartyResultView(sourceTitle: source.title, result: result) {
                    onImported(
                        ImportOutcome(
                            sourceTitle: source.title,
                            report: result.report,
                            unsupportedCount: UInt32(result.skipped.count)
                        )
                    )
                    // Pop exactly two levels — Import -> "Other
                    // authenticator apps" -> this source -- back to
                    // Import's own root list, not past it (this path is
                    // now shared with whichever ancestor stack pushed
                    // Import itself).
                    path.removeLast(2)
                }
            } else {
                pickerView
            }
        }
        .navigationTitle(source.title)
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
                showFileImporter = true
            } label: {
                if isImporting {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text("Choose file")
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(isImporting)
        }
        .padding()
    }

    private func handleFilePicked(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            importFile(at: url)
        case .failure(let error):
            errorMessage = "Couldn't open that file (\(error.localizedDescription))."
        }
    }

    private func importFile(at url: URL) {
        isImporting = true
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
                isImporting = false
                errorMessage = "That file isn't readable text."
                return
            }
            let imported: FfiThirdPartyImportResult
            switch source {
            case .aegis: imported = try session.importAegis(text: text)
            case .twofas: imported = try session.importTwofas(text: text)
            case .proton: imported = try session.importProton(text: text)
            }
            isImporting = false
            self.result = imported
        } catch let error as FfiVaultError {
            isImporting = false
            errorMessage = VaultFileErrorMessage.message(for: error)
        } catch is ImportSizeLimit.TooLarge {
            isImporting = false
            errorMessage = ImportSizeLimit.tooLargeMessage
        } catch {
            isImporting = false
            errorMessage = "Couldn't read that file (\(error.localizedDescription))."
        }
    }
}

/// Ente Auth's own screen: same file-picker shape, but
/// `VaultSession.importEnte` returns `FfiPlainListImportResult` (bad lines),
/// not `FfiThirdPartyImportResult` (skipped warnings) — see file header.
struct EnteImportView: View {
    @Binding var path: NavigationPath
    @EnvironmentObject private var session: VaultSession

    let onImported: (ImportOutcome) -> Void

    @State private var showFileImporter = false
    @State private var errorMessage: String?
    @State private var isImporting = false
    @State private var result: FfiPlainListImportResult?

    var body: some View {
        Group {
            if let result {
                resultView(result)
            } else {
                pickerView
            }
        }
        .navigationTitle("Ente Auth")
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
                showFileImporter = true
            } label: {
                if isImporting {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text("Choose file")
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(isImporting)
        }
        .padding()
    }

    private func resultView(_ result: FfiPlainListImportResult) -> some View {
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
                    // Pop exactly two levels — Import -> "Other
                    // authenticator apps" -> Ente Auth -- back to Import's
                    // own root list, not past it (this path is now shared
                    // with whichever ancestor stack pushed Import itself).
                    path.removeLast(2)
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
        case .failure(let error):
            errorMessage = "Couldn't open that file (\(error.localizedDescription))."
        }
    }

    private func importFile(at url: URL) {
        isImporting = true
        errorMessage = nil

        let didStartAccessing = url.startAccessingSecurityScopedResource()
        defer { if didStartAccessing { url.stopAccessingSecurityScopedResource() } }

        do {
            // Refuses a file over the import limit before loading it, and
            // overwrites the bytes it read once they are decoded
            // (`ImportSizeLimit.readText`).
            guard let text = try ImportSizeLimit.readText(contentsOf: url) else {
                isImporting = false
                errorMessage = "That file isn't readable text."
                return
            }
            let imported = try session.importEnte(text: text)
            isImporting = false
            self.result = imported
        } catch let error as FfiVaultError {
            isImporting = false
            errorMessage = VaultFileErrorMessage.message(for: error)
        } catch is ImportSizeLimit.TooLarge {
            isImporting = false
            errorMessage = ImportSizeLimit.tooLargeMessage
        } catch {
            isImporting = false
            errorMessage = "Couldn't read that file (\(error.localizedDescription))."
        }
    }
}

/// `FfiThirdPartyImportResult`'s shared result display — merge counts plus
/// every skipped item's own context + reason, not buried behind a count
/// (same discipline as `PlainListImportView`'s bad-line list).
private struct ThirdPartyResultView: View {
    let sourceTitle: String
    let result: FfiThirdPartyImportResult
    let onDone: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(ImportSummaryText.countsLine(result.report))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)

                if result.skipped.isEmpty {
                    Text("Every credential imported without a problem.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        if let callout = ImportSummaryText.skippedCredentialsCallout(count: result.skipped.count, totalSeen: result.total) {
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
        ThirdPartyImportView(path: .constant(NavigationPath()), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
