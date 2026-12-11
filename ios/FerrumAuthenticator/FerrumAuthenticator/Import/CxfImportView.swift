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

import SwiftUI
import UniformTypeIdentifiers

struct CxfImportView: View {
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
                resultView(result)
            } else {
                pickerView
            }
        }
        .navigationTitle("Credential Exchange file")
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

    private func resultView(_ result: FfiThirdPartyImportResult) -> some View {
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
                        // FR-IM-4: HOTP credentials (CXF has no HOTP type)
                        // and any other unsupported credential show up here
                        // individually, not just as a number.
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

                Button("Done") {
                    onImported(
                        ImportOutcome(
                            sourceTitle: "Credential Exchange file",
                            report: result.report,
                            unsupportedCount: UInt32(result.skipped.count)
                        )
                    )
                    // Pop exactly one level — back to Import's own root
                    // list, not past it (this path is now shared with
                    // whichever ancestor stack pushed Import itself).
                    path.removeLast()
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
            // I3: this shell only reads raw bytes off disk and decodes them
            // as UTF-8 text — parsing the CXF JSON happens entirely inside
            // `importCxf`, in Rust. The read refuses a file over the import
            // limit before loading it, and overwrites the bytes it read
            // once they are decoded (`ImportSizeLimit.readText`).
            guard let text = try ImportSizeLimit.readText(contentsOf: url) else {
                isImporting = false
                errorMessage = "That file isn't readable text."
                return
            }
            let imported = try session.importCxf(text: text)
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

#Preview {
    NavigationStack {
        CxfImportView(path: .constant(NavigationPath()), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
