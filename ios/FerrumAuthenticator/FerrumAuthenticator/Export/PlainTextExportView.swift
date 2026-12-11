//
//  PlainTextExportView.swift
//  FerrumAuthenticator
//
//  Sprint S6, FR-EX-3: `s8`'s "Plain-text export" row (`node...zmma8s`,
//  plain secondary-colored text below the main "Export encrypted file"
//  button) wired up — picking either an `otpauth://` list or a CXF 1.0
//  JSON file, both unprotected. Presented as a sheet from `ExportView`
//  (which has no `NavigationPath` of its own to push onto, unlike the
//  Import screen's sub-screens) with its own `NavigationStack` inside.
//
//  FR-LK-5, as changed on 2026-12-11 (owner's decision: every export asks
//  for authentication again). Tapping a format row is the export, and each
//  tap authenticates afresh before the core produces a single byte:
//  `VaultSession.exportOtpauthList`/`exportCxf` do it themselves. The
//  prompt this sheet used to raise on opening is gone for the same reason
//  as `ExportView`'s — it guarded a warning and two buttons, nothing
//  secret, and with a prompt on every export it would only have been a
//  second one. `VaultHandle.exportOtpauthList`/`exportCxf`'s own doc
//  comments are explicit that the authentication and the unprotected-file
//  warning (`PlainTextExportWarning`, worded distinctly from the encrypted
//  export's "cannot recover this passphrase" warning) are entirely this
//  shell's responsibility — neither method checks anything about the
//  caller itself. The warning is on screen before either row can be
//  tapped.
//

import SwiftUI
import UniformTypeIdentifiers

/// The `FileDocument` wrapper for both plaintext export shapes — same
/// "write exactly these bytes, nothing more" shape as `FerrumVaultDocument`,
/// just not tied to the `.ferrumvault` name.
struct PlainTextExportDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    static var writableContentTypes: [UTType] { [.data] }

    var data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

struct PlainTextExportView: View {
    @EnvironmentObject private var session: VaultSession

    private enum Format: String, CaseIterable, Identifiable {
        case otpauthList
        case cxf

        var id: String { rawValue }

        var title: String {
            switch self {
            case .otpauthList: return "otpauth:// list"
            case .cxf: return "Credential Exchange (CXF) file"
            }
        }

        var subtitle: String {
            switch self {
            case .otpauthList: return "A plain text file, one link per line"
            case .cxf: return "A CXF 1.0 JSON file"
            }
        }

        var defaultFilename: String {
            switch self {
            case .otpauthList: return "ferrum-export.txt"
            case .cxf: return "ferrum-export.cxf.json"
            }
        }
    }

    @State private var isExporting = false
    @State private var exportedData: Data?
    @State private var exportedFilename = "ferrum-export.txt"
    @State private var skippedHotpCount: UInt32?
    @State private var errorMessage: String?
    @State private var showFileExporter = false
    @State private var saveConfirmationMessage: String?

    var body: some View {
        NavigationStack {
            formContent
                .background(FerrumTheme.background.ignoresSafeArea())
                .navigationTitle("Plain-text export")
                .navigationBarTitleDisplayMode(.inline)
        }
        .fileExporter(
            isPresented: $showFileExporter,
            document: PlainTextExportDocument(data: exportedData ?? Data()),
            contentType: .data,
            defaultFilename: exportedFilename,
            onCompletion: handleSaveCompletion
        )
    }

    private var formContent: some View {
        ScrollView {
            VStack(spacing: 24) {
                warningCard

                VStack(spacing: 12) {
                    ForEach(Format.allCases) { format in
                        formatRow(format)
                    }
                }

                if let errorMessage {
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.warningText)
                        .padding(10)
                        .frame(maxWidth: .infinity)
                        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                }

                if let saveConfirmationMessage {
                    Text(saveConfirmationMessage)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.accent)
                        .frame(maxWidth: .infinity)
                }

                if let skippedHotpCount, skippedHotpCount > 0 {
                    Text("\(skippedHotpCount) counter-based (HOTP) account\(skippedHotpCount == 1 ? "" : "s") can't be represented in a CXF file and \(skippedHotpCount == 1 ? "was" : "were") left out.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.warningText)
                        .multilineTextAlignment(.center)
                }
            }
            .padding()
        }
    }

    private var warningCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(PlainTextExportWarning.title)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(FerrumTheme.warningText)
            Text(PlainTextExportWarning.text)
                .font(.footnote)
                .foregroundStyle(FerrumTheme.warningText)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.warningBorder, lineWidth: 1))
        .accessibilityElement(children: .combine)
    }

    private func formatRow(_ format: Format) -> some View {
        Button {
            export(as: format)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(format.title)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(FerrumTheme.titleText)
                    Text(format.subtitle)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                }
                Spacer()
                Image(systemName: "square.and.arrow.up")
                    .foregroundStyle(FerrumTheme.accent)
            }
            .padding(16)
            .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .disabled(session.entries.isEmpty || isExporting)
    }

    private func export(as format: Format) {
        // One export at a time: a second tap while the prompt is up must
        // not queue a second export behind it.
        guard !isExporting else { return }
        isExporting = true
        errorMessage = nil
        saveConfirmationMessage = nil
        skippedHotpCount = nil

        Task {
            defer { isExporting = false }
            do {
                // FR-LK-5: both calls authenticate afresh, every time,
                // before the core produces anything.
                switch format {
                case .otpauthList:
                    // I3: the core already produced the final plaintext;
                    // this view only hands those bytes to the system save
                    // sheet.
                    let text = try await session.exportOtpauthList()
                    exportedData = Data(text.utf8)
                case .cxf:
                    let result = try await session.exportCxf()
                    exportedData = result.data
                    skippedHotpCount = result.skippedHotp
                }
                exportedFilename = format.defaultFilename
                showFileExporter = true
            } catch {
                errorMessage = ExportFailureMessage.message(for: error)
            }
        }
    }

    private func handleSaveCompletion(_ result: Result<URL, Error>) {
        switch result {
        case .success:
            saveConfirmationMessage = "File saved."
        case .failure(let error):
            let nsError = error as NSError
            if nsError.domain == NSCocoaErrorDomain, nsError.code == NSUserCancelledError {
                break
            }
            errorMessage = "Couldn't save the file (\(error.localizedDescription))."
        }
        exportedData = nil
    }
}

#Preview {
    PlainTextExportView()
        .environmentObject(VaultSession())
}
