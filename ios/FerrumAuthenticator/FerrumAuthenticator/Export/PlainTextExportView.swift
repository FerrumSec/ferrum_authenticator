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
//  FR-LK-5: a fresh, action-scoped re-authentication exactly like
//  `ExportView`'s own `.task { await authorize() }` — this sheet asks
//  again even though `ExportView` itself already did, since presenting it
//  is itself a new sensitive action distinct from "the Export screen is
//  open." `VaultHandle.exportOtpauthList`/`exportCxf`'s own doc comments
//  are explicit that this re-authentication plus the unprotected-file
//  warning (`PlainTextExportWarning`, worded distinctly from the encrypted
//  export's "cannot recover this passphrase" warning) are entirely this
//  shell's responsibility — neither method checks anything about the
//  caller itself.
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

    private enum Stage {
        case authorizing
        case authorizationFailed(String)
        case ready
    }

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

    @State private var stage: Stage = .authorizing
    @State private var selectedFormat: Format?
    @State private var exportedData: Data?
    @State private var exportedFilename = "ferrum-export.txt"
    @State private var skippedHotpCount: UInt32?
    @State private var errorMessage: String?
    @State private var showFileExporter = false
    @State private var saveConfirmationMessage: String?

    var body: some View {
        NavigationStack {
            Group {
                switch stage {
                case .authorizing:
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                case .authorizationFailed(let message):
                    authorizationFailedState(message)
                case .ready:
                    formContent
                }
            }
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Plain-text export")
            .navigationBarTitleDisplayMode(.inline)
        }
        .task { await authorize() }
        .fileExporter(
            isPresented: $showFileExporter,
            document: PlainTextExportDocument(data: exportedData ?? Data()),
            contentType: .data,
            defaultFilename: exportedFilename,
            onCompletion: handleSaveCompletion
        )
    }

    private func authorize() async {
        do {
            try await session.withFreshAuthentication(reason: "Confirm it's you to export an unprotected copy of your vault") {}
            stage = .ready
        } catch {
            stage = .authorizationFailed(VaultSessionError.from(error).message)
        }
    }

    private func authorizationFailedState(_ message: String) -> some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.fill")
                .font(.largeTitle)
                .foregroundStyle(FerrumTheme.secondaryText)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
            Button("Try again") {
                stage = .authorizing
                Task { await authorize() }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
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
        .disabled(session.entries.isEmpty)
    }

    private func export(as format: Format) {
        errorMessage = nil
        saveConfirmationMessage = nil
        skippedHotpCount = nil

        switch format {
        case .otpauthList:
            // I3: the core already produced the final plaintext; this view
            // only hands those bytes to the system save sheet.
            let text = session.exportOtpauthList()
            exportedData = Data(text.utf8)
        case .cxf:
            let result = session.exportCxf()
            exportedData = result.data
            skippedHotpCount = result.skippedHotp
        }
        exportedFilename = format.defaultFilename
        showFileExporter = true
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
