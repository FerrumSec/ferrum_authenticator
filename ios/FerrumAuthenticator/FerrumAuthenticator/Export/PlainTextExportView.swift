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
//  2026-12-11: what the core hands back here is every account's secret in
//  the clear, so it is held in a `SecretBytes` — a buffer of this app's
//  own that is *overwritten*, not just released — from the moment it
//  arrives until the save sheet has finished with it (saved or cancelled)
//  or the vault locks, whichever comes first; and should this sheet go
//  away with bytes still held, they are overwritten when the holder is
//  released with it. The document handed to the save sheet shares that
//  buffer rather than copying it. What stays out of reach, and is said
//  plainly: the `otpauth://` list arrives from the core as a Swift
//  `String`, which can only be dropped; and once the save sheet has the
//  document, the system writes it out through buffers — and, as far as is
//  known, a staging file — of its own (`TemporaryFiles` empties the folder
//  it would be in).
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
    @StateObject private var exported = SecretBytes()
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
            document: PlainTextExportDocument(data: exported.data ?? Data()),
            contentTypes: [.data],
            defaultFilename: exportedFilename,
            onCompletion: handleSaveCompletion,
            // Cancel has a handler of its own: `onCompletion` is not
            // promised to be called for it.
            onCancellation: saveSheetEnded
        )
        .reportingSaveSheet(isUp: showFileExporter, to: session.temporaryFiles)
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
        // Off only for a vault the core has said, at its latest read, has
        // no accounts — not while the list cannot be read: the export asks
        // the core itself (`ExportAccounts`).
        .disabled(
            !ExportAccounts.isOffered(accountCount: session.entries.count, reading: session.entriesReading)
                || isExporting
        )
    }

    private func export(as format: Format) {
        // One export at a time: a second tap while the prompt is up must
        // not queue a second export behind it.
        guard !isExporting else { return }
        isExporting = true
        errorMessage = nil
        saveConfirmationMessage = nil
        skippedHotpCount = nil

        // Every seed in the vault is about to come back in the clear,
        // after a suspension (the Face ID prompt). It is held for the save
        // sheet only if the vault is still in the opening it was asked of:
        // a lock while the prompt was up has already emptied `exported`,
        // and a list arriving after it must not refill it.
        let opening = session.opening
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
                    //
                    // The list is a `String`; its bytes are copied once,
                    // into the buffer `exported` will overwrite, and the
                    // `String` is dropped at the end of this scope.
                    let text = try await session.exportOtpauthList()
                    try session.requireStill(opening)
                    exported.hold(WipeableBytes.utf8(of: text))
                case .cxf:
                    var result = try await session.exportCxf()
                    // The copy the binding handed over is this function's
                    // alone; overwrite it rather than just let it go —
                    // also when it arrived too late to be used.
                    defer { result.data.overwriteWithZeros() }
                    try session.requireStill(opening)
                    exported.hold(WipeableBytes(copying: result.data))
                    skippedHotpCount = result.skippedHotp
                }
                exportedFilename = format.defaultFilename
                showFileExporter = true
            } catch {
                // `nil` — nothing shown — if the vault locked meanwhile.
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
            errorMessage = ExportFailureMessage.notSaved
        }
        saveSheetEnded()
    }

    /// Saved, failed or cancelled: the save sheet is finished with the
    /// bytes.
    private func saveSheetEnded() {
        exported.wipe()
        session.temporaryFiles.saveSheetFinished()
    }
}

#Preview {
    PlainTextExportView()
        .environmentObject(VaultSession())
}
