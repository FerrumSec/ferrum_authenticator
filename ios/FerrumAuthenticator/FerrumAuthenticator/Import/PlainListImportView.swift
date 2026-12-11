//
//  PlainListImportView.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-IM-3: paste a plain `otpauth://` list, one URI per line.
//  Not a separate artboard in the live Quar file (same note as
//  `FerrumVaultImportView`) — a plain paste area plus a native `Form` for
//  the result, rather than invented card styling.
//
//  FR-IM-3's acceptance test is "bad lines are listed and good lines are
//  imported" — this screen stays on its own result state (listing every
//  `FfiBadLine` with its line number and specific reason) before the user
//  taps "Done" to pop back to the Import root's shared "Last import"
//  card, so the bad-line detail is shown once, prominently, rather than
//  only as a count on a screen the user has already left.
//

import SwiftUI

struct PlainListImportView: View {
    @Binding var path: NavigationPath
    @EnvironmentObject private var session: VaultSession

    let onImported: (ImportOutcome) -> Void

    @State private var text = ""
    @State private var errorMessage: String?
    @State private var isImporting = false
    @State private var result: FfiPlainListImportResult?

    var body: some View {
        Group {
            if let result {
                resultView(result)
            } else {
                inputView
            }
        }
        .navigationTitle("Plain otpauth:// list")
        .navigationBarTitleDisplayMode(.inline)
        .background(FerrumTheme.background.ignoresSafeArea())
    }

    private var inputView: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Paste one otpauth:// link per line.")
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)

            TextEditor(text: $text)
                .font(.footnote.monospaced())
                .scrollContentBackground(.hidden)
                .frame(minHeight: 200)
                .padding(8)
                .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
                .accessibilityLabel("otpauth links, one per line")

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
                importTapped()
            } label: {
                if isImporting {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text("Import")
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isImporting)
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
                    Text("Every line imported without a problem.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        if let callout = ImportSummaryText.badLinesCallout(count: result.badLines.count) {
                            Text(callout)
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(FerrumTheme.warningText)
                        }

                        // FR-IM-3: every bad line's reason is shown here,
                        // not just a count — this is the "not buried" part
                        // of the acceptance test.
                        ForEach(result.badLines, id: \.lineNumber) { badLine in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(ImportSummaryText.badLineDescription(badLine))
                                    .font(.footnote.weight(.medium))
                                    .foregroundStyle(FerrumTheme.titleText)
                            }
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 10))
                        }
                    }
                }

                Button("Done") {
                    onImported(
                        ImportOutcome(
                            sourceTitle: "Plain otpauth:// list",
                            report: result.report,
                            badLineCount: result.badLines.count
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

    private func importTapped() {
        isImporting = true
        errorMessage = nil
        do {
            // I3: the pasted text goes straight to the core; nothing here
            // splits lines or parses a URI itself. Its size is checked
            // first, against the same limit as an imported file.
            try ImportSizeLimit.check(text: text)
            let imported = try session.importPlainOtpauthList(text: text)
            isImporting = false
            result = imported
        } catch let error as FfiVaultError {
            isImporting = false
            errorMessage = VaultFileErrorMessage.message(for: error)
        } catch is ImportSizeLimit.TooLarge {
            isImporting = false
            errorMessage = ImportSizeLimit.tooLargeMessage
        } catch {
            isImporting = false
            errorMessage = error.localizedDescription
        }
    }
}

#Preview {
    NavigationStack {
        PlainListImportView(path: .constant(NavigationPath()), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
