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
//  2026-12-11: the pasted list is every secret on it, in the clear. It is
//  held in a `SecretText` and cleared as soon as the import has taken it —
//  it used to stay in memory behind the result until "Done" — as well as
//  when this screen goes away and, through `VaultSession.lock()`, the
//  moment the vault locks. A `String`: cleared means dropped, not
//  overwritten. The editor also no longer offers the list to the
//  keyboard's autocorrection and capitalisation.
//
//  2026-12-12 (the import that asks): the import can answer with questions
//  instead of a report (`ImportChoices.swift`). The result state is then
//  entered once the choices have been made, from the report the resolve
//  returns and the bad lines the first call found — which are the same
//  either way. The pasted list is given up as soon as the core has taken
//  it, also when the import then waits: after backing out of the choices
//  the user is on this screen with an empty field, and nothing imported.
//
//  2026-12-12 (review): the Import button's action asks for itself whether
//  an import may be started (`ImportStartGate`) instead of relying on the
//  button having been drawn disabled. The call into the core below is
//  synchronous, on the main actor — as every call into the core is, except
//  the three that derive a key or carry out an import that asked
//  (`VaultSession.lock()`'s own note says why that set is kept small) — so
//  a tap made while a long list is being imported waits and arrives the
//  moment the call returns, at a button that has not been redrawn. It
//  used to import the field the first tap had just emptied, which ended
//  the import that was waiting for the user's choices.
//

import SwiftUI

struct PlainListImportView: View {
    @Binding var path: NavigationPath
    @ObservedObject var waitingImports: WaitingImports
    @EnvironmentObject private var session: VaultSession

    let onImported: (ImportOutcome) -> Void

    @StateObject private var pasted = SecretText()
    @State private var errorMessage: String?
    /// Whether an import may be started from here now: asked by the
    /// button's action, every time.
    @State private var gate = ImportStartGate()
    @State private var result: FinishedListImport?

    var body: some View {
        Group {
            if let result {
                resultView(result)
            } else {
                inputView
            }
        }
        .navigationTitle("Plain otpauth:// list")
        // Whatever this screen's import is left as, it is settled from here
        // too (`settlingImports`).
        .settlingImports(waitingImports, in: $path)
        .navigationBarTitleDisplayMode(.inline)
        .background(FerrumTheme.background.ignoresSafeArea())
        .onDisappear { pasted.wipe() }
    }

    private var inputView: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Paste one otpauth:// link per line.")
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)

            TextEditor(text: $pasted.text)
                .font(.footnote.monospaced())
                // Links, not prose: nothing here should be "corrected",
                // capitalised, or learned by the keyboard.
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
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
                if gate.isImporting {
                    ProgressView().tint(FerrumTheme.onAccent)
                } else {
                    Text("Import")
                }
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .disabled(!gate.canBegin(with: .pastedList(pasted.text)))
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
                    // Back to Import's own root list: this screen's own
                    // route off the path, and nothing if it is not the
                    // last thing in it (`NavigationPath.leave`).
                    path.leave(.plainList)
                }
                .buttonStyle(FerrumPrimaryButtonStyle())
            }
            .padding()
        }
    }

    private func importTapped() {
        // Asked here, against what is true now — not left to how the
        // button was last drawn (see the note at the top). The gate's one
        // question is all of it: something in the field, no import in
        // flight, and none of this screen's waiting for the user's
        // choices.
        guard gate.begin(with: .pastedList(pasted.text)) else { return }
        errorMessage = nil
        do {
            // I3: the pasted text goes straight to the core; nothing here
            // splits lines or parses a URI itself. Its size is checked
            // first, against the same limit as an imported file.
            try ImportSizeLimit.check(text: pasted.text)
            let imported = try session.importPlainOtpauthList(text: pasted.text)
            // The core has taken it, and the result screen that follows
            // is built from the core's report, not from the list.
            pasted.wipe()
            let badLines = imported.badLines
            switch imported.outcome {
            case .imported(let report):
                gate.finished()
                result = FinishedListImport(report: report, badLines: badLines)
            case .needsChoices(let importId, let conflicts, let rest):
                gate.asked()
                let result = $result
                let errorMessage = $errorMessage
                let startGate = $gate
                waitingImports.ask(
                    importId: importId, conflicts: conflicts, rest: rest, in: session, path: $path
                ) { end in
                    startGate.wrappedValue.choicesEnded()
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
            gate.finished()
            // One fixed sentence per kind of failure, and none at all if
            // the vault locked under the import (`ImportFailureMessage`).
            errorMessage = ImportFailureMessage.message(
                for: error, otherwise: ImportFailureMessage.couldNotImportList
            )
        }
    }
}

#Preview {
    NavigationStack {
        PlainListImportView(path: .constant(NavigationPath()), waitingImports: WaitingImports(), onImported: { _ in })
            .environmentObject(VaultSession())
    }
}
