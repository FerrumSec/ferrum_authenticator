//
//  ImportView.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-IM-1/FR-IM-2/FR-IM-3 (`s7` "Import" artboard, read live
//  via the Quar MCP tools): a source picker, in the live scene graph's own
//  top-to-bottom order — Ferrum vault file, Google Authenticator, Other
//  authenticator apps, Credential Exchange file, Plain otpauth:// list —
//  followed by a "Last import finished" result card and a footer caption.
//
//  Sprint S6, FR-IM-4/FR-IM-5: adds the remaining two rows the live
//  artboard always had — "Other authenticator apps" (Aegis/2FAS/Ente/
//  Proton, one sub-picker, see `ThirdPartyImportView`'s own header note)
//  and "Credential Exchange file" (CXF 1.0, `CxfImportView`) — in the live
//  artboard's own order: vault file, Google Authenticator, other apps,
//  CXF, plain list.
//
//  Scope note (S5, kept for history): the live artboard has five source rows; that sprint only
//  covers three (FR-IM-1/2/3 — `.ferrumvault`, Google Authenticator,
//  plain `otpauth://` list). "Other authenticator apps" (Aegis/2FAS/Ente/
//  Proton, FR-IM-5) and "Credential Exchange file" (CXF 1.0, FR-IM-4) are
//  S6's job per `docs/SPRINTPLAN.md` — both rows are deliberately omitted
//  rather than kept as dead taps, per this sprint's own instruction not to
//  add placeholder rows that lead nowhere. The remaining three rows keep
//  their relative order from the live artboard.
//
//  This screen owns its own `NavigationPath`, independent of whichever
//  stack pushed `ImportView` itself (Settings' BACKUP section, or Add
//  account's "Import" row — see `BackupFlowRoute`) — same reasoning as
//  `CodeListView` owning the add-account flow's path: each of the three
//  source screens below can pop all the way back to this root in one step
//  after a finished import, regardless of which one the user picked.
//

import SwiftUI

/// What the "Last import finished" card (`s7_result`) shows — the shared
/// `FfiMergeReport` counts every import source produces, plus the two
/// source-specific callouts (`s7` itself has no room for these, so they're
/// appended as extra lines, not squeezed into the three-column layout).
struct ImportOutcome: Equatable {
    var sourceTitle: String
    var report: FfiMergeReport
    var unsupportedCount: UInt32 = 0
    var badLineCount: Int = 0
}

private enum ImportRoute: Hashable {
    case ferrumVault
    case googleMigration
    case otherApps
    case cxf
    case plainList
}

struct ImportView: View {
    @State private var path = NavigationPath()
    @State private var lastOutcome: ImportOutcome?

    var body: some View {
        NavigationStack(path: $path) {
            ScrollView {
                VStack(spacing: 20) {
                    Text("Bring your accounts from a backup\nor from another authenticator.")
                        .font(.subheadline)
                        .foregroundStyle(FerrumTheme.secondaryText)
                        .multilineTextAlignment(.center)

                    NavigationLink(value: ImportRoute.ferrumVault) {
                        ImportSourceRow(
                            iconName: "VaultFileIcon",
                            title: "Ferrum vault file",
                            subtitle: ".ferrumvault, encrypted"
                        )
                    }

                    NavigationLink(value: ImportRoute.googleMigration) {
                        ImportSourceRow(
                            iconName: "GoogleAuthIcon",
                            title: "Google Authenticator",
                            subtitle: "Scan its export QR codes"
                        )
                    }

                    NavigationLink(value: ImportRoute.otherApps) {
                        ImportSourceRow(
                            iconName: "DownloadIcon",
                            title: "Other authenticator apps",
                            subtitle: "Aegis, 2FAS, Ente Auth, Proton"
                        )
                    }

                    NavigationLink(value: ImportRoute.cxf) {
                        ImportSourceRow(
                            iconName: "ExchangeIcon",
                            title: "Credential Exchange file",
                            subtitle: "CXF 1.0 JSON"
                        )
                    }

                    NavigationLink(value: ImportRoute.plainList) {
                        ImportSourceRow(
                            iconName: "PlainListIcon",
                            title: "Plain otpauth:// list",
                            subtitle: "One URI per line"
                        )
                    }

                    if let lastOutcome {
                        ImportResultCard(outcome: lastOutcome)
                    }

                    Text("Imported entries are checked for duplicates.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.labelText)
                        .multilineTextAlignment(.center)
                }
                .padding()
            }
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Import")
            .navigationBarTitleDisplayMode(.inline)
            .navigationDestination(for: ImportRoute.self) { route in
                switch route {
                case .ferrumVault:
                    FerrumVaultImportView(path: $path) { report in
                        lastOutcome = ImportOutcome(sourceTitle: "Ferrum vault file", report: report)
                    }
                case .googleMigration:
                    GoogleMigrationImportView(path: $path) { outcome in
                        lastOutcome = outcome
                    }
                case .otherApps:
                    ThirdPartyImportView(path: $path) { outcome in
                        lastOutcome = outcome
                    }
                case .cxf:
                    CxfImportView(path: $path) { outcome in
                        lastOutcome = outcome
                    }
                case .plainList:
                    PlainListImportView(path: $path) { outcome in
                        lastOutcome = outcome
                    }
                }
            }
        }
    }
}

private struct ImportSourceRow: View {
    let iconName: String
    let title: String
    let subtitle: String

    var body: some View {
        HStack(spacing: 16) {
            RoundedRectangle(cornerRadius: 10)
                .fill(FerrumTheme.iconBadgeBackground)
                .frame(width: 36, height: 36)
                .overlay(
                    Image(iconName)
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

/// `s7_result`'s "Last import finished" card: a green success dot, title,
/// and three stat columns (added/updated/skipped) in `JetBrains Mono`.
/// `unsupportedCount`/`badLineCount` have no column of their own in the
/// live artboard — they're appended as extra callout lines below it,
/// matching each one's own screen's wording (see
/// `GoogleMigrationImportView`/`PlainListImportView`) rather than being
/// shown only here for the first time.
private struct ImportResultCard: View {
    let outcome: ImportOutcome

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 8) {
                ZStack {
                    Circle().fill(FerrumTheme.accent).frame(width: 22, height: 22)
                    Image("CheckmarkIcon")
                        .renderingMode(.template)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 11, height: 9)
                        .foregroundStyle(FerrumTheme.onAccent)
                }
                Text("Last import finished")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
            }

            HStack {
                statColumn(value: outcome.report.added, label: "added")
                Spacer()
                statColumn(value: outcome.report.updated, label: "updated")
                Spacer()
                statColumn(value: outcome.report.skipped, label: "skipped")
            }

            if let unsupportedCallout = ImportSummaryText.unsupportedCallout(count: outcome.unsupportedCount) {
                Text(unsupportedCallout)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
            }

            if let badLinesCallout = ImportSummaryText.badLinesCallout(count: outcome.badLineCount) {
                Text("\(badLinesCallout) and were skipped.")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(FerrumTheme.successBackground, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.successBorder, lineWidth: 1))
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "Last import from \(outcome.sourceTitle) finished: "
                + "\(outcome.report.added) added, \(outcome.report.updated) updated, \(outcome.report.skipped) skipped."
        )
    }

    private func statColumn(value: UInt32, label: String) -> some View {
        VStack(spacing: 2) {
            Text("\(value)")
                .font(.system(.title2, design: .monospaced).weight(.bold))
                .foregroundStyle(FerrumTheme.titleText)
            Text(label)
                .font(.caption)
                .foregroundStyle(FerrumTheme.secondaryText)
        }
    }
}

#Preview {
    ImportView()
        .environmentObject(VaultSession())
        .environmentObject(AppSettings())
}
