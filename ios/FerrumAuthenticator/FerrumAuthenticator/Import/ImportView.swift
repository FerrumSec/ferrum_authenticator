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
//  2026-12-12 (the import that asks): every source can now answer "this
//  file holds accounts you already have — which do you keep?" instead of
//  importing (`ImportChoices.swift`). This screen owns what the shell
//  holds while such an import waits (`WaitingImports`, dropped by
//  `VaultSession.lock()`) and the one destination all six sources push for
//  it (`ImportChoicesView`). The holder is handed to each source screen
//  directly: a navigation destination does not inherit environment objects
//  from the screen that declared it.
//
//  Owning the holder is also what bounds how long the core can be left
//  holding such an import (it is a file's worth of decrypted seeds). The
//  holder tells the core to drop whatever it lets go of unresolved, and
//  this screen makes sure it does let go, in the two ways that do not
//  depend on the choices screen ever having appeared: whenever the path
//  changes, and whenever what the holder holds changes, every import held
//  is settled against the path (`settlingImports` — one whose screen has
//  been covered, or whose route is not in the path, is dropped in the core
//  there and then; the screens an import is started from do the same,
//  since a view is only sure to hear of a change while it is the one on
//  screen); and when this screen itself goes away, the holder goes with it
//  and drops what is left (`WaitingImports`' `deinit`).
//
//  The "Last import finished" card's extra lines are now three different
//  things, said differently: accounts of a scanned Google code that could
//  not be imported, lines of a list that could not be read, and entries of
//  a file that were left out. The last used to borrow the first's wording
//  ("use an unsupported algorithm"), which was not true of them.
//

import SwiftUI

struct ImportView: View {
    // Real bug this session's live testing found and root-caused: this used
    // to be `@State private var path = NavigationPath()` wrapped in its own
    // `NavigationStack(path: $path)` — but `ImportView` is never a navigation
    // *root*, it's always pushed as a destination of an ancestor
    // `NavigationStack` (`CodeListView`'s or `SettingsView`'s, both via
    // `BackupFlowRoute`). Nesting a `NavigationStack` inside another one's
    // destination content is an explicitly unsupported SwiftUI pattern —
    // confirmed live: navigating here (e.g. from Add account's "Import from
    // another app" row) corrupted the whole app's Core Animation layer tree
    // into a process-wide "invalid layer" warning-triangle placeholder that
    // persisted across every screen afterward, not just this one. The fix
    // is to share the ancestor's own path instead of owning a second one —
    // every call site below that used to reset this local path to pop back
    // to Import's own root now needs `path.removeLast(n)` instead (resetting
    // the *shared* path to empty would also pop past Import, back to
    // whatever screen was behind it).
    @Binding var path: NavigationPath
    /// The lock of the sheet this screen is in, when it is in one
    /// (Settings): handed on to the two screens that have an import out
    /// for a moment, which hold it meanwhile. `nil` on the code list's own
    /// stack, where there is no sheet to keep.
    var sheetLock: SheetDismissalLock?
    @State private var lastOutcome: ImportOutcome?
    /// The shell's half of an import that is waiting for the user's
    /// choices. Wiped by `VaultSession.lock()`; `path` only ever holds its
    /// token (`ImportChoicesRoute`). When this screen goes, it goes, and
    /// tells the core to drop whatever it still held.
    @StateObject private var waitingImports = WaitingImports()

    var body: some View {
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
                    FerrumVaultImportView(path: $path, waitingImports: waitingImports, sheetLock: sheetLock) { outcome in
                        lastOutcome = outcome
                    }
                case .googleMigration:
                    GoogleMigrationImportView(path: $path, waitingImports: waitingImports) { outcome in
                        lastOutcome = outcome
                    }
                case .otherApps:
                    ThirdPartyImportView(path: $path, waitingImports: waitingImports) { outcome in
                        lastOutcome = outcome
                    }
                case .cxf:
                    CxfImportView(path: $path, waitingImports: waitingImports) { outcome in
                        lastOutcome = outcome
                    }
                case .plainList:
                    PlainListImportView(path: $path, waitingImports: waitingImports) { outcome in
                        lastOutcome = outcome
                    }
                }
            }
            .navigationDestination(for: ImportChoicesRoute.self) { route in
                ImportChoicesView(
                    token: route.token, path: $path, waitingImports: waitingImports, sheetLock: sheetLock
                )
            }
            // Not left to the choices screen: it may never appear (see the
            // note at the top). Whenever the path changes — and whenever
            // what the holder holds does.
            .settlingImports(waitingImports, in: $path)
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

            ForEach(outcome.callouts, id: \.self) { callout in
                Text(callout)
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
            // The lines under the numbers are part of what happened: they
            // are read out too.
            (["Last import from \(outcome.sourceTitle) finished: "
                + "\(outcome.report.added) added, \(outcome.report.updated) updated, \(outcome.report.skipped) skipped."]
                + outcome.callouts).joined(separator: " ")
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
    NavigationStack {
        ImportView(path: .constant(NavigationPath()))
            .environmentObject(VaultSession())
            .environmentObject(AppSettings())
    }
}
