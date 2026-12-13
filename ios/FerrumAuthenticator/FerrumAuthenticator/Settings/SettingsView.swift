//
//  SettingsView.swift
//  FerrumAuthenticator
//
//  Sprint S4 (`s9` "Settings" artboard, read live via the Quar MCP tools):
//  presented as a modal sheet with a "Done" button, matching the
//  artboard's own nav bar exactly (title "Settings", trailing green
//  "Done"). Three sections in the real scene graph — SECURITY, BACKUP,
//  ABOUT — each a single rounded card of stacked rows with hairline
//  dividers (`#0e131a` fill, `#1f2833` 1px stroke/dividers), section
//  headers in small gray caps (`#5c6877`).
//
//  S4's actual job (FR-ST-1) was only the four SECURITY rows that sprint
//  could make do something: Auto-lock (FR-LK-2), Hide codes until tapped
//  (FR-CD-3), Clear clipboard (FR-CD-2's expiry), and Appearance. "App
//  lock" is a read-only status row (FR-LK-1/FR-LK-6 make some device
//  authentication mandatory — there is nothing to toggle). ABOUT's rows
//  were reproduced for visual fidelity only, with no navigation
//  destination.
//
//  Sprint S5 wired up BACKUP's two rows for real: Export backup
//  (FR-EX-1) and Import (FR-IM-1/2/3), both pushed via the shared
//  `BackupFlowRoute` (see that file's own doc comment for why it's not
//  tied to one specific `NavigationPath`).
//
//  Sprint S7 (FR-ST-2/FR-ST-3/FR-CD-5) finishes ABOUT for real — "Why
//  this app is offline" and "Open-source licences" now push real pages
//  (`HelpPages.swift`), "Source code" is a real `Link` to this repo, and
//  "Version" reads a real build hash alongside the bundle's own version
//  strings (`BuildInfo.swift`) — and adds a TROUBLESHOOTING section the
//  live artboard has no node for at all, pointing a rejected-code question
//  at device clock drift (FR-CD-5) rather than a network time check (I1).
//
//  2026-12-13: this sheet cannot be swiped away while an import started
//  inside it is out — a backup being opened, or an import that asked being
//  carried out (`SheetDismissalLock`). The modifier that does it is here,
//  on the content the sheet is rooted in, because that is where it is
//  documented to work; the screens that know an import is out are pushed
//  several levels down, and hold the lock this view hands to `ImportView`.
//  It stops a swipe only: "Done" below, and the vault locking, dismiss the
//  sheet as before.
//

import LocalAuthentication
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var settings: AppSettings
    @Environment(\.dismiss) private var dismiss
    // Needed so `ImportView` (pushed below via `BackupFlowRoute`) can share
    // this stack's own path instead of nesting a second `NavigationStack`
    // inside it — see `ImportView`'s own header comment for the bug that
    // caused and the fix.
    @State private var path = NavigationPath()
    /// Held by the import screens pushed below while an import is out;
    /// keeps this sheet from being swiped away meanwhile.
    @StateObject private var dismissalLock = SheetDismissalLock()

    var body: some View {
        NavigationStack(path: $path) {
            ScrollView {
                VStack(spacing: 24) {
                    securitySection
                    backupSection
                    aboutSection
                    troubleshootingSection
                    Text("No network access. No telemetry.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                        .padding(.top, 4)
                }
                .padding(.horizontal, 20)
                .padding(.top, 16)
                .padding(.bottom, 32)
            }
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .foregroundStyle(FerrumTheme.accent)
                        .fontWeight(.semibold)
                }
            }
            .navigationDestination(for: BackupFlowRoute.self) { route in
                switch route {
                case .export:
                    ExportView()
                case .importFlow:
                    ImportView(path: $path, sheetLock: dismissalLock)
                }
            }
            .navigationDestination(for: SettingsInfoRoute.self) { route in
                switch route {
                case .offlineExplanation:
                    OfflineExplanationView()
                case .licenses:
                    LicensesView()
                case .clockDrift:
                    ClockDriftHelpView()
                }
            }
        }
        // On the sheet's own content, not on a screen pushed inside it
        // (see the note at the top).
        .interactiveDismissDisabled(dismissalLock.isLocked)
    }

    // MARK: SECURITY

    private var securitySection: some View {
        SettingsSection(title: "SECURITY") {
            SettingsInfoRow(label: "App lock", value: appLockStatus)

            SettingsDivider()

            SettingsMenuRow(label: "Auto-lock", value: settings.autoLockTiming.displayName) {
                ForEach(AutoLockTiming.allCases) { timing in
                    Button(timing.displayName) { settings.autoLockTiming = timing }
                }
            }

            SettingsDivider()

            SettingsToggleRow(
                label: "Hide codes until tapped",
                isOn: $settings.hideCodesUntilTapped
            )

            SettingsDivider()

            SettingsMenuRow(label: "Clear clipboard", value: settings.clipboardExpiry.displayName) {
                ForEach(ClipboardExpiry.allCases) { expiry in
                    Button(expiry.displayName) { settings.clipboardExpiry = expiry }
                }
            }

            SettingsDivider()

            SettingsMenuRow(label: "Appearance", value: settings.appearance.displayName) {
                ForEach(AppearanceMode.allCases) { mode in
                    Button(mode.displayName) { settings.appearance = mode }
                }
            }
        }
    }

    /// FR-LK-1/FR-LK-6: there's no toggle here because some device
    /// authentication is mandatory for Ferrum to store anything at all —
    /// this just names which kind this device offers.
    private var appLockStatus: String {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            return "Not available"
        }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        default: return "Passcode"
        }
    }

    // MARK: BACKUP

    private var backupSection: some View {
        SettingsSection(title: "BACKUP") {
            NavigationLink(value: BackupFlowRoute.export) {
                SettingsNavigationRow(label: "Export backup", value: exportStatusText)
            }
            SettingsDivider()
            NavigationLink(value: BackupFlowRoute.importFlow) {
                SettingsNavigationRow(label: "Import", value: nil, showsChevron: true)
            }
        }
    }

    /// `s9`'s own row shows no chevron on "Export backup" (only "Import"
    /// draws one in the live scene graph) — kept even though the row is
    /// now tappable, same precedent as the "App lock" status row having no
    /// chevron while still being informative.
    private var exportStatusText: String {
        guard let lastExportTimestamp = settings.lastExportTimestamp else {
            return "Not yet backed up"
        }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .none
        return "Backed up \(formatter.string(from: lastExportTimestamp))"
    }

    // MARK: ABOUT (FR-ST-2/FR-ST-3)

    /// Sprint S7: every row here now has a real destination.
    /// Order matches the live `s9` scene graph's y-positions exactly (Why
    /// offline, Licences, Version, Source code, top to bottom) — an S4 fix
    /// kept: Version and Source code were swapped in an earlier draft of
    /// this file.
    private var aboutSection: some View {
        SettingsSection(title: "ABOUT") {
            NavigationLink(value: SettingsInfoRoute.offlineExplanation) {
                SettingsNavigationRow(label: "Why this app is offline", value: nil, showsChevron: true)
            }
            SettingsDivider()
            NavigationLink(value: SettingsInfoRoute.licenses) {
                SettingsNavigationRow(label: "Open-source licences", value: nil, showsChevron: true)
            }
            SettingsDivider()
            SettingsStaticRow(label: "Version", value: BuildInfo.versionString())
            SettingsDivider()
            Link(destination: sourceCodeURL) {
                SettingsNavigationRow(label: "Source code", value: nil, showsChevron: true)
            }
        }
    }

    /// This repository's own GitHub URL (FR-ST-2's "source link") — opens
    /// in Safari via a plain `Link`, not an in-app browser, matching how
    /// every other "leaves the app" affordance here (the share sheet in
    /// Export) behaves.
    private var sourceCodeURL: URL {
        URL(string: "https://github.com/FerrumSec/ferrum_authenticator")!
    }

    // MARK: TROUBLESHOOTING (FR-CD-5)

    /// Not in the live `s9` scene graph at all — this sprint's own
    /// addition, styled to match every other section's card/row look
    /// rather than inventing a different one. Explains a rejected code via
    /// device clock drift and points at iOS's own Date & Time setting;
    /// never checks the network for the time itself (I1) — see
    /// `ClockDriftHelpView`'s own doc comment.
    private var troubleshootingSection: some View {
        SettingsSection(title: "TROUBLESHOOTING") {
            NavigationLink(value: SettingsInfoRoute.clockDrift) {
                SettingsNavigationRow(label: "Codes look wrong?", value: nil, showsChevron: true)
            }
        }
    }
}

/// Sprint S7: the three static Settings sub-pages this sprint adds real
/// destinations for (`HelpPages.swift`) — a `NavigationPath`-friendly enum
/// alongside `BackupFlowRoute`/`EntryDetailRoute`, same pattern.
private enum SettingsInfoRoute: Hashable {
    case offlineExplanation
    case licenses
    case clockDrift
}

// MARK: - Shared row/section pieces, styled from the `s9` scene graph's values

private struct SettingsSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.caption.weight(.bold))
                .foregroundStyle(FerrumTheme.secondaryText.opacity(0.8))
                .padding(.leading, 4)

            VStack(spacing: 0) { content }
                .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
                .overlay(
                    RoundedRectangle(cornerRadius: 16)
                        .strokeBorder(FerrumTheme.cardStroke, lineWidth: 1)
                )
        }
    }
}

private struct SettingsDivider: View {
    var body: some View {
        Divider().background(FerrumTheme.cardStroke).padding(.leading, 16)
    }
}

private struct SettingsInfoRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack {
            Text(label)
                .font(.body)
                .foregroundStyle(FerrumTheme.titleText)
            Spacer()
            Text(value)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
        }
        .padding(16)
        .accessibilityElement(children: .combine)
    }
}

private struct SettingsToggleRow: View {
    let label: String
    @Binding var isOn: Bool

    var body: some View {
        Toggle(isOn: $isOn) {
            Text(label)
                .font(.body)
                .foregroundStyle(FerrumTheme.titleText)
        }
        .tint(FerrumTheme.accent)
        .padding(16)
    }
}

private struct SettingsMenuRow<MenuItems: View>: View {
    let label: String
    let value: String
    @ViewBuilder let menuItems: MenuItems

    var body: some View {
        Menu {
            menuItems
        } label: {
            HStack {
                Text(label)
                    .font(.body)
                    .foregroundStyle(FerrumTheme.titleText)
                Spacer()
                Text(value)
                    .font(.subheadline)
                    .foregroundStyle(FerrumTheme.secondaryText)
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption2)
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
            .padding(16)
            .contentShape(Rectangle())
        }
        .accessibilityLabel("\(label): \(value)")
    }
}

/// Sprint S5: `s9`'s own row look, now wired to a real `NavigationLink`
/// (Export backup, Import) — visually identical to `SettingsInertRow`
/// below, but that type's doc comment is specifically about rows with
/// nowhere to go, which no longer describes these two.
private struct SettingsNavigationRow: View {
    let label: String
    let value: String?
    /// Matches `s9`'s own split: "Import" draws a chevron, "Export backup"
    /// doesn't (it shows the backup-status value text instead) — same
    /// visual rule `SettingsInertRow.showsChevron` encoded before this
    /// sprint wired either row to a real destination.
    var showsChevron: Bool = false

    var body: some View {
        HStack {
            Text(label)
                .font(.body)
                .foregroundStyle(FerrumTheme.titleText)
            Spacer()
            if let value {
                Text(value)
                    .font(.subheadline)
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
            if showsChevron {
                // FR-LO-1: `chevron.forward` mirrors under a right-to-left
                // layout direction; `chevron.right` wouldn't.
                Image(systemName: "chevron.forward")
                    .font(.caption)
                    .foregroundStyle(FerrumTheme.secondaryText.opacity(0.6))
            }
        }
        .padding(16)
        .contentShape(Rectangle())
    }
}

/// Sprint S7: `s9`'s ABOUT row look, for the one row in that section with
/// still nowhere to go — "Version" shows only static text, never a
/// destination, matching `showsChevron: false` elsewhere in this file.
/// (The other three ABOUT rows — "Why this app is offline," "Open-source
/// licences," "Source code" — now have real destinations and are wired
/// through `SettingsNavigationRow` above instead of this type, which is
/// why it's smaller than the "SettingsInertRow" it replaces this sprint.)
private struct SettingsStaticRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack {
            Text(label)
                .font(.body)
                .foregroundStyle(FerrumTheme.titleText)
            Spacer()
            Text(value)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
        }
        .padding(16)
    }
}

#Preview {
    SettingsView()
        .environmentObject(AppSettings())
}
