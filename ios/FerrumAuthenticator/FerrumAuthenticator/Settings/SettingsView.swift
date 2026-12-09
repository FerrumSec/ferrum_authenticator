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
//  This sprint's actual job (FR-ST-1) is only the four SECURITY rows this
//  shell can make do something: Auto-lock (FR-LK-2), Hide codes until
//  tapped (FR-CD-3), Clear clipboard (FR-CD-2's expiry), and Appearance.
//  "App lock" is a read-only status row (FR-LK-1/FR-LK-6 make some device
//  authentication mandatory — there is nothing to toggle). BACKUP and
//  ABOUT are reproduced for visual fidelity to the artboard (their rows —
//  Export, Import, licences, "Why this app is offline," source code — are
//  later sprints' screens, explicitly out of scope here per this sprint's
//  own instruction not to build Export/Import), so they're rendered
//  inert: a chevron for the ones the artboard draws one on, but no
//  navigation destination yet.
//

import LocalAuthentication
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var settings: AppSettings
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 24) {
                    securitySection
                    backupSection
                    aboutSection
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
        }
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

    // MARK: BACKUP (Export/Import are later sprints — inert rows)

    private var backupSection: some View {
        SettingsSection(title: "BACKUP") {
            SettingsInertRow(label: "Export backup", value: "Not yet backed up", showsChevron: false)
            SettingsDivider()
            SettingsInertRow(label: "Import", value: nil, showsChevron: true)
        }
    }

    // MARK: ABOUT (licences/offline explanation/source code are later content — inert rows)

    private var aboutSection: some View {
        // Order matches the live `s9` scene graph's y-positions exactly
        // (Why offline, Licences, Version, Source code, top to bottom) —
        // an S4 fix: Version and Source code were swapped in an earlier
        // draft of this file.
        SettingsSection(title: "ABOUT") {
            SettingsInertRow(label: "Why this app is offline", value: nil, showsChevron: true)
            SettingsDivider()
            SettingsInertRow(label: "Open-source licences", value: nil, showsChevron: true)
            SettingsDivider()
            SettingsInertRow(label: "Version", value: appVersion, showsChevron: false)
            SettingsDivider()
            SettingsInertRow(label: "Source code", value: nil, showsChevron: true)
        }
    }

    private var appVersion: String {
        let shortVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String
        if let build, !build.isEmpty {
            return "\(shortVersion) (\(build))"
        }
        return shortVersion
    }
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

/// A row matching the artboard's look for destinations this sprint doesn't
/// build (Export/Import/licences/offline explanation/source code) — shown
/// for visual fidelity to `s9`, but deliberately not wired to a
/// `NavigationLink`: there's nowhere for it to go yet.
private struct SettingsInertRow: View {
    let label: String
    let value: String?
    let showsChevron: Bool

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
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(FerrumTheme.secondaryText.opacity(0.6))
            }
        }
        .padding(16)
    }
}

#Preview {
    SettingsView()
        .environmentObject(AppSettings())
}
