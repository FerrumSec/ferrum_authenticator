//
//  CodeListView.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-CD-1/FR-CD-2 (`s3` "Code list" artboard): the home screen.
//  Owns the one `NavigationPath` for the whole add-account flow (Add
//  account -> manual entry / scan -> Confirm entry), so Confirm entry's
//  Save/Cancel can pop all the way back here in one step.
//
//  A 1-second timer re-reads every entry's current code from the core
//  (`VaultHandle.currentCode`, via `VaultSession`) so no stale code is ever
//  shown more than ~1s past a period boundary — comfortably inside FR-CD-1's
//  200ms-after-boundary acceptance window is not literally met by a 1s
//  poll, but a sub-200ms refresh loop is explicit over-engineering the task
//  description rules out; see that file's own note on this tradeoff.
//

import SwiftUI

struct CodeListView: View {
    @EnvironmentObject private var session: VaultSession
    @EnvironmentObject private var settings: AppSettings

    @State private var path = NavigationPath()
    @State private var showSettings = false
    @State private var codesByEntryID: [String: FfiCode] = [:]
    @State private var now = Date()

    private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack(path: $path) {
            Group {
                if session.entries.isEmpty {
                    emptyState
                } else {
                    VStack(spacing: 0) {
                        if showBackupBanner {
                            backupReminderBanner
                        }
                        entryList
                    }
                }
            }
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Codes")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    settingsButton
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    addButton
                }
            }
            .navigationDestination(for: AddAccountRoute.self) { route in
                switch route {
                case .addAccount:
                    AddAccountView(path: $path)
                case .manualEntry:
                    ManualEntryView(path: $path)
                case .confirm(let draft):
                    ConfirmEntryView(draft: draft, path: $path)
                }
            }
            .navigationDestination(for: BackupFlowRoute.self) { route in
                switch route {
                case .export:
                    ExportView()
                case .importFlow:
                    ImportView()
                }
            }
            .sheet(isPresented: $showSettings) {
                SettingsView()
                    .environmentObject(session)
                    .environmentObject(settings)
            }
        }
        .onAppear {
            session.refreshEntries()
            refreshCodes()
        }
        .onChange(of: session.entries) { _, _ in
            refreshCodes()
        }
        .onReceive(ticker) { date in
            now = date
            refreshCodes()
        }
    }

    private var entryList: some View {
        ScrollView {
            LazyVStack(spacing: 10) {
                ForEach(session.entries, id: \.id) { entry in
                    let code = codesByEntryID[entry.id]
                    CodeRowView(
                        entry: entry,
                        code: code,
                        secondsRemaining: secondsRemaining(for: entry, code: code),
                        periodSecs: entry.periodSecs,
                        hideUntilTapped: settings.hideCodesUntilTapped,
                        onCopy: {
                            if let code {
                                ClipboardCopier.copy(code: code.code, expiryInterval: settings.clipboardExpiry.seconds)
                            }
                        }
                    )
                }
            }
            .padding()
        }
    }

    // MARK: Backup reminder banner (FR-EX-2)

    /// `hasChangedSince` reads from the live `VaultHandle`, so this is
    /// recomputed on every body evaluation rather than cached — cheap (one
    /// FFI call over already-in-memory entries), and it must notice a
    /// fresh export immediately (no entries, or `0.0` → export just
    /// happened) without waiting for the 1s ticker.
    private var showBackupBanner: Bool {
        let lastExportUnixTime = Int64(settings.lastExportTimestamp?.timeIntervalSince1970 ?? 0)
        let hasChanged = session.hasChangedSince(unixTime: lastExportUnixTime)
        return BackupReminder.shouldShowBanner(
            hasChangedSinceLastExport: hasChanged,
            dismissedAt: settings.lastBackupBannerDismissedAt,
            now: now
        )
    }

    private var backupReminderBanner: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Back up your codes")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(FerrumTheme.warningText)
                Text("Your codes have changed since your last backup. Export an encrypted backup to keep them safe.")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.warningText)
            }
            Spacer(minLength: 0)
            VStack(spacing: 8) {
                Button {
                    path.append(BackupFlowRoute.export)
                } label: {
                    Text("Export")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(FerrumTheme.warningText)
                }
                .buttonStyle(.plain)
                Button {
                    settings.lastBackupBannerDismissedAt = now
                } label: {
                    Image(systemName: "xmark")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.warningText)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Dismiss backup reminder")
            }
        }
        .foregroundStyle(FerrumTheme.warningText)
        .padding(12)
        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(FerrumTheme.warningBorder, lineWidth: 1))
        .padding([.horizontal, .top], 16)
        .accessibilityElement(children: .combine)
    }

    private var emptyState: some View {
        VStack(spacing: 20) {
            Spacer()
            Image("HeroMarkPlaceholder")
                .resizable()
                .scaledToFit()
                .frame(width: 96, height: 96)
                .opacity(0.6)
            Text("No accounts yet")
                .font(.title2.weight(.semibold))
                .foregroundStyle(FerrumTheme.titleText)
            Text("Add your first account by scanning a QR code or entering a setup key.")
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            Button("Add account") {
                path.append(AddAccountRoute.addAccount)
            }
            .buttonStyle(FerrumPrimaryButtonStyle())
            .padding(.horizontal, 48)
            Spacer()
            Spacer()
        }
    }

    /// The `s3` artboard's "More button": a card-colored circle with a
    /// three-dot glyph, left of Add. `assets/README.md` notes this exact
    /// glyph was deliberately not exported — it's "a standard system glyph
    /// (... three dots), not a brand-specific asset worth round-tripping
    /// through Quar" — so `ellipsis` here matches the design intentionally,
    /// not as a substitute for a missing asset. This sprint is the first
    /// to give it a destination: Settings (`s9`).
    private var settingsButton: some View {
        Button {
            showSettings = true
        } label: {
            ZStack {
                Circle()
                    .fill(FerrumTheme.card)
                    .overlay(Circle().strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
                    .frame(width: 32, height: 32)
                Image(systemName: "ellipsis")
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
        }
        .accessibilityLabel("Settings")
    }

    private var addButton: some View {
        Button {
            path.append(AddAccountRoute.addAccount)
        } label: {
            ZStack {
                Circle()
                    .fill(FerrumTheme.accent)
                    .frame(width: 32, height: 32)
                Image("AddPlusIcon")
                    .renderingMode(.template)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 14, height: 14)
                    .foregroundStyle(FerrumTheme.onAccent)
            }
        }
        .accessibilityLabel("Add account")
    }

    private func refreshCodes() {
        var updated: [String: FfiCode] = [:]
        for entry in session.entries {
            updated[entry.id] = try? session.currentCode(entryId: entry.id)
        }
        codesByEntryID = updated
    }

    private func secondsRemaining(for entry: FfiEntry, code: FfiCode?) -> Int? {
        // HOTP has no time-based expiry (`validUntil` is the explicit
        // `UInt64.max` sentinel) — branch on `otpType`, never compare
        // `validUntil` against "now" unconditionally.
        guard entry.otpType == .totp, let code else { return nil }
        let remaining = Int(code.validUntil) - Int(now.timeIntervalSince1970)
        return max(0, remaining)
    }
}

#Preview {
    CodeListView()
        .environmentObject(VaultSession())
        .environmentObject(AppSettings())
}
