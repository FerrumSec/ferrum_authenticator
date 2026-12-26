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
//  Sprint S6: adds the live `s3_search` field (FR-OR-1 — a pure in-memory
//  filter, `EntrySearch`, over `session.entries`; no core call) and routes
//  a tap on a row to `EntryDetailView` (FR-OR-2 through FR-OR-5's screen).
//  Also consumes `DeepLinkCoordinator`'s pending draft/error (FR-AC-7):
//  once this view is on screen (i.e. the vault is unlocked), a tapped
//  `otpauth://` link from another app pushes the exact same
//  `AddAccountRoute.confirm` destination a QR scan does.
//
//  FR-OR-2's drag-to-reorder: `VaultHandle.listEntries()` (via
//  `VaultSession.entries`) already returns entries favorites-first, sorted
//  ascending by `sort` — this view renders that order as-is and never
//  re-sorts it itself (`displayOrder` below only *filters* via
//  `EntrySearch`, exactly like the `filteredEntries` property it replaces
//  did; see `EntrySearchTests.testPreservesTheInputOrderRatherThanReSortingIt`
//  and `EntryOrderingTests` for round-trip proof against the real core).
//  A drag moves rows only inside `displayOrder`, a local mirror kept in
//  sync with `session.entries`/`searchQuery`; dropping commits the
//  resulting order with `VaultSession.reorder(orderedIds:)`, sending every
//  currently-visible id (always a safe call — `VaultHandle.reorder` leaves
//  any id it isn't given untouched) and then re-syncing from whatever
//  `session.entries` comes back as, not from the dragged-to state, so a
//  rejected reorder visibly reverts rather than sticking around as a lie.
//

import SwiftUI
import UniformTypeIdentifiers

struct CodeListView: View {
    @EnvironmentObject private var session: VaultSession
    @EnvironmentObject private var settings: AppSettings
    @EnvironmentObject private var deepLink: DeepLinkCoordinator

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var path = NavigationPath()
    /// The accounts waiting on Confirm entry. They carry secrets, so they
    /// are kept here — where `VaultSession.lock()` drops them at once —
    /// and `path` only ever holds their tokens (see `AddAccountRoute`).
    @StateObject private var pendingDrafts = PendingEntryDrafts()
    @State private var showSettings = false
    @State private var codesByEntryID: [String: FfiCode] = [:]
    @State private var now = Date()
    @State private var searchQuery = ""
    @State private var deepLinkErrorMessage: String?
    /// FR-AC-4: surfaces a failed "generate new code" tap (see
    /// `generateHotpCode(for:)` below) — not expected in practice since
    /// `CodeRowView` only shows that action for an HOTP entry, but a
    /// direct user action still needs to show *something* on failure
    /// rather than a silent `try?`, same reasoning as `EntryDetailView`'s
    /// own `actionMessage`. Reuses this file's existing alert-driven
    /// error-surfacing shape (see `deepLinkErrorMessage`'s alert below)
    /// rather than inventing a new one.
    @State private var hotpGenerateErrorMessage: String?
    /// What there is to say about a new order that was not saved.
    @State private var reorderErrorMessage: String?
    @State private var displayOrder: [FfiEntry] = []
    @State private var draggedEntryID: String?

    private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack(path: $path) {
            Group {
                // "No accounts yet" only when the latest read of the list
                // in this opening of the vault said so (`CodeListContent`).
                switch CodeListContent.decide(entries: session.entries, reading: session.entriesReading) {
                case .noAccountsYet:
                    emptyState
                case .notRead:
                    listNotReadState
                case .nothing:
                    Color.clear
                case .accounts:
                    VStack(spacing: 0) {
                        searchField
                        if showBackupBanner {
                            backupReminderBanner
                        }
                        if displayOrder.isEmpty {
                            noSearchResultsState
                        } else {
                            entryList
                        }
                    }
                }
            }
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Codes")
            .toolbar {
                // Real bug a direct user report (with a real-device screenshot) found: on the
                // real iPhone (iOS 27.2.1 — newer than the Simulator's 26.5, where this looked
                // fine), `.buttonStyle(.plain)` alone wasn't enough — two separate
                // `ToolbarItem`s still got wrapped in one shared "Liquid Glass" background
                // container by the system, which still washed out this button's own dark
                // circle. Grouping them under one `ToolbarItemGroup` with
                // `sharedBackgroundVisibility(.hidden)` opts both out of that shared glass
                // container entirely, leaving only each button's own drawn content.
                if #available(iOS 26.0, *) {
                    ToolbarItemGroup(placement: .navigationBarTrailing) {
                        settingsButton
                        addButton
                    }
                    .sharedBackgroundVisibility(.hidden)
                } else {
                    ToolbarItem(placement: .navigationBarTrailing) {
                        settingsButton
                    }
                    ToolbarItem(placement: .navigationBarTrailing) {
                        addButton
                    }
                }
            }
            .navigationDestination(for: AddAccountRoute.self) { route in
                switch route {
                case .addAccount:
                    AddAccountView(path: $path, systemPrompts: session.systemPrompts)
                case .manualEntry:
                    ManualEntryView(path: $path)
                case .confirm(let token):
                    ConfirmEntryView(token: token, path: $path)
                }
            }
            .navigationDestination(for: BackupFlowRoute.self) { route in
                switch route {
                case .export:
                    ExportView()
                case .importFlow:
                    ImportView(path: $path)
                }
            }
            .navigationDestination(for: EntryDetailRoute.self) { route in
                EntryDetailView(entryID: route.entryID, path: $path)
            }
            .sheet(isPresented: $showSettings) {
                SettingsView()
                    .environmentObject(session)
                    .environmentObject(settings)
            }
            // A link from another app waits while Settings is up: Confirm
            // entry would be pushed underneath it (`CodeListCovers`).
            .coveringTheCodeList(while: showSettings)
            .alert(
                "Couldn't add that account",
                isPresented: .init(
                    get: { deepLinkErrorMessage != nil },
                    set: { if !$0 { deepLinkErrorMessage = nil } }
                )
            ) {
                Button("OK") { deepLinkErrorMessage = nil }
            } message: {
                Text(deepLinkErrorMessage ?? "")
            }
            .alert(
                "Couldn't generate a new code",
                isPresented: .init(
                    get: { hotpGenerateErrorMessage != nil },
                    set: { if !$0 { hotpGenerateErrorMessage = nil } }
                )
            ) {
                Button("OK") { hotpGenerateErrorMessage = nil }
            } message: {
                Text(hotpGenerateErrorMessage ?? "")
            }
            // The sentence itself is the alert: there is no other place in
            // the list for it.
            .alert(
                reorderErrorMessage ?? "",
                isPresented: .init(
                    get: { reorderErrorMessage != nil },
                    set: { if !$0 { reorderErrorMessage = nil } }
                )
            ) {
                Button("OK") { reorderErrorMessage = nil }
            }
        }
        .environmentObject(pendingDrafts)
        .onAppear {
            // A code list that has just come on: nothing an earlier one
            // had up over it can still be there.
            CodeListCovers.shared.codeListAppeared()
            session.refreshEntries()
            syncDisplayOrder()
            refreshCodes()
            consumePendingDeepLink()
        }
        .onChange(of: session.entries) { _, _ in
            syncDisplayOrder()
            refreshCodes()
        }
        .onChange(of: searchQuery) { _, _ in
            syncDisplayOrder()
        }
        .onReceive(ticker) { date in
            now = date
            // After a call the core broke off, the list is read again:
            // the screen shows the vault as it is now read.
            session.refreshEntriesAfterABrokenOffCall()
            refreshCodes()
        }
        .onChange(of: deepLink.pendingDraft) { _, _ in
            consumePendingDeepLink()
        }
        // A link that cannot be read leaves `pendingDraft` as it was, so
        // it has to be watched for by itself: until 2026-12-26 one opened
        // over this screen said nothing until the next unlock.
        .onChange(of: deepLink.pendingErrorMessage) { _, _ in
            consumePendingDeepLink()
        }
        // A link that was held — for an import, or because something
        // covered this stack — opens when nothing holds it any more.
        .onChange(of: deepLink.isHoldingLinks) { _, _ in
            consumePendingDeepLink()
        }
    }

    // MARK: Deep links (FR-AC-7)

    /// Pushes the same `AddAccountRoute.confirm` destination a QR scan
    /// pushes, for whichever `otpauth://` link `DeepLinkCoordinator`
    /// already parsed — called on appear (covers "the link arrived while
    /// this view wasn't on screen yet, e.g. the vault was locked") and on
    /// every change to `pendingDraft` or `pendingErrorMessage` (covers "the link arrived while this
    /// view already was on screen"). Idempotent: consuming clears the
    /// coordinator's state, so a given link is never pushed twice even if
    /// both triggers fire for it.
    private func consumePendingDeepLink() {
        // Not under this screen's own sheet, asked of the flag itself —
        // not left to when `CodeListCovers` is next told: what is pushed
        // now would not be seen. When Settings goes, the coordinator's
        // flag changes and this is asked again.
        guard !showSettings else { return }
        // Handed over once, and not while an import is at a point a link
        // waits for or something else covers this stack
        // (`DeepLinkCoordinator.takePendingDraft`).
        if let draft = deepLink.takePendingDraft() {
            path.append(AddAccountRoute.confirm(pendingDrafts.hold(draft)))
        } else if let message = deepLink.takePendingErrorMessage() {
            deepLinkErrorMessage = message
        }
    }

    /// FR-OR-1/FR-OR-2: `session.entries` filtered by `searchQuery`,
    /// in-memory only — see `EntrySearch`'s own header for why this needs
    /// no core call. `EntrySearch.filter` only removes rows; it never
    /// reorders what's left, so this preserves `listEntries()`'s own
    /// favorites-first/sort-ascending order exactly (this file's own
    /// header note on trusting that order, and `EntryOrderingTests` for
    /// the round-trip proof).
    ///
    /// `displayOrder` is this value's mutable mirror — the single source
    /// `entryList` actually renders from, so a drag can reorder it locally
    /// before `VaultSession.reorder(orderedIds:)` commits anything. Synced
    /// whenever `session.entries` or `searchQuery` changes (see `body`'s
    /// `.onChange` handlers) rather than recomputed as a plain computed
    /// property, which a drag-in-progress would otherwise fight.
    private func syncDisplayOrder() {
        displayOrder = EntrySearch.filter(session.entries, query: searchQuery)
    }

    /// FR-OR-2: persists `displayOrder`'s current id order via
    /// `VaultSession.reorder`, then re-syncs from whatever
    /// `session.entries` actually comes back as (not from `displayOrder`
    /// itself) — a rejected reorder reverts visibly instead of leaving a
    /// local order the core never agreed to.
    private func commitReorder() {
        let orderedIds = displayOrder.map(\.id)
        do {
            try session.reorder(orderedIds: orderedIds)
        } catch {
            // `session.entries` may not have changed (a failed save changes
            // nothing; a call the core broke off has just been read again,
            // and may or may not have moved anything), so the `.onChange`
            // above may not fire on its own — resync explicitly to drop the
            // rejected local reordering. Resyncing twice changes nothing.
            syncDisplayOrder()
            // And say so (2026-12-13; it used to revert without a word):
            // the save failed and nothing was changed, or the core broke
            // the call off. Nothing if the vault locked.
            reorderErrorMessage = VaultFailureMessage.message(forChange: error, otherwise: VaultFailureMessage.couldNotSaveChange)
        }
    }

    /// Sprint S7, FR-OR-2/FR-AX-1: the VoiceOver "Move up"/"Move down"
    /// custom action's handler — applies the exact same
    /// `EntryReorder`/`commitReorder()` pair `onDrag`/`onDrop`'s delegate
    /// uses below, just moving one step per activation instead of live,
    /// so there is exactly one path from either trigger to the core.
    private func moveViaAccessibilityAction(entry: FfiEntry, direction: RowMoveDirection) {
        displayOrder = direction == .up
            ? EntryReorder.moveUp(id: entry.id, in: displayOrder)
            : EntryReorder.moveDown(id: entry.id, in: displayOrder)
        commitReorder()
    }

    private var searchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(FerrumTheme.labelText)
            TextField("Search accounts", text: $searchQuery)
                .foregroundStyle(FerrumTheme.titleText)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityLabel("Search accounts by issuer or account name")
            if !searchQuery.isEmpty {
                Button {
                    searchQuery = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(FerrumTheme.labelText)
                }
                .accessibilityLabel("Clear search")
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
        .padding([.horizontal, .top], 16)
    }

    /// Where the list would be, when the vault has been opened and the
    /// list has not been read: the core broke the read off, and it is
    /// made again at the next tick. Never the empty state — nothing is
    /// known about how many accounts there are.
    private var listNotReadState: some View {
        VStack(spacing: 8) {
            Spacer()
            Text(VaultFailureMessage.brokeOff)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            Spacer()
        }
    }

    private var noSearchResultsState: some View {
        VStack(spacing: 8) {
            Spacer()
            Text("No accounts match \u{201c}\(searchQuery)\u{201d}")
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            Spacer()
        }
    }

    private var entryList: some View {
        ScrollView {
            LazyVStack(spacing: 10) {
                ForEach(displayOrder, id: \.id) { entry in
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
                        },
                        onShowDetail: {
                            path.append(EntryDetailRoute(entryID: entry.id))
                        },
                        onGenerateHotpCode: {
                            generateHotpCode(for: entry)
                        },
                        // Sprint S7, FR-OR-2/FR-AX-1: the VoiceOver
                        // alternative to the drag gesture below — `nil`
                        // under the identical condition the drag gesture's
                        // own `onDrag` already disables itself under (see
                        // that modifier's comment just below), so a
                        // search-filtered row never advertises a "Move"
                        // action that `commitReorder()` would silently
                        // apply to the wrong subset.
                        onMove: searchQuery.isEmpty ? { direction in moveViaAccessibilityAction(entry: entry, direction: direction) } : nil
                    )
                    // FR-OR-2: drag-to-reorder. `onDrag` starts a drag
                    // carrying just this row's id; `onDrop`'s delegate
                    // reorders `displayOrder` live as the drag crosses
                    // other rows, then commits on release.
                    //
                    // The delegate's `reorderingEnabled` guard (not a
                    // conditional modifier here) disables this while a
                    // search filter is active: `displayOrder` is then only
                    // a *subset* of `session.entries`, and `commitReorder()`
                    // sends exactly that subset to `VaultHandle.reorder` -
                    // which deliberately leaves every other id's `sort`
                    // untouched. Reordering a filtered subset would assign
                    // it fresh `sort` values that can collide with sort
                    // values already held by entries outside the filter,
                    // visibly reshuffling untouched accounts once the
                    // search is cleared. Matches Android's
                    // `reorderEnabled = searchQuery.isBlank()` gate.
                    .onDrag {
                        guard searchQuery.isEmpty else {
                            return NSItemProvider()
                        }
                        draggedEntryID = entry.id
                        return NSItemProvider(object: entry.id as NSString)
                    }
                    .onDrop(
                        of: [.text],
                        delegate: EntryReorderDropDelegate(
                            targetEntry: entry,
                            displayOrder: $displayOrder,
                            draggedEntryID: $draggedEntryID,
                            reorderingEnabled: searchQuery.isEmpty,
                            reduceMotion: reduceMotion,
                            onDropCompleted: commitReorder
                        )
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
        // The core's answer — or an import that changed the vault since
        // the last export, which the core's dates do not show.
        let hasChanged = BackupReminder.changedSinceLastExport(
            coreSaysChanged: session.hasChangedSince(unixTime: lastExportUnixTime),
            lastImportChangeAt: session.lastImportChangeAt,
            lastExportAt: settings.lastExportTimestamp == nil ? nil : lastExportUnixTime
        )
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
            // The real animated mark (same `HeroMarkView` Onboarding/Lock use), not the retired
            // `HeroMarkPlaceholder` static asset (the square app-icon PNG with its dark background
            // baked in) this screen was still using — flagged by the user directly.
            HeroMarkView()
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

    /// The `s3` artboard's "More button": a card-colored circle, left of
    /// Add, that opens Settings (`s9`). The Quar design's own `s3_more`
    /// node is literally three small dot ellipses — `ellipsis` previously
    /// matched that intentionally. Changed to `gearshape` on direct user
    /// request: a settings destination reads more clearly as a gear than
    /// a generic "more" glyph, even though it diverges from the design
    /// file here (a deliberate, requested exception, not a missing-asset
    /// substitute).
    private var settingsButton: some View {
        Button {
            showSettings = true
        } label: {
            ZStack {
                Circle()
                    .fill(FerrumTheme.card)
                    .overlay(Circle().strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
                    .frame(width: 32, height: 32)
                Image(systemName: "gearshape")
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(FerrumTheme.secondaryText)
            }
        }
        // Real bug a direct user report (with screenshot) found: without an
        // explicit button style, iOS 26's toolbar gives a plain `Button`
        // its own automatic "Liquid Glass" background, which blends with
        // this button's own dark `ZStack` circle and washes it out into a
        // low-contrast gray — the real fill/stroke/icon colors underneath
        // are correct (confirmed by exact pixel sampling against the
        // screenshot), they're just being tinted by that unwanted system
        // chrome. `.plain` suppresses it so only this view's own drawing
        // shows.
        .buttonStyle(.plain)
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
        // Same fix as settingsButton above, applied here too for
        // consistency even though the accent green's saturation mostly
        // masked the same underlying system-chrome blending.
        .buttonStyle(.plain)
        .accessibilityLabel("Add account")
    }

    // FR-CD-4's next-code preview was removed per direct user request (the
    // Code list row no longer fetches or shows it) — this just refreshes
    // each entry's current code now.
    private func refreshCodes() {
        var updatedCurrent: [String: FfiCode] = [:]
        for entry in session.entries {
            updatedCurrent[entry.id] = try? session.currentCode(entryId: entry.id)
        }
        codesByEntryID = updatedCurrent
    }

    /// FR-AC-4: `CodeRowView`'s "generate new code" action for an HOTP
    /// entry. `VaultSession.generateHotpCode` already persists the
    /// advanced counter and refreshes `session.entries` itself (see that
    /// method's own doc comment) — this calls `refreshCodes()` right
    /// after too, so `codesByEntryID` (and therefore what this row shows)
    /// picks up the newly generated digits immediately rather than
    /// waiting for the next 1-second `ticker` tick. A failure (expected
    /// to be rare — `CodeRowView` only shows this action for an HOTP
    /// entry, see `HotpGenerateControl`) surfaces the same fixed,
    /// non-interpolated message every other `VaultSessionError` catch
    /// site in this shell renders (I2), via `hotpGenerateErrorMessage`'s
    /// alert above.
    private func generateHotpCode(for entry: FfiEntry) {
        do {
            _ = try session.generateHotpCode(entryId: entry.id)
            refreshCodes()
        } catch {
            // `nil` — no alert — if the vault locked under the tap.
            hotpGenerateErrorMessage = VaultFailureMessage.message(
                forChange: error, otherwise: VaultFailureMessage.couldNotGenerateCode
            )
        }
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

/// FR-OR-2's drag-to-reorder delegate: moves `displayOrder` live while the
/// drag is over a different row (`dropEntered`), then reports the final
/// order back to the caller on release (`performDrop`) so `CodeListView`
/// can commit it via `VaultSession.reorder` — this type does not call the
/// core itself, keeping all FFI access inside `CodeListView`/`VaultSession`.
private struct EntryReorderDropDelegate: DropDelegate {
    let targetEntry: FfiEntry
    @Binding var displayOrder: [FfiEntry]
    @Binding var draggedEntryID: String?
    /// False while a search filter narrows `displayOrder` to a subset of
    /// the vault's entries - see the call site's comment for why reordering
    /// a filtered subset would corrupt untouched entries' `sort`.
    let reorderingEnabled: Bool
    /// Sprint S7, FR-AX-2: `CodeListView`'s own `accessibilityReduceMotion`
    /// reading, threaded through since `DropDelegate` is a plain protocol
    /// conformance, not a `View` — it has no `@Environment` of its own to
    /// read this from directly.
    let reduceMotion: Bool
    let onDropCompleted: () -> Void

    func dropEntered(info: DropInfo) {
        guard reorderingEnabled,
              let draggedEntryID,
              draggedEntryID != targetEntry.id,
              let fromIndex = displayOrder.firstIndex(where: { $0.id == draggedEntryID }),
              let toIndex = displayOrder.firstIndex(where: { $0.id == targetEntry.id }),
              fromIndex != toIndex
        else { return }

        withAnimation(reduceMotion ? nil : .default) {
            displayOrder.move(
                fromOffsets: IndexSet(integer: fromIndex),
                toOffset: toIndex > fromIndex ? toIndex + 1 : toIndex
            )
        }
    }

    func dropUpdated(info: DropInfo) -> DropProposal? {
        DropProposal(operation: reorderingEnabled ? .move : .forbidden)
    }

    func performDrop(info: DropInfo) -> Bool {
        draggedEntryID = nil
        guard reorderingEnabled else { return false }
        onDropCompleted()
        return true
    }
}

#Preview {
    CodeListView()
        .environmentObject(VaultSession())
        .environmentObject(AppSettings())
}
