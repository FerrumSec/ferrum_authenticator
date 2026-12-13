//
//  EntryDetailView.swift
//  FerrumAuthenticator
//
//  Sprint S6 (`s6` "Entry detail" artboard, read live via Quar MCP): back
//  chevron + title + "Edit" link, a code card (big code, progress bar,
//  "New code in N s"), a Copy button, a DETAILS card (Issuer, Account,
//  Favourite toggle), an ADVANCED card ("Show QR code" row, Parameters
//  row), and "Delete account" with its "Deleting can lock you out of
//  <issuer>." warning underneath.
//
//  Every action below is wired to the real `VaultHandle` call added this
//  sprint (`updateEntry`/`setFavorite`/`deleteEntry`/`entryOtpauthUri`, all
//  via `VaultSession`'s thin forwards — see that file's own "Sprint S6 —
//  Entry detail actions" section): Edit opens a real form (issuer/account/
//  note, never the secret or generated code, per FR-OR-3's own acceptance
//  test) and persists on Save; Favourite toggles and persists immediately;
//  Delete shows the required warning, re-authenticates (FR-OR-4/FR-LK-5),
//  then actually tombstones the entry — this view's own fallback (`entry ==
//  nil` once `listEntries()` stops returning it) pops back to the Code
//  list, so there's no separate "pop after delete" path to keep in sync;
//  Show QR code re-authenticates (FR-OR-5/FR-LK-5), reads the one sanctioned
//  seed-exit URI back out, and renders it as a QR code with `CoreImage`'s
//  `CIQRCodeGenerator` (a standard, on-device, no-new-dependency filter —
//  the same "no third-party/cloud SDK" discipline `QRScannerView` already
//  follows for scanning), gated further by a live screen-recording check
//  (`EntryQrSheet` below) since iOS has no capture-blocking API, only
//  detection.
//
//  Sprint S8 bug fix — the Favourite toggle hang, root-caused with a live,
//  paused-process `sample` capture (not just read statically): the hang
//  was a genuine main-thread **livelock** (99%+ CPU, thread state
//  runnable, not blocked) with the main thread continuously re-entering
//  `body`'s `TimelineView` closure (`content(for:)` -> `codeCard`/
//  `deleteSection`) via `CA::Transaction::commit()` ->
//  `GraphHost.runTransaction`, never reaching a settled frame. An initial
//  fix (deferring `session.setFavorite`'s `@Published entries` mutation
//  out of the Toggle's own gesture-driven transaction via a
//  `MainActorDeferral.run` — still in place below, and still worth
//  keeping: publishing an `ObservableObject` change synchronously from
//  inside a control's own animated binding setter is a real anti-pattern
//  regardless) turned out to be necessary but not sufficient — the loop
//  fired just as reliably one run-loop tick later, proving it wasn't
//  specific to the Toggle's own transaction timing at all. The actual
//  structural cause this screen had that `CodeListView`'s own per-second
//  countdown (a stored `Timer`, not `TimelineView`) and `CodeRowView`'s
//  own countdown indicator (`CountdownRing`, a fixed-size `Circle` trim)
//  don't: (1) this screen used to copy `TimelineView`'s `timeline.date`
//  into `@State var now` via `.onChange`, which also wrote `@State var
//  code` on every tick — any *other* trigger that caused `body` to
//  re-evaluate (e.g. `session.entries` changing) sat alongside a
//  `GeometryReader`-measured progress-bar width in the exact same
//  render pass, and once any render pass landed while the Toggle's
//  implicit spring animation was still active, the combination of
//  continual `@State` writes and a `GeometryReader`'s measured-size
//  layout dependency stopped converging on a stable frame. The fix:
//  `codeCard`'s progress bar no longer uses `GeometryReader` at all (a
//  `scaleEffect` on an already-flexible-width rectangle gets the
//  identical visual result without ever measuring/reporting a size —
//  see `codeCard`'s own comment), and a TOTP code is no longer cached
//  in `@State` at all — `currentCode(for:now:)` recomputes it fresh,
//  directly from `timeline.date`, on every render, so there is no
//  `@State` write left in this screen's normal ticking path for
//  anything to loop on. Both changes together, not either alone, are
//  what actually stops the livelock — see the regression tests this
//  sprint added (`EntryDetailLivelockRegressionTests`) for what's
//  actually verifiable without a live Simulator.
//

import CoreImage
import SwiftUI
import UIKit

struct EntryDetailRoute: Hashable {
    let entryID: String
}

struct EntryDetailView: View {
    let entryID: String
    @Binding var path: NavigationPath

    @EnvironmentObject private var session: VaultSession
    @EnvironmentObject private var settings: AppSettings

    /// Sprint S8 bug fix (the real one — see this file's header for the
    /// full story): an HOTP entry's code has no "current instant" to
    /// derive from, so it still needs a persistent mirror — set once on
    /// `.onAppear` (`refreshHotpCode()`) and again by `generateHotpCode`
    /// below. A TOTP entry's code is **never** cached in `@State` anymore;
    /// `currentCode(for:now:)` recomputes it fresh from `timeline.date` on
    /// every render, so there is nothing here for a `TimelineView` tick to
    /// write back into and no feedback loop for it to sustain.
    @State private var hotpCode: FfiCode?
    @State private var justCopied = false
    @State private var showEditSheet = false
    @State private var showDeleteConfirmation = false
    @State private var actionMessage: String?
    @State private var isPerformingAction = false
    /// Sprint S8 bug fix: the Favourite toggle's optimistic local mirror.
    /// `nil` means "trust `entry.favorite`"; non-`nil` is the value the
    /// user just tapped, shown immediately while the real
    /// `session.setFavorite` call (deferred — see `toggleFavorite`'s doc
    /// comment) is still in flight. Cleared back to `nil` once that call
    /// resolves either way, so `entry.favorite` (the source of truth) takes
    /// back over.
    @State private var favoriteOverride: Bool?
    /// The `otpauth://` link behind "Show QR code" — the account's secret
    /// in full. Held where `VaultSession.lock()` drops it at once; dropped
    /// as well when the sheet is dismissed (`onDismiss` below), and with
    /// this screen when it goes away, being its `@StateObject`. A
    /// `String`: dropped, not overwritten.
    @StateObject private var qrUri = SecretValue<String>()
    @State private var showQrSheet = false

    private var entry: FfiEntry? {
        session.entries.first { $0.id == entryID }
    }

    var body: some View {
        // Real bug this session's live testing found (S6): a
        // `Timer.publish(...).autoconnect()` stored as a plain `let` (the
        // previous `ticker`) only fires reliably if the view struct
        // instance holding it survives long enough to actually receive a
        // tick — but a screen reached via `.navigationDestination`, like
        // this one, can get reconstructed by its parent before that first
        // tick lands (`CodeListView`'s own per-second re-render is a
        // plausible trigger), silently discarding the timer each time and
        // making the countdown and progress bar look frozen. `TimelineView`
        // has no such lifetime dependency — it's driven by SwiftUI's own
        // scheduler, immune to the hosting view being rebuilt.
        //
        // A *second* real bug (S8, this file's header has the full story):
        // `timeline.date` used to be copied into `@State` via `.onChange`
        // on every tick, which is what actually sustained the Favourite
        // livelock. `timeline.date` is passed straight into `content(for:
        // now:)` below instead now — read directly, never cached.
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            Group {
                if let entry {
                    content(for: entry, now: timeline.date)
                } else {
                    // Reached once `listEntries()` stops returning this id —
                    // either this screen's own successful delete (see
                    // `confirmDelete()` below, which doesn't pop manually and
                    // relies on exactly this branch firing instead) or some
                    // other way the entry vanished from under this screen
                    // (e.g. a fresh import's merge rules touching the same
                    // id). Either way, pop rather than show a blank detail
                    // screen for an id that no longer resolves.
                    ProgressView()
                        .onAppear { if !path.isEmpty { path.removeLast() } }
                }
            }
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    // One line, truncated: a name can be 255 characters
                    // long and must not wrap under Back and Edit. All of
                    // it is in the DETAILS card below, where it may wrap.
                    Text(entry.map(displayTitle) ?? "")
                        .font(.headline)
                        .foregroundStyle(FerrumTheme.titleText)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Edit") {
                        showEditSheet = true
                    }
                    .foregroundStyle(FerrumTheme.accent)
                    .disabled(entry == nil)
                }
            }
            .onAppear(perform: refreshHotpCode)
            .sheet(isPresented: $showEditSheet) {
            if let entry {
                EntryEditSheet(entry: entry)
                    .environmentObject(session)
            }
        }
        .sheet(isPresented: $showQrSheet, onDismiss: { qrUri.wipe() }) {
            if let uri = qrUri.value, let entry {
                EntryQrSheet(uri: uri, title: displayTitle(entry))
            }
        }
        // A link from another app waits while either sheet is up
        // (`CodeListCovers`).
        .coveringTheCodeList(while: showEditSheet || showQrSheet)
        .alert(
            "Delete this account?",
            isPresented: $showDeleteConfirmation
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Delete", role: .destructive) { confirmDelete() }
        } message: {
            Text("Deleting \(entry.map(displayTitle) ?? "this account") can lock you out of it permanently if you haven't saved its setup key or a backup elsewhere. This can't be undone.")
        }
        }
    }

    private func displayTitle(_ entry: FfiEntry) -> String {
        entry.issuer?.isEmpty == false ? entry.issuer! : entry.account
    }

    @ViewBuilder
    private func content(for entry: FfiEntry, now: Date) -> some View {
        let code = currentCode(for: entry, now: now)
        ScrollView {
            VStack(spacing: 20) {
                codeCard(entry, code: code, now: now)
                copyButton(code: code)

                if let actionMessage {
                    Text(actionMessage)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.warningText)
                        .padding(10)
                        .frame(maxWidth: .infinity)
                        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
                }

                sectionLabel("DETAILS")
                detailsCard(entry)

                sectionLabel("ADVANCED")
                advancedCard(entry)

                deleteSection(entry)
            }
            .padding()
        }
    }

    // MARK: Code card

    private func codeCard(_ entry: FfiEntry, code: FfiCode?, now: Date) -> some View {
        VStack(spacing: 10) {
            Text(code.map { CodeFormatting.grouped($0.code) } ?? "\u{2014}")
                .font(.system(size: 40, weight: .semibold, design: .monospaced))
                .foregroundStyle(FerrumTheme.titleText)
                // Sprint S7, FR-AX-1: same digit-by-digit speech attribute
                // as the Code list row — see
                // `CodeFormatting.spelledOutAttributed`'s doc comment.
                .accessibilityLabel(
                    code.map { Text(CodeFormatting.spelledOutAttributed($0.code)) } ?? Text("No code yet")
                )

            // One line here, under the code; the whole account name is in
            // the DETAILS card.
            Text(entry.account)
                .font(.subheadline)
                .foregroundStyle(FerrumTheme.secondaryText)
                .lineLimit(1)
                .truncationMode(.tail)

            if entry.otpType == .totp,
               let secondsRemaining = secondsRemaining(code: code, now: now),
               let periodSecs = entry.periodSecs, periodSecs > 0 {
                // Bug fix (live-reproduced hang, see this file's header):
                // a `GeometryReader` here used to measure the parent's
                // width to compute the filled rectangle's pixel width.
                // `scaleEffect` achieves the identical visual result —
                // scale the already-flexible-width accent rectangle down
                // to `fraction` of its own width, anchored left — as a
                // pure render-time transform that never asks for or
                // reports back a measured size, so it cannot participate
                // in a layout feedback loop the way `GeometryReader`
                // could. `CodeRowView`'s own countdown indicator
                // (`CountdownRing`) similarly avoids `GeometryReader`
                // entirely, using a fixed-size `Circle` trim instead — this
                // matches that same discipline.
                let fraction = CGFloat(secondsRemaining) / CGFloat(periodSecs)
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 2).fill(FerrumTheme.trackBackground)
                    RoundedRectangle(cornerRadius: 2)
                        .fill(FerrumTheme.accent)
                        .scaleEffect(x: fraction, y: 1, anchor: .leading)
                }
                .frame(height: 4)

                Text("New code in \(secondsRemaining) s")
                    .font(.caption)
                    .foregroundStyle(FerrumTheme.labelText)
                    .accessibilityLabel(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: secondsRemaining))
            } else {
                // FR-AC-4: the core now exposes
                // `VaultHandle.generateHotpCode(entryId:)`, which
                // actually advances and persists this entry's counter
                // (previously nothing ever did, so an HOTP code was
                // frozen forever) — augment the static descriptor with
                // the action that drives it, rather than leaving this an
                // inert label.
                HStack(spacing: 10) {
                    Text("Counter-based code")
                        .font(.caption)
                        .foregroundStyle(FerrumTheme.labelText)
                    Spacer(minLength: 0)
                    Button(action: { generateHotpCode(entry) }) {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.clockwise")
                            Text("Generate new code")
                        }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(FerrumTheme.accent)
                    }
                    .buttonStyle(.plain)
                    .disabled(isPerformingAction || !HotpGenerateControl.isEnabled(otpType: entry.otpType, isMasked: false))
                    .accessibilityLabel("Generate new code")
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 18))
        .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
    }

    private func secondsRemaining(code: FfiCode?, now: Date) -> Int? {
        guard let code else { return nil }
        return max(0, Int(code.validUntil) - Int(now.timeIntervalSince1970))
    }

    /// Resolves "the code to show right now" for either OTP type — the
    /// pure-computation counterpart `content(for:now:)` calls once per
    /// render and passes to both `codeCard`/`copyButton`, replacing the
    /// old `@State var code` this file's header explains was the real
    /// cause of the hang. A TOTP code is always recomputed fresh from
    /// `session.currentCode` (cheap, read-only, no persistence) — never
    /// cached — so there is nothing for a `TimelineView` tick to write
    /// back into. An HOTP code has no "current instant" to recompute from,
    /// so it stays whatever `hotpCode` last captured.
    private func currentCode(for entry: FfiEntry, now: Date) -> FfiCode? {
        if entry.otpType == .totp {
            return try? session.currentCode(entryId: entry.id)
        }
        return hotpCode
    }

    private func copyButton(code: FfiCode?) -> some View {
        Button(action: { copy(code: code) }) {
            HStack {
                Image(justCopied ? "CheckmarkIcon" : "CopyIcon")
                    .renderingMode(.template)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 16, height: 14)
                Text(justCopied ? "Copied" : "Copy code")
                    .font(.body.weight(.bold))
            }
            .foregroundStyle(FerrumTheme.accent)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(FerrumTheme.successBackground, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(FerrumTheme.successBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .disabled(code == nil)
    }

    // MARK: Details card (Issuer, Account, Favourite)

    private func detailsCard(_ entry: FfiEntry) -> some View {
        VStack(spacing: 0) {
            detailRow(label: "Issuer", value: entry.issuer?.isEmpty == false ? entry.issuer! : "\u{2014}")
            Divider().overlay(FerrumTheme.cardStroke)
            detailRow(label: "Account", value: entry.account)
            Divider().overlay(FerrumTheme.cardStroke)
            favoriteRow(entry)
        }
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
    }

    /// A label and its value. This is where a long issuer or account name
    /// is shown whole (the title bar and the code card show one line of
    /// it): the value has no line limit and wraps onto as many lines as it
    /// needs.
    private func detailRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .foregroundStyle(FerrumTheme.titleText)
            Spacer()
            Text(value)
                .foregroundStyle(FerrumTheme.secondaryText)
        }
        .padding(16)
        .accessibilityElement(children: .combine)
    }

    private func favoriteRow(_ entry: FfiEntry) -> some View {
        HStack {
            Text("Favourite")
                .foregroundStyle(FerrumTheme.titleText)
            Spacer()
            Toggle(
                "",
                isOn: Binding(
                    // `favoriteOverride` (set synchronously below) wins
                    // while a toggle is in flight, so the knob always shows
                    // what the user just tapped rather than the old value
                    // for however long `session.setFavorite` takes.
                    get: { favoriteOverride ?? entry.favorite },
                    set: { newValue in
                        favoriteOverride = newValue
                        isPerformingAction = true
                        actionMessage = nil
                        // Bug fix (live-reproduced hang) — see
                        // `MainActorDeferral`'s own header for the full
                        // mechanism. Only `favoriteOverride`/
                        // `isPerformingAction`/`actionMessage` — this
                        // view's own local `@State`, never `session`'s
                        // `ObservableObject` storage — are touched
                        // synchronously above; the actual
                        // `session.setFavorite` call (and the `@Published
                        // entries` mutation it causes) is deferred past
                        // this closure's own return.
                        //
                        // Deferred means "later": the change is made only
                        // if the vault is still in the opening the tap was
                        // made in.
                        let opening = session.opening
                        MainActorDeferral.run {
                            toggleFavorite(entry, favorite: newValue, in: opening)
                        }
                    }
                )
            )
            .labelsHidden()
            .tint(FerrumTheme.accent)
            .disabled(isPerformingAction)
            .accessibilityLabel("Favourite")
        }
        .padding(16)
    }

    // MARK: Advanced card (Show QR, Parameters)

    private func advancedCard(_ entry: FfiEntry) -> some View {
        VStack(spacing: 0) {
            Button {
                showQrTapped(entry)
            } label: {
                HStack {
                    Text("Show QR code")
                        .foregroundStyle(FerrumTheme.titleText)
                    Spacer()
                    // FR-LO-1: `chevron.forward` mirrors under a
                    // right-to-left layout direction; `chevron.right`
                    // wouldn't — see `CodeRowView`'s identical fix.
                    Image(systemName: "chevron.forward")
                        .foregroundStyle(FerrumTheme.labelText)
                }
                .padding(16)
            }
            .buttonStyle(.plain)
            .disabled(isPerformingAction)

            Divider().overlay(FerrumTheme.cardStroke)
            detailRow(label: "Parameters", value: parametersDisplay(entry))
        }
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
    }

    private func parametersDisplay(_ entry: FfiEntry) -> String {
        let algorithm: String
        switch entry.algorithm {
        case .sha1: algorithm = "SHA-1"
        case .sha256: algorithm = "SHA-256"
        case .sha512: algorithm = "SHA-512"
        }
        if entry.otpType == .totp {
            return "\(algorithm), \(entry.digits) digits, \(entry.periodSecs ?? 30) s"
        }
        return "\(algorithm), \(entry.digits) digits, counter \(entry.counter ?? 0)"
    }

    // MARK: Delete

    private func deleteSection(_ entry: FfiEntry) -> some View {
        VStack(spacing: 6) {
            Button("Delete account") {
                showDeleteConfirmation = true
            }
            .font(.body.weight(.semibold))
            .foregroundStyle(FerrumTheme.destructive)
            .disabled(isPerformingAction)

            Text("Deleting can lock you out of \(displayTitle(entry)).")
                .font(.caption)
                .foregroundStyle(FerrumTheme.labelText)
                .multilineTextAlignment(.center)
        }
        .padding(.top, 8)
    }

    // MARK: Actions

    /// Only ever populates `hotpCode` — the one case that still needs a
    /// persistent mirror (see `currentCode(for:now:)`'s doc comment). Safe
    /// to call for a TOTP entry too (it's just never read for one); kept
    /// unconditional rather than switching on `entry.otpType` for the same
    /// reason the old code did: `entryID` is available without needing
    /// `entry` to have resolved yet.
    private func refreshHotpCode() {
        hotpCode = try? session.currentCode(entryId: entryID)
    }

    private func copy(code: FfiCode?) {
        guard let code else { return }
        ClipboardCopier.copy(code: code.code, expiryInterval: settings.clipboardExpiry.seconds)
        justCopied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            justCopied = false
        }
    }

    /// FR-OR-2: persists the toggle via `VaultSession.setFavorite`, called
    /// from a freshly scheduled `Task` (see the `favoriteRow` binding's
    /// `set` above) rather than directly from the Toggle's own gesture
    /// handler, so the `@Published entries` mutation `setFavorite` triggers
    /// (via `refreshEntries()`) never lands while SwiftUI is still
    /// mid-update for the Toggle's own animated transaction.
    ///
    /// Every outcome clears `favoriteOverride` back to `nil`, and the
    /// toggle shows `entry.favorite` — the list as last read — again:
    ///
    /// - Saved, and the read that follows answers: `entry.favorite` is
    ///   re-derived from it and equals `favorite`.
    /// - Saved, and the read that follows is broken off by the core: the
    ///   list still holds the entry as it was before the tap, so the toggle
    ///   shows the old value — with nothing said, since the change itself
    ///   went through — until the code list's next tick reads the list
    ///   again and it flips to what was saved.
    /// - One of the core's own errors — a failed save changes nothing (see
    ///   `VaultHandle.set_favorite`'s doc comment) — or a vault that had
    ///   locked, which was not asked: `entry.favorite` is still the
    ///   pre-tap value, and the toggle snaps back rather than lying about
    ///   what's persisted.
    /// - A call the core broke off (`CoreBrokeOff`, "Something went wrong.
    ///   Try again."): the favourite may or may not have changed. The
    ///   session reads the list again before the error arrives here
    ///   (`VaultSession.changing`), so the toggle shows what the vault now
    ///   holds — or, if that read is broken off too, the list as last
    ///   read, until the next tick's read.
    private func toggleFavorite(_ entry: FfiEntry, favorite: Bool, in opening: VaultOpening?) {
        do {
            try session.requireStill(opening)
            try session.setFavorite(id: entry.id, favorite: favorite)
        } catch {
            actionMessage = VaultFailureMessage.message(
                forChange: error, otherwise: VaultFailureMessage.couldNotSaveChange
            )
        }
        favoriteOverride = nil
        isPerformingAction = false
    }

    /// FR-AC-4: the code card's "generate new code" action for an HOTP
    /// entry — the mutating counterpart to this screen's own
    /// `refreshHotpCode()` above, which only ever reads `currentCode`.
    /// `VaultSession.generateHotpCode` persists the advanced counter and
    /// refreshes `session.entries` itself (see that method's own doc
    /// comment); `entry` here is a computed property over
    /// `session.entries` (see `body`'s top), so `entry.counter` — and
    /// therefore the Parameters row's "counter N" text — reflects the new
    /// value automatically on the next body evaluation, with no separate
    /// re-fetch needed. `hotpCode` is still updated directly below:
    /// `generate_hotp_code` returns the code for the counter *before* it
    /// advances (RFC 4226's "generate, then advance"), so a later read of
    /// `currentCode` would show the *next* code, not the one just shown —
    /// this is the one case the display genuinely cannot just recompute
    /// from scratch, unlike TOTP's.
    private func generateHotpCode(_ entry: FfiEntry) {
        isPerformingAction = true
        actionMessage = nil
        do {
            hotpCode = try session.generateHotpCode(entryId: entry.id)
        } catch {
            actionMessage = VaultFailureMessage.message(
                forChange: error, otherwise: VaultFailureMessage.couldNotGenerateCode
            )
        }
        isPerformingAction = false
    }

    /// FR-OR-5/FR-LK-5: re-authenticates first (same action-scoped gate as
    /// Export/Show-QR elsewhere in this shell), then reads the one
    /// sanctioned seed-exit URI back out and hands it to `EntryQrSheet` to
    /// render — `qrUri` is dropped again as soon as that sheet is
    /// dismissed, and at once if the vault locks while it is up
    /// (invariant I2: no incidental caching beyond what's needed to render
    /// the one QR image this action asked for).
    ///
    /// The link is the account's seed, and it comes back after a
    /// suspension (the Face ID prompt). It is held and shown only if the
    /// vault is still in the opening the tap was made in
    /// (`VaultSession.requireStill`): a lock while the prompt was up has
    /// already emptied `qrUri`, and a link arriving after it must not
    /// refill it. A locked vault ends this with no message at all.
    private func showQrTapped(_ entry: FfiEntry) {
        isPerformingAction = true
        actionMessage = nil
        let opening = session.opening
        Task {
            defer { isPerformingAction = false }
            do {
                let uri = try await session.withFreshAuthentication(
                    reason: "Confirm it's you to show this account as a QR code"
                ) {
                    try session.entryOtpauthUri(id: entry.id)
                }
                try session.requireStill(opening)
                qrUri.hold(uri)
                showQrSheet = true
            } catch {
                actionMessage = VaultFailureMessage.message(
                    for: error,
                    notAuthenticated: VaultFailureMessage.qrCodeNotAuthenticated,
                    otherwise: VaultFailureMessage.couldNotShowQrCode
                )
            }
        }
    }

    /// FR-OR-4/FR-LK-5: the warning alert above already ran; this
    /// re-authenticates (same action-scoped gate as Export/Show-QR) and
    /// then actually tombstones the entry. No manual pop here — once
    /// `deleteEntry` refreshes `session.entries`, this view's own `entry ==
    /// nil` branch (see `body` above) fires and pops for us, which also
    /// covers the entry disappearing for any other reason consistently.
    private func confirmDelete() {
        guard let entry else { return }
        isPerformingAction = true
        actionMessage = nil
        Task {
            defer { isPerformingAction = false }
            do {
                // `withFreshAuthentication` runs the delete only if the
                // vault is still in the opening the prompt went up in: a
                // delete confirmed before a lock is not carried out after
                // the next unlock.
                try await session.withFreshAuthentication(
                    reason: "Confirm it's you to delete this account"
                ) {
                    try session.deleteEntry(id: entry.id)
                }
            } catch {
                actionMessage = VaultFailureMessage.message(
                    forChange: error,
                    notAuthenticated: VaultFailureMessage.deleteNotAuthenticated,
                    otherwise: VaultFailureMessage.couldNotDeleteAccount
                )
            }
        }
    }

    private func sectionLabel(_ text: String) -> some View {
        Text(text)
            .font(.caption.weight(.bold))
            .foregroundStyle(FerrumTheme.labelText)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// FR-OR-3's edit form: issuer, account, note — never the secret or the
/// generated code, matching the acceptance test literally. Saves via
/// `VaultSession.updateEntry` on submit; a failure keeps the sheet open
/// with an inline error rather than dismissing on top of a save that
/// didn't happen.
///
/// 2026-12-12: each of the three fields has a length limit in the core
/// (`FORMAT.md` §3a), and an edit is refused only for a field it changes.
/// So a field the edit would make too long says so directly under it and
/// Save stays off, while a field that is still exactly as it is stored is
/// left alone however long it is — an account from before the limits can
/// have its other fields changed, and that one shortened. Nothing is cut
/// to fit. `EntryFieldLimit.fieldsRefused` decides, on the same values
/// `save()` hands to the core.
private struct EntryEditSheet: View {
    let entry: FfiEntry

    @EnvironmentObject private var session: VaultSession
    @Environment(\.dismiss) private var dismiss

    @State private var issuer: String
    @State private var account: String
    @State private var note: String
    @State private var errorMessage: String?
    @State private var isSaving = false

    init(entry: FfiEntry) {
        self.entry = entry
        _issuer = State(initialValue: entry.issuer ?? "")
        _account = State(initialValue: entry.account)
        _note = State(initialValue: entry.note ?? "")
    }

    private var trimmedAccount: String {
        account.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        // The fields this edit would make too long — never one that is
        // still as it is stored.
        let refused = EntryFieldLimit.fieldsRefused(
            issuer: issuer,
            account: account,
            note: note,
            storedIssuer: entry.issuer,
            storedAccount: entry.account,
            storedNote: entry.note
        )
        NavigationStack {
            Form {
                Section("Issuer") {
                    TextField("Issuer", text: $issuer)
                    if refused.contains(.issuer) {
                        tooLongRow(.issuer)
                    }
                }
                Section("Account") {
                    TextField("Account", text: $account)
                    if refused.contains(.account) {
                        tooLongRow(.account)
                    }
                }
                Section("Note") {
                    TextField("Note", text: $note, axis: .vertical)
                    if refused.contains(.note) {
                        tooLongRow(.note)
                    }
                }
                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(FerrumTheme.warningText)
                    }
                }
                Section {
                    Text("The secret key and generated code are never changed here.")
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                }
            }
            .navigationTitle("Edit account")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Save") { save() }
                        .font(.body.weight(.semibold))
                        .disabled(isSaving || trimmedAccount.isEmpty || !refused.isEmpty)
                }
            }
            // A row that appears under a field is silent to someone who
            // is not looking at it: VoiceOver is told when one does.
            .onChange(of: refused) { before, now in
                if let field = now.first(where: { !before.contains($0) }) {
                    UIAccessibility.post(notification: .announcement, argument: field.tooLongMessage)
                }
            }
        }
    }

    /// The sentence under a field the edit would make too long, in the
    /// colour this form's own error row uses.
    private func tooLongRow(_ field: EntryFieldLimit) -> some View {
        Text(field.tooLongMessage)
            .foregroundStyle(FerrumTheme.warningText)
    }

    private func save() {
        isSaving = true
        errorMessage = nil
        do {
            try session.updateEntry(
                id: entry.id,
                issuer: EntryFieldLimit.optionalText(issuer),
                account: account,
                note: EntryFieldLimit.optionalText(note)
            )
            isSaving = false
            dismiss()
        } catch {
            isSaving = false
            errorMessage = VaultFailureMessage.message(
                forChange: error, otherwise: VaultFailureMessage.couldNotSaveChange
            )
            if VaultFailureMessage.isLocked(error) {
                // The vault locked under the edit. There is nothing to
                // say and nothing to keep: the sheet goes, rather than
                // stay half-finished over the Lock screen.
                dismiss()
            }
        }
    }
}

/// Renders one entry's `otpauth://` URI (read back via the FR-OR-5/I2
/// sanctioned exit, re-authenticated by the caller before this sheet is
/// ever shown) as a QR code, using `CoreImage`'s own `CIQRCodeGenerator`
/// filter — the system's on-device generator, matching `QRScannerView`'s
/// own "no third-party/cloud SDK" discipline for the scanning side (I1/I6).
///
/// iOS has no API to block screen recording/mirroring, only to detect it
/// (`UIScreen.main.isCaptured` / `.capturedDidChangeNotification` — see
/// `ios-platform-security`). This screen is the one place in the shell
/// that specifically reacts to that: while a recording/mirror is active,
/// the QR image is replaced with an explicit warning instead of staying on
/// screen, and it reappears automatically once the recording stops. This
/// is detection-and-react, not prevention — the warning says so rather
/// than implying iOS blocked the capture.
private struct EntryQrSheet: View {
    let uri: String
    let title: String

    @Environment(\.dismiss) private var dismiss
    @State private var isScreenCaptured = UIScreen.main.isCaptured

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                // Two lines at most: this sheet does not scroll, and a
                // 255-character name would push the QR code off it.
                Text(title)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
                    .multilineTextAlignment(.center)
                    .lineLimit(2)
                    .truncationMode(.tail)
                    .padding(.horizontal, 24)

                if isScreenCaptured {
                    screenRecordingWarning
                } else if let image = QRCodeImage.image(for: uri) {
                    Image(uiImage: image)
                        .resizable()
                        .interpolation(.none)
                        .scaledToFit()
                        .frame(width: 220, height: 220)
                        .padding(16)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 16))
                        .accessibilityLabel("QR code for \(title). Scan it with another authenticator app to add this account there.")
                } else {
                    Text("Ferrum couldn't generate a QR code for this account.")
                        .foregroundStyle(FerrumTheme.warningText)
                }

                Text("Anyone who scans this code can generate codes for this account. Keep it private.")
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)

                Spacer()
            }
            .padding(.top, 24)
            .background(FerrumTheme.background.ignoresSafeArea())
            .navigationTitle("Account QR code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                        .foregroundStyle(FerrumTheme.accent)
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
                isScreenCaptured = UIScreen.main.isCaptured
            }
        }
    }

    private var screenRecordingWarning: some View {
        VStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(FerrumTheme.warningText)
                .font(.title2)
            Text("Screen recording detected")
                .font(.headline)
                .foregroundStyle(FerrumTheme.warningText)
            Text("This QR code is hidden while your screen is being recorded or mirrored. Stop recording or mirroring to view it.")
                .font(.footnote)
                .foregroundStyle(FerrumTheme.warningText)
                .multilineTextAlignment(.center)
        }
        .padding(20)
        .frame(width: 220, height: 220)
        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.warningBorder, lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

/// A pure, stateless QR-image generator over `CoreImage`'s system
/// `CIQRCodeGenerator` filter — not nested inside `EntryQrSheet` so it's
/// independently testable (`@testable import` only reaches `internal`
/// declarations, not `private` ones scoped to a different type).
enum QRCodeImage {
    static func image(for string: String, scale: CGFloat = 10) -> UIImage? {
        guard let data = string.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator")
        else { return nil }

        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("Q", forKey: "inputCorrectionLevel")

        guard let outputImage = filter.outputImage else { return nil }
        let transformed = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))

        let context = CIContext()
        guard let cgImage = context.createCGImage(transformed, from: transformed.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}

#Preview {
    NavigationStack {
        EntryDetailView(entryID: "preview", path: .constant(NavigationPath()))
            .environmentObject(VaultSession())
            .environmentObject(AppSettings())
    }
}
