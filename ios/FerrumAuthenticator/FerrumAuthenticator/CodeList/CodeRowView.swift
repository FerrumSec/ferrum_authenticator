//
//  CodeRowView.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-CD-1/FR-CD-2/FR-AX-1: one row of the Code list — issuer,
//  account, grouped current code, time left, and the one-tap copy action.
//  `copy.svg` (per `assets/README.md`, this exact icon is used on "Entry
//  detail, and the Code list's copy action") is the copy affordance, not a
//  hand-drawn substitute.
//
//  Sprint S4, FR-CD-3: when `hideUntilTapped` is on (Settings' "Hide codes
//  until tapped" toggle), the code is masked and nothing but a tap on the
//  row itself reveals it — the row's own `@State`, reset fresh every time
//  this view is recreated (e.g. a fresh Code list appearance after a
//  lock/unlock cycle), not persisted, which is exactly "hidden until
//  tapped" rather than "tapped once, ever."
//
//  Sprint S4 design cross-check (`s3`'s real rows, read live via Quar MCP):
//  every row's code digits ("059 274", "482 913", "731 608") sample as
//  `#e9eef4` (`FerrumTheme.titleText`), not accent green — S3's guess
//  (sampled from a flattened PNG, per `FerrumTheme`'s own note) had colored
//  the code green instead, which is actually the Confirm-entry preview's
//  color (`s5` samples `#6cf56a` there), not the Code list row's. Fixed
//  here. The countdown ring is also a dashed-tick `#1d2a21`/`#6cf56a`
//  pair in the real design rather than a continuous trimmed arc; kept the
//  simpler trimmed-arc rendering (clearer under Reduce Motion, FR-AX-2)
//  but matched its track color/width to the sampled values.
//
//  Sprint S6, FR-OR-2 through FR-OR-5: adds an explicit trailing chevron
//  (`onShowDetail`) to open `EntryDetailView`, rather than making the
//  whole row a `NavigationLink` — this row already owns two tap-sensitive
//  affordances of its own (tap-to-reveal when masked, tap-to-copy), and a
//  `NavigationLink` wrapping the entire row would compete with both for
//  the same gesture (a `NavigationLink`'s row-wide tap target and a nested
//  `.onTapGesture`/`Button` are a known SwiftUI conflict — whichever
//  recognizer wins, the other stops working). A separate, small,
//  independently-accessible tap target avoids that entirely.
//

import SwiftUI

/// FR-OR-2/FR-AX-1's VoiceOver reorder actions (see `CodeRowView`'s own
/// "Move up"/"Move down" accessibility actions below).
enum RowMoveDirection {
    case up
    case down
}

struct CodeRowView: View {
    let entry: FfiEntry
    let code: FfiCode?
    let secondsRemaining: Int?
    let periodSecs: UInt64?
    let hideUntilTapped: Bool
    /// FR-CD-4: the next period's code, fetched by `CodeListView` only
    /// while `NextCodePreview.shouldFetch` is true for this entry — `nil`
    /// outside the last-five-seconds window, while masked (FR-CD-3), or
    /// while the fetch is still in flight (a brief lag is fine; see
    /// `CodeListView`'s own note). Never read here unless `!isMasked`, so
    /// a stray non-`nil` value passed in while masked still can't surface.
    var nextCode: FfiCode? = nil
    let onCopy: () -> Void
    var onShowDetail: (() -> Void)? = nil
    /// FR-AC-4: `CodeListView`'s "generate new code" action for an HOTP
    /// entry — `nil` for a TOTP entry (that row never renders the
    /// button at all; see `HotpGenerateControl.isEnabled`), same
    /// optional-closure shape as `onShowDetail` above.
    var onGenerateHotpCode: (() -> Void)? = nil
    /// `nil` while a search filter is active — `CodeListView` disables
    /// reordering by search-filtered subset entirely (see that file's own
    /// header note on why), and that rule applies here identically,
    /// whether the move is requested by a drag or by this action.
    var onMove: ((RowMoveDirection) -> Void)? = nil

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    @State private var justCopied = false
    @State private var isRevealed = false

    /// FR-CD-3 is "no code rendered until tapped" — not "never shown
    /// again"; this row shows its real code either because the setting is
    /// off, or because this specific row has been tapped this appearance.
    /// See `CodeVisibility` for the (separately unit-tested) decision.
    private var isMasked: Bool {
        CodeVisibility.isMasked(hideUntilTapped: hideUntilTapped, isRevealed: isRevealed)
    }

    var body: some View {
        rowContent
            .padding(14)
            .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .contentShape(Rectangle())
        .onTapGesture {
            if isMasked {
                isRevealed = true
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityText)
        .accessibilityAction(named: isMasked ? "Reveal code" : "Copy code") {
            if isMasked {
                isRevealed = true
            } else {
                copy()
            }
        }
        .accessibilityAction(named: "Account details") {
            onShowDetail?()
        }
        // FR-AC-4/FR-AX-1: the VoiceOver-accessible equivalent of the
        // visible generate button below — this whole row is one
        // `accessibilityElement(children: .ignore)`, so a nested
        // `Button`'s own label alone would never be independently
        // reachable, exactly like "Copy code"/"Account details" above.
        // Only registered when the button itself would actually be
        // shown and usable (see `trailingControls`' identical gate), so
        // VoiceOver never advertises an action that would silently do
        // nothing.
        .accessibilityGenerateHotpAction(
            isEnabled: HotpGenerateControl.isEnabled(otpType: entry.otpType, isMasked: isMasked),
            action: onGenerateHotpCode
        )
        // Sprint S7, FR-OR-2/FR-AX-1: the VoiceOver-accessible alternative
        // to the drag-to-reorder gesture above — a drag cannot be
        // triggered by VoiceOver's touch passthrough at all, so without
        // these this row's position was only reachable sighted. Both call
        // the exact same reorder path the drag gesture's drop delegate
        // calls (see `CodeListView.entryList`), which commits through
        // `VaultSession.reorder` — there's no separate "accessible reorder"
        // path to the core. `onMove` is `nil` while a search filter is
        // active, for the identical reason the drag gesture is disabled
        // then (see `CodeListView`'s own comment) — `accessibilityMoveActions`
        // below only registers the actions at all when it's non-nil, rather
        // than registering a VoiceOver action that would silently do
        // nothing.
        .accessibilityMoveActions(onMove)
    }

    /// Sprint S7, FR-AX-2: at the system's largest ("accessibility") text
    /// sizes, the designed single-row `HStack` (avatar, issuer/account,
    /// code, ring, copy, chevron all side by side) has nowhere near enough
    /// width — the issuer/account `Text`s below were clipped to one line
    /// each specifically so the row wouldn't grow unreadably wide, which
    /// at those sizes means real account names getting cut off instead
    /// (exactly the "no clipped text... at the largest accessibility size"
    /// failure the PRD's own acceptance test names). Below that threshold,
    /// this renders exactly the designed `HStack`, `lineLimit(1)` and all,
    /// matching the `s3` artboard pixel-for-pixel; at or above it, the
    /// same content stacks into two full-width rows instead, with no line
    /// limit, so nothing is ever truncated — full detail is one tap away
    /// in Entry detail either way (`onShowDetail`), so stacking here never
    /// hides information permanently.
    @ViewBuilder
    private var rowContent: some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 14) {
                    avatar
                    identityBlock(lineLimited: false)
                    Spacer(minLength: 0)
                }
                HStack(spacing: 14) {
                    codeBlock
                    Spacer(minLength: 8)
                    trailingControls
                }
            }
        } else {
            HStack(spacing: 14) {
                avatar
                identityBlock(lineLimited: true)
                Spacer(minLength: 8)
                codeBlock
                trailingControls
            }
        }
    }

    private func identityBlock(lineLimited: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(entry.issuer?.isEmpty == false ? entry.issuer! : entry.account)
                .font(.body.weight(.semibold))
                .foregroundStyle(FerrumTheme.titleText)
                .lineLimit(lineLimited ? 1 : nil)
            if entry.issuer?.isEmpty == false {
                Text(entry.account)
                    .font(.footnote)
                    .foregroundStyle(FerrumTheme.secondaryText)
                    .lineLimit(lineLimited ? 1 : nil)
            }
        }
    }

    private var codeBlock: some View {
        VStack(alignment: .trailing, spacing: 2) {
            Text(displayCodeText)
                .font(.body.monospaced().weight(.semibold))
                .foregroundStyle(FerrumTheme.titleText)
            if isMasked {
                Text("Tap to reveal")
                    .font(.caption2)
                    .foregroundStyle(FerrumTheme.secondaryText)
            } else if let secondsRemaining {
                // FR-CD-4: during the last five seconds of a TOTP period,
                // label this more explicitly than the plain "18s" countdown
                // below it, and — now that `VaultHandle.nextCode(entryId:)`
                // exists — show that upcoming code's real digits too, not
                // just the countdown label. `nextCode` is `nil` until
                // `CodeListView`'s fetch lands (or while masked, in which
                // case this whole branch is unreached anyway), so the
                // second line only appears once there's a real value.
                if NextCodePreview.shouldShow(secondsRemaining: secondsRemaining, periodSecs: periodSecs, otpType: entry.otpType) {
                    VStack(alignment: .trailing, spacing: 1) {
                        Text("New code in \(secondsRemaining)s")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(FerrumTheme.accent)
                        if let nextCode {
                            Text("Next: \(CodeFormatting.grouped(nextCode.code))")
                                .font(.caption2.monospaced().weight(.semibold))
                                .foregroundStyle(FerrumTheme.secondaryText)
                        }
                    }
                } else {
                    Text("\(secondsRemaining)s")
                        .font(.caption2)
                        .foregroundStyle(FerrumTheme.secondaryText)
                }
            }
        }
    }

    private var trailingControls: some View {
        HStack(spacing: 14) {
            if !isMasked, let secondsRemaining, let periodSecs, periodSecs > 0 {
                CountdownRing(fraction: Double(secondsRemaining) / Double(periodSecs))
                    .frame(width: 20, height: 20)
            }

            // FR-AC-4: HOTP's "generate new code" action — never shown
            // for a TOTP entry (`HotpGenerateControl.isApplicable`) and
            // never while masked (FR-CD-3's "hide codes until tapped"),
            // matching `CountdownRing`'s own `!isMasked` guard just
            // above: nothing that could reveal a code's existence or
            // behavior is shown before the normal reveal tap. A distinct
            // `arrow.clockwise` glyph, not the copy icon, so the two
            // actions stay clearly separate.
            if let onGenerateHotpCode, HotpGenerateControl.isEnabled(otpType: entry.otpType, isMasked: isMasked) {
                Button(action: onGenerateHotpCode) {
                    Image(systemName: "arrow.clockwise")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(FerrumTheme.accent)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Generate new code")
            }

            Button(action: copy) {
                if justCopied {
                    Image("CheckmarkIcon")
                        .renderingMode(.template)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 16, height: 13)
                        .foregroundStyle(FerrumTheme.accent)
                } else {
                    Image("CopyIcon")
                        .renderingMode(.template)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 18, height: 18)
                        .foregroundStyle(FerrumTheme.accent)
                }
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Copy code")

            if let onShowDetail {
                Button(action: onShowDetail) {
                    // FR-LO-1: `chevron.forward` (not `chevron.right`) is
                    // the SF Symbol Apple documents as mirroring
                    // automatically under a right-to-left layout direction
                    // — "right"/"left"-named chevrons stay pointed the same
                    // literal way regardless of locale, which would point
                    // the wrong way for a disclosure affordance once a
                    // right-to-left language ships. No RTL language ships
                    // yet, but this costs nothing to get right now (FR-LO-1).
                    Image(systemName: "chevron.forward")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(FerrumTheme.labelText)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Account details")
            }
        }
    }

    private var displayCodeText: String {
        guard !isMasked else { return CodeVisibility.maskedDisplayText() }
        return code.map { CodeFormatting.grouped($0.code) } ?? "\u{2014}"
    }

    private var avatar: some View {
        let label = entry.issuer?.isEmpty == false ? entry.issuer! : entry.account
        return Circle()
            .fill(AvatarPalette.color(for: label))
            .frame(width: 40, height: 40)
            .overlay(
                Text(String(label.first ?? "?").uppercased())
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.white)
            )
    }

    /// Sprint S7: rebuilt from a plain `String` to a `Text` so the code
    /// portion can carry `CodeFormatting.spelledOutAttributed`'s speech
    /// attribute through to VoiceOver (see that function's own doc
    /// comment) — string concatenation with `+` composes several `Text`
    /// values into one without losing each one's own attributes/locale
    /// formatting, which plain `String` joining can't carry.
    private var accessibilityText: Text {
        var parts: [Text] = [Text(entry.issuer?.isEmpty == false ? entry.issuer! : entry.account)]
        if entry.issuer?.isEmpty == false {
            parts.append(Text(entry.account))
        }
        if isMasked {
            // FR-CD-3 applies to VoiceOver too: don't read the digits out
            // just because a sighted user wouldn't see them on screen.
            parts.append(Text("Code hidden. Double tap to reveal."))
            return join(parts)
        }
        if let code {
            parts.append(Text(CodeFormatting.spelledOutAttributed(code.code)))
        }
        if let secondsRemaining {
            parts.append(Text(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: secondsRemaining)))
            if NextCodePreview.shouldShow(secondsRemaining: secondsRemaining, periodSecs: periodSecs, otpType: entry.otpType) {
                // FR-AX-1: the next code's digits must be read digit by
                // digit too, exactly like the current code above — not
                // just an announcement that one is coming. Falls back to
                // the plain announcement while `nextCode` hasn't arrived
                // yet (the same brief, tolerated fetch lag `codeBlock`'s
                // sighted rendering allows).
                if let nextCode {
                    parts.append(Text("Next code: ") + Text(CodeFormatting.spelledOutAttributed(nextCode.code)))
                } else {
                    parts.append(Text("A new code is about to replace this one."))
                }
            }
        } else {
            parts.append(Text("counter-based code"))
        }
        return join(parts)
    }

    private func join(_ parts: [Text]) -> Text {
        guard let first = parts.first else { return Text("") }
        return parts.dropFirst().reduce(first) { combined, next in combined + Text(", ") + next }
    }

    private func copy() {
        guard code != nil else { return }
        onCopy()
        justCopied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            justCopied = false
        }
    }
}

/// A minimal time-left ring. Respects Reduce Motion (FR-AX-2) by not
/// animating the trim at all — it simply redraws at each 1-second tick the
/// Code list already drives, which reads as a discrete step rather than a
/// continuous sweep.
private struct CountdownRing: View {
    let fraction: Double

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            Circle()
                .stroke(FerrumTheme.trackBackground, lineWidth: 3)
            Circle()
                .trim(from: 0, to: max(0, min(1, fraction)))
                .stroke(FerrumTheme.accent, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(reduceMotion ? nil : .linear(duration: 0.3), value: fraction)
        }
        .accessibilityHidden(true) // time-left is already in the row's text label (FR-AX-1)
    }
}

private extension View {
    /// Registers the "Move up"/"Move down" VoiceOver custom actions only
    /// when `onMove` is non-`nil` — see `CodeRowView.body`'s own comment
    /// on why a row shouldn't advertise an action that would silently do
    /// nothing while a search filter disables reordering.
    @ViewBuilder
    func accessibilityMoveActions(_ onMove: ((RowMoveDirection) -> Void)?) -> some View {
        if let onMove {
            self
                .accessibilityAction(named: "Move up") { onMove(.up) }
                .accessibilityAction(named: "Move down") { onMove(.down) }
        } else {
            self
        }
    }

    /// FR-AC-4: registers the "Generate new code" VoiceOver custom action
    /// only when the visible button would actually be shown and usable
    /// (see `CodeRowView.body`'s call site) — same reasoning as
    /// `accessibilityMoveActions` above.
    @ViewBuilder
    func accessibilityGenerateHotpAction(isEnabled: Bool, action: (() -> Void)?) -> some View {
        if isEnabled, let action {
            self.accessibilityAction(named: "Generate new code", action)
        } else {
            self
        }
    }
}

#Preview("Accessibility text size") {
    // FR-AX-2: this is the "no clipped text at the largest accessibility
    // size" acceptance test from the PRD, made visually checkable in
    // Xcode's canvas rather than only reasoned about — the adaptive
    // `rowContent` layout above should stack into two full-width rows
    // here instead of squeezing the designed single-row `HStack`.
    CodeRowView(
        entry: FfiEntry(
            id: "preview", otpType: .totp,
            issuer: "A Long Issuer Name That Would Normally Truncate",
            account: "a.fairly.long.account.name@example.com",
            algorithm: .sha1, digits: 6, periodSecs: 30, counter: nil,
            note: nil, favorite: false, sort: 0, createdAt: 0, updatedAt: 0
        ),
        code: FfiCode(code: "123456", validUntil: UInt64(Date().timeIntervalSince1970) + 30),
        secondsRemaining: 18,
        periodSecs: 30,
        hideUntilTapped: false,
        onCopy: {},
        onShowDetail: {}
    )
    .padding()
    .background(FerrumTheme.background)
    .environment(\.sizeCategory, .accessibilityExtraExtraExtraLarge)
}

enum AvatarPalette {
    private static let colors: [Color] = [
        Color(hex: 0x2E6BD6), Color(hex: 0xB5692B), Color(hex: 0x7A4FD1),
        Color(hex: 0x3F9D63), Color(hex: 0xC04F6B), Color(hex: 0x4A8FA6),
    ]

    static func color(for label: String) -> Color {
        guard !label.isEmpty else { return colors[0] }
        let index = abs(label.hashValue) % colors.count
        return colors[index]
    }
}
