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

struct CodeRowView: View {
    let entry: FfiEntry
    let code: FfiCode?
    let secondsRemaining: Int?
    let periodSecs: UInt64?
    let hideUntilTapped: Bool
    let onCopy: () -> Void
    var onShowDetail: (() -> Void)? = nil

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
        HStack(spacing: 14) {
            avatar

            VStack(alignment: .leading, spacing: 2) {
                Text(entry.issuer?.isEmpty == false ? entry.issuer! : entry.account)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
                    .lineLimit(1)
                if entry.issuer?.isEmpty == false {
                    Text(entry.account)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 8)

            VStack(alignment: .trailing, spacing: 2) {
                Text(displayCodeText)
                    .font(.body.monospaced().weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
                if isMasked {
                    Text("Tap to reveal")
                        .font(.caption2)
                        .foregroundStyle(FerrumTheme.secondaryText)
                } else if let secondsRemaining {
                    Text("\(secondsRemaining)s")
                        .font(.caption2)
                        .foregroundStyle(FerrumTheme.secondaryText)
                }
            }

            if !isMasked, let secondsRemaining, let periodSecs, periodSecs > 0 {
                CountdownRing(fraction: Double(secondsRemaining) / Double(periodSecs))
                    .frame(width: 20, height: 20)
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
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(FerrumTheme.labelText)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Account details")
            }
        }
        .padding(14)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .contentShape(Rectangle())
        .onTapGesture {
            if isMasked {
                isRevealed = true
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityLabel)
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

    private var accessibilityLabel: String {
        var parts: [String] = []
        parts.append(entry.issuer?.isEmpty == false ? entry.issuer! : entry.account)
        if entry.issuer?.isEmpty == false {
            parts.append(entry.account)
        }
        if isMasked {
            // FR-CD-3 applies to VoiceOver too: don't read the digits out
            // just because a sighted user wouldn't see them on screen.
            parts.append("Code hidden. Double tap to reveal.")
            return parts.joined(separator: ", ")
        }
        if let code {
            parts.append(CodeFormatting.spelledOutForAccessibility(code.code))
        }
        if let secondsRemaining {
            parts.append(CodeFormatting.timeRemainingAccessibilityText(secondsRemaining: secondsRemaining))
        } else {
            parts.append("counter-based code")
        }
        return parts.joined(separator: ", ")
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
                .stroke(Color(hex: 0x1D2A21), lineWidth: 3)
            Circle()
                .trim(from: 0, to: max(0, min(1, fraction)))
                .stroke(FerrumTheme.accent, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(reduceMotion ? nil : .linear(duration: 0.3), value: fraction)
        }
        .accessibilityHidden(true) // time-left is already in the row's text label (FR-AX-1)
    }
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
