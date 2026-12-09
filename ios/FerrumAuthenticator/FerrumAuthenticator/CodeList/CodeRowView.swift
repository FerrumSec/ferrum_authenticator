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

import SwiftUI

struct CodeRowView: View {
    let entry: FfiEntry
    let code: FfiCode?
    let secondsRemaining: Int?
    let periodSecs: UInt64?
    let onCopy: () -> Void

    @State private var justCopied = false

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
                Text(code.map { CodeFormatting.grouped($0.code) } ?? "\u{2014}")
                    .font(.body.monospaced().weight(.semibold))
                    .foregroundStyle(FerrumTheme.accent)
                if let secondsRemaining {
                    Text("\(secondsRemaining)s")
                        .font(.caption2)
                        .foregroundStyle(FerrumTheme.secondaryText)
                }
            }

            if let secondsRemaining, let periodSecs, periodSecs > 0 {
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
        }
        .padding(14)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityLabel)
        .accessibilityAction(named: "Copy code", copy)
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
                .stroke(FerrumTheme.secondaryText.opacity(0.25), lineWidth: 2)
            Circle()
                .trim(from: 0, to: max(0, min(1, fraction)))
                .stroke(FerrumTheme.accent, style: StrokeStyle(lineWidth: 2, lineCap: .round))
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
