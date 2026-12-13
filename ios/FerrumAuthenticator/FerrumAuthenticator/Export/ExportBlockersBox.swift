//
//  ExportBlockersBox.swift
//  FerrumAuthenticator
//
//  What the Export screen shows when accounts in the vault keep it from
//  being exported (`ExportBlockersNotice`): how many, up to five of them —
//  each name on one line however long it is, with why under it — how many
//  more, and what to do. In the screen's warning colours.
//
//  In a file of its own so that it can be laid out and measured in a test
//  (`LongNameLayoutTests`): the names it lists are the ones that are too
//  long.
//

import SwiftUI

/// The accounts that keep the vault from being exported, in the screen's
/// warning colours: how many, each on one line with why under it, how many
/// more, and what to do.
struct ExportBlockersBox: View {
    let notice: ExportBlockersNotice

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            wrapping(notice.headline)

            ForEach(notice.accounts) { account in
                VStack(alignment: .leading, spacing: 1) {
                    // One line: a name that keeps a vault from being
                    // exported can itself be hundreds of characters long.
                    // (VoiceOver still reads all of it.)
                    Text(account.name)
                        .fontWeight(.semibold)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    wrapping(account.reasons)
                }
                .accessibilityElement(children: .combine)
            }

            if let more = notice.more {
                wrapping(more)
            }
            if let advice = notice.advice {
                wrapping(advice)
            }
        }
        .font(.footnote)
        .foregroundStyle(FerrumTheme.warningText)
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(FerrumTheme.warningBackground, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(FerrumTheme.warningBorder, lineWidth: 1))
    }

    /// A sentence that takes as many lines as it needs. Said outright:
    /// beside a name that is held to one line and is far wider than the
    /// box, a plain `Text` was laid out on one line too and cut off — the
    /// headline lost its last word (seen in a render, 2026-12-12).
    private func wrapping(_ text: String) -> some View {
        Text(text)
            .fixedSize(horizontal: false, vertical: true)
    }
}
