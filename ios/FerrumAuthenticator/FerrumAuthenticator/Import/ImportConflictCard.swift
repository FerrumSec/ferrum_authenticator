//
//  ImportConflictCard.swift
//  FerrumAuthenticator
//
//  One account on "Choose which to keep" (`s10`'s two cards, read live via
//  the Quar MCP tools): the account as the code list shows it, the rows
//  the core says differ under "This iPhone" and "The file", and the
//  three-way choice. `ImportChoicesView` lays these out; everything a card
//  says comes from `ImportChoicesText`.
//
//  In a file of its own so that it can be laid out and measured in a test
//  without the rest of the screen (`LongNameLayoutTests`): a card is one
//  of the places a 255-character name is shown, and must stay one line
//  each for the issuer and the account name.
//
//  From the design: card `#0e131a` with a `#1f2833` border, radius 16;
//  avatar 36; issuer 15 semibold, account 12.5; column headers 12.5 in
//  `#93a0b0`; labels 13.5, values 14 semibold; the column the choice would
//  not keep in `#5c6877`; the choice track `#141b24`, radius 10, with the
//  selected choice on `#0b2212` bordered `#1c5a2a`, in the accent colour.
//  The type sizes are the nearest Dynamic Type styles, as everywhere in
//  this shell.
//
//  The column headers were `#5c6877` until the design's version 59
//  (2026-12-12): about 3.3:1 on a card. They, and the note above the
//  Import button, are now the secondary text colour (`ImportChoicesPalette`,
//  held to 4.5:1 in both appearances by `ImportChoicesContrastTests`).
//

import SwiftUI

/// Which of the theme's text colours the small print of "Choose which to
/// keep" is drawn in — in one place, so that a test can hold each to the
/// contrast it has to reach.
enum ImportChoicesPalette {
    /// "This iPhone" and "The file" over a card's two columns (drawn on
    /// the card).
    static let columnHeader = FerrumTheme.secondaryText
    /// The note above the Import button (drawn on the screen's
    /// background).
    static let footerNote = FerrumTheme.secondaryText
    /// The column the choice in force would not keep. Meant to recede:
    /// the design's one use of its lightest text colour on this screen.
    static let dimmedValue = FerrumTheme.labelText
}

struct ImportConflictCard: View {
    /// The card's place in the list — its only identity.
    let position: Int
    let conflict: FfiImportConflict
    /// The phone's entry the conflict is about (`PhoneEntries`): what the
    /// header shows, and the phone's side of the rows the conflict does
    /// not carry.
    let onPhone: FfiEntry?
    let choice: FfiConflictChoice
    let stacked: Bool
    let onChoose: (FfiConflictChoice) -> Void

    /// The account as the code list shows it — the iPhone's entry, not the
    /// names the conflict carries, which are the file's.
    private var named: (issuer: String?, account: String) {
        ImportChoicesText.header(for: conflict, onPhone: onPhone)
    }

    private var title: String {
        ImportChoicesText.accountTitle(issuer: named.issuer, account: named.account)
    }

    private var hasIssuer: Bool {
        named.issuer?.isEmpty == false
    }

    /// The column the choice would not keep is drawn lighter.
    private var phoneDimmed: Bool { choice == .useFile }
    private var fileDimmed: Bool { choice == .keepPhone }

    var body: some View {
        let rows = ImportChoicesText.rows(for: conflict, onPhone: onPhone)
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 14) {
                header
                Divider().overlay(FerrumTheme.cardStroke)
                if stacked {
                    stackedRows(rows)
                } else {
                    columns(rows)
                }
            }
            // One account, heard as one thing: its name and every row.
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(ImportChoicesText.spokenSummary(for: conflict, onPhone: onPhone, rows: rows))

            choiceControl
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("import-choices-card-\(position)")
    }

    private var header: some View {
        HStack(spacing: 12) {
            Circle()
                .fill(AvatarPalette.color(for: title))
                .frame(width: 36, height: 36)
                .overlay(
                    Text(String(title.first ?? "?").uppercased())
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(.white)
                )
            VStack(alignment: .leading, spacing: 2) {
                // One line each, as in the code list: a name can be 255
                // characters long.
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(FerrumTheme.titleText)
                    .lineLimit(1)
                    .truncationMode(.tail)
                if hasIssuer {
                    Text(named.account)
                        .font(.caption)
                        .foregroundStyle(FerrumTheme.secondaryText)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            Spacer(minLength: 0)
        }
    }

    /// The design's layout: a label and two values side by side, under the
    /// two column headers.
    private func columns(_ rows: [ImportConflictRow]) -> some View {
        Grid(alignment: .topLeading, horizontalSpacing: 8, verticalSpacing: 10) {
            GridRow {
                Color.clear
                    .frame(maxWidth: .infinity, maxHeight: 1)
                columnHeader(ImportChoicesText.thisPhone)
                columnHeader(ImportChoicesText.theFile)
            }
            ForEach(rows) { row in
                GridRow {
                    Text(row.label)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    value(row.onPhone, dimmed: phoneDimmed, empty: row.phoneIsEmpty, maxLines: row.maxLines)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    value(row.inFile, dimmed: fileDimmed, empty: row.fileIsEmpty, maxLines: row.maxLines)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private func columnHeader(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(ImportChoicesPalette.columnHeader)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// At the accessibility text sizes: each setting on lines of its own.
    private func stackedRows(_ rows: [ImportConflictRow]) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            ForEach(rows) { row in
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.label)
                        .font(.footnote)
                        .foregroundStyle(FerrumTheme.secondaryText)
                    value(
                        "\(ImportChoicesText.thisPhone): \(row.onPhone)",
                        dimmed: phoneDimmed, empty: false, maxLines: row.maxLines
                    )
                    value(
                        "\(ImportChoicesText.theFile): \(row.inFile)",
                        dimmed: fileDimmed, empty: false, maxLines: row.maxLines
                    )
                }
            }
        }
    }

    private func value(_ text: String, dimmed: Bool, empty: Bool, maxLines: Int?) -> some View {
        Text(text)
            .font(empty ? .subheadline : .subheadline.weight(.semibold))
            .foregroundStyle(
                dimmed
                    ? ImportChoicesPalette.dimmedValue
                    : (empty ? FerrumTheme.secondaryText : FerrumTheme.titleText)
            )
            // A name or a note is whatever was typed; three lines of it
            // are shown.
            .lineLimit(maxLines)
            .truncationMode(.tail)
            .fixedSize(horizontal: false, vertical: true)
            // …and nothing is added to it. Left to itself, SwiftUI breaks
            // a word wider than its column — an e-mail address is one —
            // with a hyphen of its own, and in a name that is here to be
            // compared with another, that reads as part of the name
            // ("alex@example.-com"). Typeset as text of no language, it is
            // broken where the line runs out, with nothing put in. Only
            // for the rows of the user's own text: the ones with a line
            // limit.
            .typesettingLanguage(.explicit(Self.noLanguage), isEnabled: maxLines != nil)
    }

    /// "No linguistic content": there are no hyphenation rules for it.
    private static let noLanguage = Locale.Language(identifier: "zxx")

    // MARK: The three-way choice

    private var choiceControl: some View {
        let layout = stacked
            ? AnyLayout(VStackLayout(spacing: 4))
            : AnyLayout(HStackLayout(spacing: 4))
        return layout {
            ForEach(ImportChoicesText.choicesInOrder, id: \.self) { option in
                choiceButton(option)
            }
        }
        .padding(4)
        .background(FerrumTheme.iconBadgeBackground, in: RoundedRectangle(cornerRadius: 10))
        // A group of three, with the one in force announced as selected.
        .accessibilityElement(children: .contain)
        .accessibilityLabel(ImportChoicesText.choiceGroupLabel(for: conflict, onPhone: onPhone))
    }

    private func choiceButton(_ option: FfiConflictChoice) -> some View {
        let isSelected = option == choice
        return Button {
            onChoose(option)
        } label: {
            Text(ImportChoicesText.label(for: option))
                .font(.footnote.weight(.semibold))
                .foregroundStyle(isSelected ? FerrumTheme.accent : FerrumTheme.secondaryText)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity, minHeight: 32)
                .padding(.horizontal, 4)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(isSelected ? FerrumTheme.successBackground : Color.clear)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(isSelected ? FerrumTheme.successBorder : Color.clear, lineWidth: 1)
                )
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? [.isSelected] : [])
        .accessibilityIdentifier("import-choices-card-\(position)-\(Self.identifier(for: option))")
    }

    private static func identifier(for option: FfiConflictChoice) -> String {
        switch option {
        case .keepPhone:
            return "this-iphone"
        case .useFile:
            return "the-file"
        case .keepBoth:
            return "keep-both"
        }
    }
}
