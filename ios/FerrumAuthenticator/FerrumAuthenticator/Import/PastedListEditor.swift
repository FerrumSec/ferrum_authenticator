//
//  PastedListEditor.swift
//  FerrumAuthenticator
//
//  The field a plain `otpauth://` list is pasted into
//  (`PlainListImportView`). What is in it is every secret on the list, in
//  the clear; it is held in a `SecretText`, emptied the moment an import
//  has taken it, when the screen goes, and when the vault locks.
//
//  **Emptied has to mean gone from the field, not only from its text.** A
//  text view keeps an undo history of its own, and emptying the text from
//  outside does not clear it: checked on the Mac (2026-12-13), the same
//  text view is still there after the wipe and still says it can undo.
//  On the iPhone that is a shake, or Cmd-Z on a keyboard, away from
//  putting a list that was taken by an import back on screen — while an
//  import of it may be waiting for the user's choices on the next screen.
//
//  So the field's identity is the number of times its holder has been
//  wiped (`SecretText.wipes`): a wipe replaces the field with a new one,
//  and the old text view goes with everything it remembered. Nothing is
//  asked of an undo manager, and nothing depends on what one does.
//
//  A view of its own so that this can be tested by hosting it
//  (`PastedListEditorTests`).
//

import SwiftUI

struct PastedListEditor: View {
    @ObservedObject var pasted: SecretText

    var body: some View {
        editor
            // A new field after every wipe (see the note at the top).
            .id(pasted.wipes)
            .scrollContentBackground(.hidden)
            .frame(minHeight: 200)
            .padding(8)
            .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
            .accessibilityLabel("otpauth links, one per line")
    }

    @ViewBuilder
    private var editor: some View {
        #if canImport(UIKit)
        TextEditor(text: $pasted.text)
            .font(.footnote.monospaced())
            // Links, not prose: nothing here should be "corrected",
            // capitalised, or learned by the keyboard.
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
        #else
        // (The Mac-side test host: no capitalisation setting there.)
        TextEditor(text: $pasted.text)
            .font(.footnote.monospaced())
            .autocorrectionDisabled()
        #endif
    }
}
