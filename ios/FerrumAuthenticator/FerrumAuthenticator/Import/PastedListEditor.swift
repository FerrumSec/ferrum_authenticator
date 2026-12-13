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
//  text view keeps an undo history, and emptying the text from outside
//  does not clear it: checked on the Mac (2026-12-13), the same text view
//  is still there after the wipe and still says it can undo. On the iPhone
//  that is a shake, Cmd-Z on a keyboard, or the three-finger swipe, away
//  from putting a list that was taken by an import back on screen — while
//  an import of it may be waiting for the user's choices on the next
//  screen.
//
//  The first answer was to give the field a new identity at every wipe
//  (`.id(pasted.wipes)`) and let the old SwiftUI `TextEditor` go with what
//  it remembered. In the Simulator (iOS 26.5, 2026-12-13) it did not go:
//  after the wipe the text view that had been typed into was still in the
//  window. So on iOS the field is the app's own (`PastedListTextView`),
//  and does not depend on what SwiftUI does with identity:
//
//  - Its undo history is its own: the text view answers `undoManager`
//    with a private one, so nothing it does is recorded in the window's
//    (which a text view otherwise uses, found up the responder chain) —
//    and nothing in the window's can be undone into it.
//  - At every wipe it forgets: it stops being first responder, its text
//    is emptied, and its history is thrown away. That is done when it sees
//    the wipe count change, and again when SwiftUI takes it down — and
//    then it is also taken out of the window, and no longer tells the
//    holder anything.
//  - The identity is kept as well (`.id(pasted.wipes)`), so a wipe still
//    makes a new field.
//
//  The text is not read here for anything but handing it on: from the
//  field to the holder as it is typed, and from the holder to the field —
//  compared first, so that what the field has just sent is not written
//  back into it (I2, I3).
//
//  The Mac-side test host keeps SwiftUI's `TextEditor`.
//
//  A view of its own so that this can be tested by hosting it
//  (`PastedListEditorTests`).
//

import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

struct PastedListEditor: View {
    @ObservedObject var pasted: SecretText

    /// What VoiceOver calls the field.
    static let accessibilityLabel = "otpauth links, one per line"

    var body: some View {
        editor
            // A new field after every wipe (see the note at the top).
            .id(pasted.wipes)
            .scrollContentBackground(.hidden)
            .frame(minHeight: 200)
            .padding(8)
            .background(FerrumTheme.card, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(FerrumTheme.cardStroke, lineWidth: 1))
            .accessibilityLabel(Self.accessibilityLabel)
    }

    @ViewBuilder
    private var editor: some View {
        #if canImport(UIKit)
        PastedListTextField(text: $pasted.text, wipes: pasted.wipes)
        #else
        // (The Mac-side test host: SwiftUI's own editor.)
        TextEditor(text: $pasted.text)
            .font(.footnote.monospaced())
            .autocorrectionDisabled()
        #endif
    }
}

#if canImport(UIKit)

/// The text view of the pasted list: one whose undo history belongs to it
/// alone, and which can be made to forget everything.
final class PastedListTextView: UITextView {
    private let history = UndoManager()

    /// Its own, never the window's: what is typed here is recorded only
    /// here, and thrown away by `forgetEverything()`.
    override var undoManager: UndoManager? { history }

    /// Not the first responder any more, nothing in it, nothing to undo.
    func forgetEverything() {
        resignFirstResponder()
        history.removeAllActions()
        text = ""
        history.removeAllActions()
    }
}

/// The pasted list's field on iOS (`PastedListEditor`): the look and the
/// manners `TextEditor` had — the monospaced footnote font, following the
/// text size; nothing corrected, capitalised, completed or offered, since
/// these are links; no background of its own inside the card — around a
/// `PastedListTextView`.
struct PastedListTextField: UIViewRepresentable {
    @Binding var text: String
    /// `SecretText.wipes`: when it changes, the field forgets.
    let wipes: Int

    func makeCoordinator() -> Coordinator {
        Coordinator(text: $text, wipes: wipes)
    }

    func makeUIView(context: Context) -> PastedListTextView {
        let view = PastedListTextView()
        view.delegate = context.coordinator
        view.font = Self.font
        view.adjustsFontForContentSizeCategory = true
        view.textColor = .label
        view.backgroundColor = .clear
        view.isEditable = true
        view.isSelectable = true
        view.isScrollEnabled = true
        view.autocorrectionType = .no
        view.autocapitalizationType = .none
        view.spellCheckingType = .no
        view.smartQuotesType = .no
        view.smartDashesType = .no
        view.smartInsertDeleteType = .no
        view.inlinePredictionType = .no
        if #available(iOS 18.0, *) {
            // Not handed to Writing Tools either: a list of setup keys.
            view.writingToolsBehavior = .none
        }
        view.accessibilityLabel = PastedListEditor.accessibilityLabel
        // As wide and as tall as it is given — never wider for a long line.
        view.setContentHuggingPriority(.defaultLow, for: .horizontal)
        view.setContentHuggingPriority(.defaultLow, for: .vertical)
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        view.setContentCompressionResistancePriority(.defaultLow, for: .vertical)
        view.text = text
        return view
    }

    func updateUIView(_ view: PastedListTextView, context: Context) {
        let coordinator = context.coordinator
        coordinator.text = $text
        if coordinator.wipes != wipes {
            coordinator.wipes = wipes
            view.forgetEverything()
        }
        // Compared, so that what the field has just sent is not written
        // back into it (which would move the cursor).
        if view.text != text {
            view.text = text
        }
    }

    static func dismantleUIView(_ view: PastedListTextView, coordinator: Coordinator) {
        // Taken down: it tells the holder nothing more, forgets, and
        // leaves the window.
        view.delegate = nil
        view.forgetEverything()
        view.removeFromSuperview()
    }

    /// `.footnote.monospaced()`, in UIKit: the footnote size for the
    /// default text size, in the system's monospaced design, scaled for
    /// the text size the user has chosen.
    private static var font: UIFont {
        let footnote = UIFontDescriptor.preferredFontDescriptor(
            withTextStyle: .footnote, compatibleWith: UITraitCollection(preferredContentSizeCategory: .large)
        )
        let monospaced = UIFont(descriptor: footnote.withDesign(.monospaced) ?? footnote, size: 0)
        return UIFontMetrics(forTextStyle: .footnote).scaledFont(for: monospaced)
    }

    @MainActor
    final class Coordinator: NSObject, UITextViewDelegate {
        var text: Binding<String>
        var wipes: Int

        init(text: Binding<String>, wipes: Int) {
            self.text = text
            self.wipes = wipes
        }

        func textViewDidChange(_ textView: UITextView) {
            text.wrappedValue = textView.text ?? ""
        }
    }
}

#endif
