//
//  PastedListEditorTests.swift
//  FerrumAuthenticatorTests
//
//  The field a list of `otpauth://` links is pasted into
//  (`PastedListEditor`), hosted and looked at as the system built it.
//
//  A text view keeps an undo history of its own. Emptying the text from
//  outside does not clear it — seen on the Mac, where the very same text
//  view is there after the wipe and still says it can undo. On an iPhone
//  that is a shake, or Cmd-Z on a keyboard, between an emptied field and a
//  list of setup keys that an import has already taken.
//
//  Held here: after a wipe the field is a *new* text view — empty, with
//  nothing to undo — and the one that was typed into is out of the window.
//  It does not ask what an undo manager would have done with the old
//  history: there is no old history to ask about.
//
//  The same test for both hosts: an `NSTextView` under the Mac-side route,
//  a `UITextView` in the Simulator.
//

import SwiftUI
import XCTest
@testable import FerrumAuthenticator

#if canImport(UIKit)
import UIKit
private typealias PlatformTextView = UITextView
private typealias PlatformView = UIView
#else
import AppKit
private typealias PlatformTextView = NSTextView
private typealias PlatformView = NSView
#endif

final class PastedListEditorTests: XCTestCase {

    private static let list = "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    @MainActor
    private func textView(in view: PlatformView) -> PlatformTextView? {
        if let found = view as? PlatformTextView { return found }
        for subview in view.subviews {
            if let found = textView(in: subview) { return found }
        }
        return nil
    }

    @MainActor
    private func settle() {
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
    }

    @MainActor
    func testAfterAWipeTheFieldIsANewOneWithNothingToUndo() throws {
        let pasted = SecretText(registry: SecretHolderRegistry())
        let editor = PastedListEditor(pasted: pasted).frame(width: 320, height: 300)

        #if canImport(UIKit)
        let host = UIHostingController(rootView: editor)
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 320, height: 300))
        window.rootViewController = host
        window.makeKeyAndVisible()
        host.view.layoutIfNeeded()
        defer { window.isHidden = true }
        let hosted: PlatformView = host.view
        #else
        let host = NSHostingController(rootView: editor)
        let window = NSWindow(contentViewController: host)
        window.makeKeyAndOrderFront(nil)
        defer { window.close() }
        let hosted: PlatformView = host.view
        #endif
        settle()

        // A list is pasted, and typed after: the field has a history.
        pasted.text = Self.list
        settle()
        let typedInto = try XCTUnwrap(textView(in: hosted), "the editor's own text view")
        #if canImport(UIKit)
        typedInto.becomeFirstResponder()
        typedInto.insertText("\notpauth://totp/Second:sam?secret=GEZDGNBVGY3TQOJQ")
        #else
        window.makeFirstResponder(typedInto)
        typedInto.insertText(
            "\notpauth://totp/Second:sam?secret=GEZDGNBVGY3TQOJQ",
            replacementRange: NSRange(location: (typedInto.string as NSString).length, length: 0)
        )
        #endif
        settle()
        let wipesBefore = pasted.wipes
        XCTAssertFalse(pasted.text.isEmpty)

        // What the import does once the core has taken the list — and what
        // a lock does.
        pasted.wipe()
        settle()

        XCTAssertEqual(pasted.text, "")
        XCTAssertEqual(pasted.wipes, wipesBefore + 1)
        let fresh = try XCTUnwrap(textView(in: hosted), "there is a field to paste into again")
        XCTAssertFalse(fresh === typedInto, "a new text view: what the old one remembered went with it")
        #if canImport(UIKit)
        XCTAssertEqual(fresh.text ?? "", "")
        #else
        XCTAssertEqual(fresh.string, "")
        #endif
        XCTAssertNotEqual(fresh.undoManager?.canUndo, true, "nothing to undo in it")
        XCTAssertNil(typedInto.window, "the field that was typed into is no longer on screen")

        // And the new field works: a list pasted now is shown and held.
        pasted.text = Self.list
        settle()
        #if canImport(UIKit)
        XCTAssertEqual(textView(in: hosted)?.text, Self.list)
        #else
        XCTAssertEqual(textView(in: hosted)?.string, Self.list)
        #endif
        XCTAssertTrue(textView(in: hosted) === fresh, "typing or pasting does not replace the field: only a wipe does")
    }
}
