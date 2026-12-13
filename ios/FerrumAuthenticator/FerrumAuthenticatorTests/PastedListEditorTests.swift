//
//  PastedListEditorTests.swift
//  FerrumAuthenticatorTests
//
//  The field a list of `otpauth://` links is pasted into
//  (`PastedListEditor`), hosted in a window of its own and looked at as
//  the system built it.
//
//  A text view keeps an undo history, and emptying the text from outside
//  does not clear it. On an iPhone a shake, Cmd-Z on a keyboard or the
//  three-finger swipe stands between an emptied field and a list of setup
//  keys that an import has already taken.
//
//  What is held here is the property itself, not how it is reached: a
//  list is pasted and more is typed after it, the holder is wiped (what an
//  import and a lock do), and then
//
//  (a) the holder is empty;
//  (b) every undo on offer — from every text view in the window, from the
//      one that was typed into wherever it now is, and from the window's
//      own undo manager — is performed, and none of them puts anything
//      back: the holder stays empty and no text view in the window shows
//      any of what was pasted or typed;
//  (c) the field to paste into again is a new one, empty, and pasting
//      into it shows the list and holds it;
//  (d) the field that was typed into has left the window.
//
//  So that a failure explains itself, the test prints one line per text
//  view in the window after the wipe, and again after the undos, starting
//  `PASTEDLIST-DIAG`: which view, whether it is the one typed into,
//  whether it is in a window, hidden, its alpha, whether it is first
//  responder, the **length** of its text (never the text), whether its
//  undo manager is the window's, and whether that can undo.
//
//  In the Simulator the field is the app's own `PastedListTextView`
//  (a `UITextView`); under the Mac-side route it is SwiftUI's `TextEditor`
//  (an `NSTextView`), and the checks that are about the app's own view —
//  that the one typed into has forgotten everything — are the Simulator's.
//

import SwiftUI
import XCTest
@testable import FerrumAuthenticator

#if canImport(UIKit)
import UIKit
private typealias PlatformTextView = UITextView
private typealias PlatformView = UIView
private typealias PlatformWindow = UIWindow
#else
import AppKit
private typealias PlatformTextView = NSTextView
private typealias PlatformView = NSView
private typealias PlatformWindow = NSWindow
#endif

final class PastedListEditorTests: XCTestCase {

    private static let list = "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example"
    private static let typed = "\notpauth://totp/Second:sam?secret=GEZDGNBVGY3TQOJQ"
    /// What must not be anywhere once the holder is wiped.
    private static let traces = ["otpauth", "JBSWY3DPEHPK3PXP", "GEZDGNBVGY3TQOJQ", "alex", "Second:sam"]

    // MARK: Looking at the window

    @MainActor
    private func textViews(in view: PlatformView) -> [PlatformTextView] {
        var found: [PlatformTextView] = []
        if let textView = view as? PlatformTextView { found.append(textView) }
        for subview in view.subviews {
            found += textViews(in: subview)
        }
        return found
    }

    @MainActor
    private func textViews(in window: PlatformWindow) -> [PlatformTextView] {
        #if canImport(UIKit)
        return textViews(in: window as UIView)
        #else
        guard let content = window.contentView else { return [] }
        return textViews(in: content.superview ?? content)
        #endif
    }

    @MainActor
    private func shown(_ textView: PlatformTextView) -> String {
        #if canImport(UIKit)
        return textView.text ?? ""
        #else
        return textView.string
        #endif
    }

    @MainActor
    private func isFirstResponder(_ textView: PlatformTextView) -> Bool {
        #if canImport(UIKit)
        return textView.isFirstResponder
        #else
        return textView.window?.firstResponder === textView
        #endif
    }

    @MainActor
    private func alpha(_ textView: PlatformTextView) -> Double {
        #if canImport(UIKit)
        return Double(textView.alpha)
        #else
        return Double(textView.alphaValue)
        #endif
    }

    /// Types `text` at the end of what `textView` shows, as a keyboard
    /// would.
    @MainActor
    private func enter(_ text: String, into textView: PlatformTextView, in window: PlatformWindow) {
        #if canImport(UIKit)
        textView.becomeFirstResponder()
        textView.selectedRange = NSRange(location: ((textView.text ?? "") as NSString).length, length: 0)
        textView.insertText(text)
        #else
        window.makeFirstResponder(textView)
        textView.insertText(text, replacementRange: NSRange(location: (textView.string as NSString).length, length: 0))
        #endif
    }

    @MainActor
    private func settle() {
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
    }

    /// One line per text view in the window — and the one typed into, if
    /// it is not among them — with nothing of their text but its length.
    @MainActor
    private func diagnose(_ moment: String, window: PlatformWindow, typedInto: PlatformTextView) {
        let windowUndo = window.undoManager
        print("PASTEDLIST-DIAG \(moment): window undo manager can undo: \(String(describing: windowUndo?.canUndo))")
        var all = textViews(in: window)
        let typedIntoIsInIt = all.contains { $0 === typedInto }
        if !typedIntoIsInIt { all.append(typedInto) }
        for (index, view) in all.enumerated() {
            let undo = view.undoManager
            let fields = [
                "view \(index)\(view === typedInto && !typedIntoIsInIt ? " (not found in the window)" : "")",
                "typedInto=\(view === typedInto)",
                "inWindow=\(view.window != nil)",
                "hidden=\(view.isHidden)",
                "alpha=\(alpha(view))",
                "firstResponder=\(isFirstResponder(view))",
                "textLength=\((shown(view) as NSString).length)",
                "undoManagerIsTheWindows=\(undo != nil && undo === windowUndo)",
                "canUndo=\(String(describing: undo?.canUndo))",
            ]
            print("PASTEDLIST-DIAG \(moment): " + fields.joined(separator: " "))
        }
    }

    /// Performs every undo `manager` offers (at most 100), settling the run
    /// loop when a group is still open. How many were performed.
    @MainActor
    @discardableResult
    private func undoEverything(_ manager: UndoManager?) -> Int {
        guard let manager else { return 0 }
        var performed = 0
        while manager.canUndo, performed < 100 {
            if manager.groupingLevel > 1 {
                settle()
                if manager.groupingLevel > 1 { break }
            }
            manager.undo()
            performed += 1
        }
        return performed
    }

    @MainActor
    private func assertNothingOfTheListAnywhere(
        _ when: String, window: PlatformWindow, typedInto: PlatformTextView, pasted: SecretText,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertEqual(pasted.text, "", "\(when): the holder is empty", file: file, line: line)
        for (index, view) in textViews(in: window).enumerated() {
            let text = shown(view)
            XCTAssertFalse(
                Self.traces.contains { text.contains($0) },
                "\(when): text view \(index) in the window shows some of the list (length \((text as NSString).length))",
                file: file, line: line
            )
        }
        #if canImport(UIKit)
        XCTAssertEqual(shown(typedInto), "", "\(when): the field typed into holds nothing", file: file, line: line)
        #endif
    }

    // MARK: The test

    @MainActor
    func testAfterAWipeTheFieldIsANewOneWithNothingToUndo() throws {
        let pasted = SecretText(registry: SecretHolderRegistry())
        let editor = PastedListEditor(pasted: pasted).frame(width: 320, height: 300)

        #if canImport(UIKit)
        let host = UIHostingController(rootView: editor)
        // In the app's own scene, where there is one, so that the field
        // can be first responder as it is on a phone.
        let window: UIWindow
        if let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first {
            window = UIWindow(windowScene: scene)
        } else {
            window = UIWindow()
        }
        window.frame = CGRect(x: 0, y: 0, width: 320, height: 300)
        window.rootViewController = host
        window.makeKeyAndVisible()
        host.view.layoutIfNeeded()
        defer { window.isHidden = true }
        #else
        let host = NSHostingController(rootView: editor)
        let window = NSWindow(contentViewController: host)
        window.makeKeyAndOrderFront(nil)
        defer { window.close() }
        #endif
        settle()

        // A list is pasted, and more typed after it: the field has a
        // history.
        pasted.text = Self.list
        settle()
        let typedInto = try XCTUnwrap(textViews(in: window).first, "the editor's own text view")
        #if canImport(UIKit)
        XCTAssertTrue(typedInto is PastedListTextView, "the app's own text view, \(type(of: typedInto))")
        #endif
        XCTAssertEqual(shown(typedInto), Self.list, "what the holder has, the field shows")
        enter(Self.typed, into: typedInto, in: window)
        settle()
        XCTAssertEqual(pasted.text, Self.list + Self.typed, "what is typed is held")
        diagnose("before the wipe", window: window, typedInto: typedInto)
        let wipesBefore = pasted.wipes

        // What the import does once the core has taken the list — and what
        // a lock does.
        pasted.wipe()
        settle()
        settle()
        diagnose("after the wipe", window: window, typedInto: typedInto)

        // (a)
        XCTAssertEqual(pasted.text, "")
        XCTAssertEqual(pasted.wipes, wipesBefore + 1)
        assertNothingOfTheListAnywhere("after the wipe", window: window, typedInto: typedInto, pasted: pasted)
        #if canImport(UIKit)
        // The app's own view has forgotten everything, wherever it is.
        XCTAssertNotEqual(typedInto.undoManager?.canUndo, true, "the field typed into has nothing to undo")
        XCTAssertFalse(typedInto.isFirstResponder, "nor is it where the keyboard types")
        XCTAssertFalse(typedInto.undoManager === window.undoManager, "its history was never the window's")
        #endif

        // (b) Every undo on offer, from everywhere.
        var undone = 0
        for view in textViews(in: window) {
            undone += undoEverything(view.undoManager)
            settle()
        }
        undone += undoEverything(typedInto.undoManager)
        settle()
        undone += undoEverything(window.undoManager)
        settle()
        print("PASTEDLIST-DIAG undos performed: \(undone)")
        diagnose("after every undo", window: window, typedInto: typedInto)
        assertNothingOfTheListAnywhere("after every undo", window: window, typedInto: typedInto, pasted: pasted)

        // (c) A new field, empty, with nothing to undo — and it works: a
        // list put in the holder is shown, and what is typed is held.
        let fresh = try XCTUnwrap(
            textViews(in: window).first { $0 !== typedInto }, "there is a new field to paste into"
        )
        XCTAssertEqual(shown(fresh), "")
        #if canImport(UIKit)
        XCTAssertNotEqual(fresh.undoManager?.canUndo, true, "nothing to undo in it")
        #endif
        pasted.text = Self.list
        settle()
        XCTAssertEqual(shown(fresh), Self.list, "a list pasted now is shown")
        enter(Self.typed, into: fresh, in: window)
        settle()
        XCTAssertEqual(pasted.text, Self.list + Self.typed, "and what is typed into it is held")
        XCTAssertTrue(
            textViews(in: window).first { $0 !== typedInto } === fresh,
            "typing or pasting does not replace the field: only a wipe does"
        )

        // (d) The field that was typed into has left the window.
        XCTAssertNil(typedInto.window, "the field that was typed into is no longer in the window")

        // And the new field is wiped like the first.
        pasted.wipe()
        settle()
        settle()
        assertNothingOfTheListAnywhere("after the second wipe", window: window, typedInto: fresh, pasted: pasted)
    }
}
