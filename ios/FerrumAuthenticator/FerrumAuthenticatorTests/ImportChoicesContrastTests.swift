//
//  ImportChoicesContrastTests.swift
//  FerrumAuthenticatorTests
//
//  The small print of "Choose which to keep" — "This iPhone" and "The
//  file" over a card's two columns, and the note above the Import button —
//  was drawn in the theme's lightest text colour, which is about 3.3:1 on
//  a card in the dark appearance. The design changed (Quar version 59,
//  2026-12-12): both are the secondary text colour. Held here:
//
//  - both are that colour, and not the lightest one again
//    (`ImportChoicesPalette`);
//  - that colour reaches 4.5:1 (WCAG 2 contrast, the figure for body text)
//    against what each is drawn on — a card for the column headers, the
//    screen's background for the note — in the light and the dark
//    appearance, which are the two this app ships.
//
//  The colours are read twice. From the colour sets in the source tree
//  next to this file, which runs wherever the tests run on the machine
//  that built them (the Simulator, or natively on the Mac). And, where
//  there is UIKit, as the built app resolves them from its own asset
//  catalog for each appearance.
//
//  The column the choice in force would not keep stays the lightest text
//  colour, by the design: it is meant to recede. That is pinned too, so
//  that changing it is a decision.
//

import SwiftUI
import XCTest
@testable import FerrumAuthenticator

#if canImport(UIKit)
import UIKit
#endif

final class ImportChoicesContrastTests: XCTestCase {

    private struct RGB {
        let red: Double
        let green: Double
        let blue: Double

        /// WCAG 2 relative luminance of an sRGB colour.
        var luminance: Double {
            func linear(_ channel: Double) -> Double {
                channel <= 0.03928 ? channel / 12.92 : pow((channel + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
        }

        /// WCAG 2 contrast ratio between two colours, 1 to 21.
        func contrast(with other: RGB) -> Double {
            let lighter = max(luminance, other.luminance)
            let darker = min(luminance, other.luminance)
            return (lighter + 0.05) / (darker + 0.05)
        }
    }

    private static let bodyText = 4.5

    // MARK: Which colour each is drawn in

    func testTheColumnHeadersAndTheFooterNoteAreTheSecondaryTextColour() {
        XCTAssertEqual(ImportChoicesPalette.columnHeader, FerrumTheme.secondaryText)
        XCTAssertEqual(ImportChoicesPalette.footerNote, FerrumTheme.secondaryText)
        // Not the lightest one, which they were.
        XCTAssertNotEqual(FerrumTheme.secondaryText, FerrumTheme.labelText, "the comparison compares")
        XCTAssertNotEqual(ImportChoicesPalette.columnHeader, FerrumTheme.labelText)
        XCTAssertNotEqual(ImportChoicesPalette.footerNote, FerrumTheme.labelText)
    }

    func testTheColumnTheChoiceWouldNotKeepStaysTheLightestTextColour() {
        XCTAssertEqual(ImportChoicesPalette.dimmedValue, FerrumTheme.labelText)
    }

    func testTheContrastFigureIsTheWCAGOne() {
        let black = RGB(red: 0, green: 0, blue: 0)
        let white = RGB(red: 1, green: 1, blue: 1)
        XCTAssertEqual(black.contrast(with: white), 21, accuracy: 0.001)
        XCTAssertEqual(white.contrast(with: black), 21, accuracy: 0.001)
        XCTAssertEqual(white.contrast(with: white), 1, accuracy: 0.001)
        // #767676 on white is the well-known grey that just passes.
        let grey = RGB(red: 118.0 / 255, green: 118.0 / 255, blue: 118.0 / 255)
        XCTAssertEqual(grey.contrast(with: white), 4.54, accuracy: 0.01)
    }

    // MARK: From the colour sets in the source tree

    private enum Appearance: String, CaseIterable {
        case light
        case dark
    }

    /// A colour set of the app's asset catalog, as the source tree has it:
    /// the colour for each appearance.
    private func colourSet(_ name: String, file: StaticString = #filePath) throws -> [Appearance: RGB] {
        #if targetEnvironment(simulator) || os(macOS)
        let url = URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("FerrumAuthenticator/Assets.xcassets/\(name).colorset/Contents.json")
        guard FileManager.default.isReadableFile(atPath: url.path) else {
            throw XCTSkip("the source tree is not readable from here (\(url.path))")
        }
        let json = try JSONSerialization.jsonObject(with: Data(contentsOf: url))
        let variants = try XCTUnwrap((json as? [String: Any])?["colors"] as? [[String: Any]], name)
        var colours: [Appearance: RGB] = [:]
        for variant in variants {
            let appearances = variant["appearances"] as? [[String: Any]] ?? []
            let appearance: Appearance
            if appearances.isEmpty {
                // "Any Appearance": what the light appearance gets.
                appearance = .light
            } else {
                // A variant this test does not know — high contrast, say —
                // is a theme the app ships that nothing here has measured.
                XCTAssertEqual(appearances.count, 1, "\(name): a variant with more than one appearance")
                XCTAssertEqual(appearances.first?["appearance"] as? String, "luminosity", name)
                XCTAssertEqual(appearances.first?["value"] as? String, "dark", name)
                appearance = .dark
            }
            let colour = try XCTUnwrap(variant["color"] as? [String: Any], name)
            XCTAssertEqual(colour["color-space"] as? String, "srgb", name)
            let components = try XCTUnwrap(colour["components"] as? [String: String], name)
            func channel(_ key: String) throws -> Double {
                let value = try XCTUnwrap(Double(try XCTUnwrap(components[key], "\(name) \(key)")), "\(name) \(key)")
                XCTAssertTrue((0...1).contains(value), "\(name) \(key): written as a fraction")
                return value
            }
            XCTAssertEqual(try channel("alpha"), 1, "\(name): opaque")
            XCTAssertNil(colours[appearance], "\(name): two colours for one appearance")
            colours[appearance] = RGB(red: try channel("red"), green: try channel("green"), blue: try channel("blue"))
        }
        XCTAssertEqual(Set(colours.keys), Set(Appearance.allCases), "\(name): one colour for each appearance")
        return colours
        #else
        throw XCTSkip("needs the source tree; run on the Simulator")
        #endif
    }

    func testTheSecondaryTextColourReachesBodyTextContrastOnACardAndOnTheBackground() throws {
        let text = try colourSet("ThemeSecondaryText")
        let card = try colourSet("ThemeCard")
        let background = try colourSet("ThemeBackground")
        for appearance in Appearance.allCases {
            let colour = try XCTUnwrap(text[appearance])
            // The column headers are on a card.
            let onCard = colour.contrast(with: try XCTUnwrap(card[appearance]))
            XCTAssertGreaterThanOrEqual(onCard, Self.bodyText, "column headers, \(appearance.rawValue): \(onCard)")
            // The footer note is on the screen's background.
            let onBackground = colour.contrast(with: try XCTUnwrap(background[appearance]))
            XCTAssertGreaterThanOrEqual(
                onBackground, Self.bodyText, "footer note, \(appearance.rawValue): \(onBackground)"
            )
        }
    }

    func testTheColourTheyWereDrawnInFallsShortInTheDarkAppearance() throws {
        // The measuring measures — and this is why they were changed: the
        // lightest text colour is about 3.3:1 on a dark card.
        let label = try XCTUnwrap(try colourSet("ThemeLabelText")[.dark])
        let card = try XCTUnwrap(try colourSet("ThemeCard")[.dark])
        let background = try XCTUnwrap(try colourSet("ThemeBackground")[.dark])
        XCTAssertEqual(label.contrast(with: card), 3.3, accuracy: 0.1)
        XCTAssertLessThan(label.contrast(with: card), Self.bodyText)
        XCTAssertLessThan(label.contrast(with: background), Self.bodyText)
    }

    // MARK: As the built app resolves them

    #if canImport(UIKit)
    /// A colour of the app's asset catalog as UIKit resolves it for an
    /// appearance and a contrast setting.
    @MainActor
    private func resolved(
        _ name: String, _ style: UIUserInterfaceStyle, _ contrast: UIAccessibilityContrast
    ) throws -> RGB {
        let colour = try XCTUnwrap(
            UIColor(named: name, in: Bundle(for: VaultKeyStore.self), compatibleWith: nil),
            "\(name) is not in the app's asset catalog"
        )
        let traits = UITraitCollection { traits in
            traits.userInterfaceStyle = style
            traits.accessibilityContrast = contrast
        }
        var red: CGFloat = 0
        var green: CGFloat = 0
        var blue: CGFloat = 0
        var alpha: CGFloat = 0
        XCTAssertTrue(
            colour.resolvedColor(with: traits).getRed(&red, green: &green, blue: &blue, alpha: &alpha), name
        )
        XCTAssertEqual(alpha, 1, accuracy: 0.001, "\(name): opaque")
        return RGB(red: Double(red), green: Double(green), blue: Double(blue))
    }

    @MainActor
    func testAsTheAppResolvesThemTheSecondaryTextColourReachesBodyTextContrastInEveryAppearance() throws {
        let styles: [(String, UIUserInterfaceStyle)] = [("light", .light), ("dark", .dark)]
        let contrasts: [(String, UIAccessibilityContrast)] = [("normal", .normal), ("increased contrast", .high)]
        for (styleName, style) in styles {
            for (contrastName, contrast) in contrasts {
                let text = try resolved("ThemeSecondaryText", style, contrast)
                let onCard = text.contrast(with: try resolved("ThemeCard", style, contrast))
                let onBackground = text.contrast(with: try resolved("ThemeBackground", style, contrast))
                XCTAssertGreaterThanOrEqual(
                    onCard, Self.bodyText, "column headers, \(styleName), \(contrastName): \(onCard)"
                )
                XCTAssertGreaterThanOrEqual(
                    onBackground, Self.bodyText, "footer note, \(styleName), \(contrastName): \(onBackground)"
                )
            }
        }
        // The two appearances are two colours: the resolving resolves.
        let light = try resolved("ThemeSecondaryText", .light, .normal)
        let dark = try resolved("ThemeSecondaryText", .dark, .normal)
        XCTAssertGreaterThan(dark.luminance, light.luminance + 0.1)
    }
    #endif
}
