//
//  PassphraseStrengthDisplay.swift
//  FerrumAuthenticator
//
//  Sprint S5, FR-EX-1's "strength shown" requirement: maps the core's
//  `FfiPassphraseStrength` (a UI hint, explicitly "not a security control"
//  per its own doc comment) to what `s8`'s four-segment strength meter and
//  caption actually need — how many of the four bars are filled, and the
//  caption text/color. Kept as a pure function of the enum (plus the raw
//  passphrase, for the "N characters" count in the caption) so it's
//  testable without a live view.
//

import SwiftUI

struct PassphraseStrengthDisplay: Equatable {
    /// Which `FerrumTheme` semantic color the caption uses. A token, not a
    /// raw hex: light-mode support (see `FerrumTheme.swift`'s own header
    /// note) made a fixed `UInt32` wrong here, since the old
    /// `captionColorHex` baked in only the dark-mode hex and bypassed the
    /// adaptive `Theme*.colorset` assets entirely — this struct is a pure,
    /// testable model, so it holds the *semantic* choice and leaves
    /// resolving it to a real, mode-aware `Color` to `captionColor` below.
    enum Tone: Equatable {
        case secondary
        case warning
        case accent
    }

    let filledSegments: Int
    let totalSegments: Int
    let caption: String
    let captionTone: Tone

    static func display(for strength: FfiPassphraseStrength, passphraseLength: Int) -> PassphraseStrengthDisplay {
        let characterWord = passphraseLength == 1 ? "character" : "characters"
        switch strength {
        case .tooShort:
            return PassphraseStrengthDisplay(
                filledSegments: 0, totalSegments: 4,
                caption: "Too short, \(passphraseLength) \(characterWord)",
                captionTone: .secondary
            )
        case .weak:
            return PassphraseStrengthDisplay(
                filledSegments: 1, totalSegments: 4,
                caption: "Weak, \(passphraseLength) \(characterWord)",
                captionTone: .warning
            )
        case .fair:
            return PassphraseStrengthDisplay(
                filledSegments: 2, totalSegments: 4,
                caption: "Fair, \(passphraseLength) \(characterWord)",
                captionTone: .warning
            )
        case .good:
            return PassphraseStrengthDisplay(
                filledSegments: 3, totalSegments: 4,
                caption: "Good, \(passphraseLength) \(characterWord)",
                captionTone: .accent
            )
        case .strong:
            return PassphraseStrengthDisplay(
                filledSegments: 4, totalSegments: 4,
                caption: "Strong, \(passphraseLength) \(characterWord)",
                captionTone: .accent
            )
        }
    }

    var captionColor: Color {
        switch captionTone {
        case .secondary: return FerrumTheme.secondaryText
        case .warning: return FerrumTheme.warningText
        case .accent: return FerrumTheme.accent
        }
    }
}
