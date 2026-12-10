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
    let filledSegments: Int
    let totalSegments: Int
    let caption: String
    let captionColorHex: UInt32

    static func display(for strength: FfiPassphraseStrength, passphraseLength: Int) -> PassphraseStrengthDisplay {
        let characterWord = passphraseLength == 1 ? "character" : "characters"
        switch strength {
        case .tooShort:
            return PassphraseStrengthDisplay(
                filledSegments: 0, totalSegments: 4,
                caption: "Too short, \(passphraseLength) \(characterWord)",
                captionColorHex: 0x93A0B0 // secondaryText
            )
        case .weak:
            return PassphraseStrengthDisplay(
                filledSegments: 1, totalSegments: 4,
                caption: "Weak, \(passphraseLength) \(characterWord)",
                captionColorHex: 0xFFD98A // warningText
            )
        case .fair:
            return PassphraseStrengthDisplay(
                filledSegments: 2, totalSegments: 4,
                caption: "Fair, \(passphraseLength) \(characterWord)",
                captionColorHex: 0xFFD98A // warningText
            )
        case .good:
            return PassphraseStrengthDisplay(
                filledSegments: 3, totalSegments: 4,
                caption: "Good, \(passphraseLength) \(characterWord)",
                captionColorHex: 0x6CF56A // accent
            )
        case .strong:
            return PassphraseStrengthDisplay(
                filledSegments: 4, totalSegments: 4,
                caption: "Strong, \(passphraseLength) \(characterWord)",
                captionColorHex: 0x6CF56A // accent
            )
        }
    }

    var captionColor: Color { Color(hex: captionColorHex) }
}
