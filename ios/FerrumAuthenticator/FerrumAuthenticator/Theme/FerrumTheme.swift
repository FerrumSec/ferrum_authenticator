//
//  FerrumTheme.swift
//  FerrumAuthenticator
//
//  Sprint S3: colors for the four screens this sprint builds (Onboarding,
//  Add account, Confirm entry, Code list), sourced from the Quar design
//  file's reference render (`docs/Ferrum Authenticator app screens.png`,
//  the same image the PRD's UX section points to) rather than invented.
//
//  IMPORTANT PROVENANCE NOTE: this agent session had no live connection to
//  the Quar Animator MCP tool the `quar-design-source` skill describes
//  (`get_scene_context`, etc.) — it was not exposed in this session's tool
//  set despite the task assuming it would be. Rather than invent colors
//  freehand, every value below was sampled directly from pixel data in the
//  reference PNG (via a small throwaway CoreGraphics/ImageIO script reading
//  real pixels at the relevant screen regions), which is the next-best
//  source of truth available this session. `#6cf56a` (accent) and
//  `#04130a` (the dark glyph color used on top of accent-green fills, per
//  `assets/README.md`'s note on `add-plus.svg`) match the already-exported
//  SVG assets exactly, which cross-checks the sampling approach. Anyone
//  with live Quar access should re-verify these against the real scene
//  graph and correct this file if anything drifts — flagging this
//  explicitly per `quar-design-source`'s own instruction to say so rather
//  than silently guess.
//

import SwiftUI

extension Color {
    init(hex: UInt32, opacity: Double = 1) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255,
            opacity: opacity
        )
    }
}

enum FerrumTheme {
    /// Full-screen background. Sampled from the screen background behind
    /// the search field / code rows / footer text on the Code list panel.
    static let background = Color(hex: 0x06090D)

    /// Card/row background, one step lighter than `background` — used for
    /// the code list's entry rows and any other raised surface.
    static let card = Color(hex: 0x0E131A)

    /// The app's one accent color, matching every exported icon in
    /// `assets/icons/*.svg`.
    static let accent = Color(hex: 0x6CF56A)

    /// The dark color used for glyphs/text drawn on top of an accent-green
    /// fill (e.g. the Code list's Add button plus glyph, per
    /// `assets/README.md`; the Confirm/Save button's label here, sampled
    /// from the same button fill in the reference image).
    static let onAccent = Color(hex: 0x04130A)

    /// Headline/title text — slightly off-white, not pure white.
    static let titleText = Color(hex: 0xE9EEF4)

    /// Secondary/body text.
    static let secondaryText = Color(hex: 0x93A0B0)

    /// The "Network permission: none" success pill's background (Onboarding).
    static let successBackground = Color(hex: 0x0B2212)

    /// The backup-reminder banner's background/text (Code list) — also
    /// reused for any other "pay attention, not an error" callout.
    static let warningBackground = Color(hex: 0x2A2110)
    static let warningText = Color(hex: 0xFFD98A)

    /// Destructive actions (not sampled from a destructive control in the
    /// reference image — none of this sprint's four screens has one; this
    /// is iOS's own standard system red, used nowhere yet but kept here so
    /// a later sprint's delete/cancel-destructive styling has one place to
    /// match rather than each screen picking its own red).
    static let destructive = Color.red
}
