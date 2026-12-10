//
//  FerrumTheme.swift
//  FerrumAuthenticator
//
//  Sprint S3: colors for the four screens this sprint builds (Onboarding,
//  Add account, Confirm entry, Code list), sourced from the Quar design
//  file's reference render (`docs/Ferrum Authenticator app screens.png`,
//  the same image the PRD's UX section points to) rather than invented.
//
//  IMPORTANT PROVENANCE NOTE (S3): that sprint's agent session had no live
//  connection to the Quar Animator MCP tool the `quar-design-source` skill
//  describes (`get_scene_context`, etc.) — it was not exposed in that
//  session's tool set despite the task assuming it would be. Every value
//  below was instead sampled from pixel data in the reference PNG.
//
//  S4 UPDATE: re-verified every constant below against the live scene
//  graph (`get_scene_context` on `s1`/`s3`/`s4`/`s5`) — all of S3's sampled
//  hex values turned out to match exactly. What *didn't* match was which
//  color certain elements used (see `CodeRowView`/`OnboardingView`/
//  `ConfirmEntryView`/`AddAccountView`'s own S4 notes); the four constants
//  below `destructive` were added this sprint for those fixes, each cited
//  to the specific node it was sampled from.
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

    /// The 1px hairline border/divider every card and row uses across
    /// `s3`–`s5`, `s9` (e.g. `s3_row2`'s "Rectangle ... stroke #1f2833 1px",
    /// identical on every other row/card/section border sampled this
    /// sprint). Added S4 so every screen shares one source instead of each
    /// re-typing the same hex literal.
    static let cardStroke = Color(hex: 0x1F2833)

    /// The "Network permission: none" chip's border on Onboarding
    /// (`s1_chip`'s "Rectangle ... stroke #1c5a2a 1px") — `successBackground`
    /// above is that same chip's fill; S3 had the fill but not this border.
    static let successBorder = Color(hex: 0x1C5A2A)

    /// The Add-account viewfinder card's own background (`s4_view`'s
    /// "Rectangle 342x342 ... fill #0a0e13"), one shade darker than the
    /// ordinary `card` color — distinct enough in the live scene graph to
    /// not just reuse `card` here.
    static let viewfinderBackground = Color(hex: 0x0A0E13)

    /// Sprint S5: the small-caps field labels on `s8` ("PASSPHRASE",
    /// "REPEAT PASSPHRASE") and the trailing chevrons / "Imported entries
    /// are checked for duplicates." footer on `s7` all sample as this one
    /// darker gray, distinct from `secondaryText` (`#93a0b0`) — every one
    /// of those nodes reads `#5c6877` in the live scene graph.
    static let labelText = Color(hex: 0x5C6877)

    /// `s8_warn`'s border ("Rectangle ... stroke #5a4515 1px") — the
    /// passphrase-can't-be-recovered warning card's own border, distinct
    /// from `cardStroke`; `warningBackground`/`warningText` above are that
    /// same card's fill and text color.
    static let warningBorder = Color(hex: 0x5A4515)
}
