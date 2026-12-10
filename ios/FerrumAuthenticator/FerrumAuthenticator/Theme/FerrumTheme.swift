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
//  LIGHT-MODE UPDATE: every constant below now resolves through an Asset
//  Catalog Color Set (`Assets.xcassets/Theme*.colorset`, each with an "Any
//  Appearance"/"Dark Appearance" pair) instead of a single fixed hex. This
//  is a deliberate, one-time, user-approved exception to this file's own
//  "every value is sourced from the Quar design file" rule above: Quar's
//  `pg_app` page has no light-mode design at all (every one of `s1`–`s9`
//  uses the identical `#06090d` dark background — confirmed directly
//  against the live scene graph, not assumed), so there is no artboard to
//  read values from for the light variants. The light-mode hex value for
//  each constant below was designed by hand to preserve the *relationship*
//  the dark value has to the others (which surface is darkest/lightest,
//  which text is most/least muted) rather than a flat per-channel invert,
//  and to clear WCAG AA contrast (4.5:1 body text / 3:1 large or bold text)
//  against every background it's actually drawn on in this codebase — see
//  each constant's own comment for the specific reasoning and the ratio
//  computed for it. The dark-mode hex value documented above each constant
//  is unchanged and still the one true Quar-sourced value; it now lives in
//  that Color Set's "Dark Appearance" slot.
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
    /// Dark (Quar-sourced): `#06090D`.
    ///
    /// Light (hand-designed, no Quar source — see file header): `#F4F6F8`,
    /// a soft, barely-off-white cool gray. `background` is the *extreme*
    /// of the surface hierarchy in dark mode (the darkest thing on screen);
    /// light mode inverts that extreme literally — `background` is now the
    /// *lightest* surface — while keeping the same small amount of color
    /// cast away from the true neutral (dark mode is a hair of blue away
    /// from pure black; light mode is a hair of cool gray away from pure
    /// white) so the page reads as "this app's background," not generic
    /// white. Contrast against `titleText`: 17.6:1; against `secondaryText`:
    /// 7.0:1 — both far past the 4.5:1 AA floor.
    static let background = Color("ThemeBackground")

    /// Card/row background, one step lighter than `background` — used for
    /// the code list's entry rows and any other raised surface. Dark
    /// (Quar-sourced): `#0E131A`.
    ///
    /// Light: `#FFFFFF`, pure white. I kept the *sign* of this relationship
    /// (card reads brighter/more-elevated than the page) rather than
    /// mechanically mirroring every surface's rank — a white card on a
    /// pale-gray page is the standard iOS grouped-content idiom (the same
    /// relationship `UIColor.systemBackground` cards have over
    /// `secondarySystemBackground` pages), and it's the cue dark mode
    /// already taught the user ("cards pop forward by being lighter").
    /// White is also simply the ceiling — there's no lighter option to
    /// preserve a bigger step even if I wanted one.
    static let card = Color("ThemeCard")

    /// The app's one accent color, matching every exported icon in
    /// `assets/icons/*.svg`. Dark (Quar-sourced): `#6CF56A`, a bright mint.
    ///
    /// Light: `#1F7A32`, a deeper, more saturated forest green (same ~120°
    /// hue family, shifted from ~69% lightness/87% saturation down to ~30%
    /// lightness/~60% saturation). This only changes the color *this app*
    /// draws with — every exported icon SVG (`assets/icons/*.svg`) keeps
    /// its own fixed artwork; the ones referenced here as template images
    /// (`ViewfinderCorners`, etc.) are tinted at draw time via
    /// `.foregroundStyle(FerrumTheme.accent)`, so they automatically pick
    /// up this shift too — nothing about the asset itself changes. The
    /// bright mint is correct for dark backgrounds, where it needs very
    /// little saturation to pop; the same hex directly on a light
    /// background reads as washed-out and fails contrast for text/stroke
    /// use (computed ~2.3:1 against `#F4F6F8` — well under AA). The deeper
    /// green computed at ~5.0:1 against `background` and ~5.4:1 against
    /// `card`, both past the 4.5:1 floor, while still being unmistakably
    /// "the same green."
    static let accent = Color("ThemeAccent")

    /// The dark color used for glyphs/text drawn on top of an accent-green
    /// fill (e.g. the Code list's Add button plus glyph, per
    /// `assets/README.md`; the Confirm/Save button's label here, sampled
    /// from the same button fill in the reference image). Dark
    /// (Quar-sourced): `#04130A`, near-black — correct because the dark-mode
    /// accent fill (`#6CF56A`) is bright.
    ///
    /// Light: `#F3FFF6`, a near-white with the faintest mint cast. This is
    /// a deliberate *flip*, not an oversight: light mode's `accent` fill is
    /// the deep, fairly dark `#1F7A32` (see above), so the readable glyph
    /// color on top of it has to be light, not dark — `onAccent`'s *role*
    /// ("whatever reads on an accent fill") stays constant across modes;
    /// its value necessarily inverts because `accent` itself inverted in
    /// lightness. Computed ~5.3:1 against the light `accent` fill.
    static let onAccent = Color("ThemeOnAccent")

    /// Headline/title text — slightly off-white, not pure white. Dark
    /// (Quar-sourced): `#E9EEF4`.
    ///
    /// Light: `#0B1016`, a near-black with the same faint cool cast
    /// mirrored the other direction — the strongest-contrast text color
    /// against `background` in both modes, which is the one relationship
    /// this constant has to preserve. Computed ~17.6:1 against `background`,
    /// ~19.1:1 against `card`.
    static let titleText = Color("ThemeTitleText")

    /// Secondary/body text. Dark (Quar-sourced): `#93A0B0`.
    ///
    /// Light: `#4A5560`, a mid-tone cool gray. Picked to sit clearly between
    /// `titleText`'s near-black and `labelText`'s lighter, more-muted gray
    /// (see that constant's note on why the gap between the two needed to
    /// be widened, not just mirrored, to stay legible at AA), while keeping
    /// `secondaryText` itself comfortably past the 4.5:1 floor. Computed
    /// ~7.0:1 against `background`, ~7.6:1 against `card`.
    static let secondaryText = Color("ThemeSecondaryText")

    /// The "Network permission: none" success pill's background
    /// (Onboarding). Dark (Quar-sourced): `#0B2212`, a near-black green.
    /// The pill's *text* is drawn in `accent`, not a dedicated color — see
    /// `OnboardingView` — so this fill has to stay dark enough for the
    /// bright dark-mode `accent` to read on it.
    ///
    /// Light: `#E1F5E3`, a pale pistachio tint — inverted the same way
    /// `background` was, so the light-mode `accent` (now a deep, dark
    /// green) reads on top of it instead. Computed ~4.8:1 for `accent`-on-
    /// `successBackground` in light mode, clearing the 4.5:1 floor for this
    /// footnote-weight label (the narrowest margin of any text pairing
    /// below the warning colors — flagging this as the one I'd re-check on
    /// a real device screenshot rather than trust the math alone).
    static let successBackground = Color("ThemeSuccessBackground")

    /// The backup-reminder banner's background/text (Code list) — also
    /// reused for any other "pay attention, not an error" callout. Dark
    /// (Quar-sourced): background `#2A2110`, text `#FFD98A`.
    ///
    /// Light: background `#FDF3DD` (a pale cream), text `#70480E` (a deep
    /// amber-brown) — both inverted from their dark-mode roles so the dark
    /// text reads on the now-light fill. This is the pairing I computed
    /// most carefully since the task flagged it as highest-risk: `#70480E`
    /// on `#FDF3DD` computes to ~7.3:1, well past the 4.5:1 AA floor for
    /// body/footnote text (and close to the 7:1 AAA floor), so there's
    /// real margin here even accounting for small rendering differences.
    static let warningBackground = Color("ThemeWarningBackground")
    static let warningText = Color("ThemeWarningText")

    /// Destructive actions (not sampled from a destructive control in the
    /// reference image — none of this sprint's four screens has one; this
    /// is iOS's own standard system red, used nowhere yet but kept here so
    /// a later sprint's delete/cancel-destructive styling has one place to
    /// match rather than each screen picking its own red).
    ///
    /// Left as `Color.red` deliberately, not a new Color Set: SwiftUI's
    /// `.red` is already one of the handful of "dynamic" system colors that
    /// resolves differently per `ColorScheme` on its own (its light value
    /// is close to `#FF3B30`, its dark value close to `#FF453A`), so it
    /// needed verifying, not replacing. Its only call site
    /// (`EntryDetailView`'s "Delete account" button) is semibold ~17pt
    /// text, which clears the WCAG "large/bold text" definition (≥14pt
    /// bold); against the new light `background` it computes to ~3.3:1,
    /// which clears that pairing's 3:1 floor but would *not* clear the
    /// stricter 4.5:1 normal-text floor — flagging this honestly since
    /// it's the one color here I'm not fully confident in: if this red is
    /// ever reused for smaller/regular-weight text, it should get its own
    /// Color Set with a darker light-mode value rather than relying on the
    /// system default's margin.
    static let destructive = Color.red

    /// The 1px hairline border/divider every card and row uses across
    /// `s3`–`s5`, `s9` (e.g. `s3_row2`'s "Rectangle ... stroke #1f2833 1px",
    /// identical on every other row/card/section border sampled this
    /// sprint). Added S4 so every screen shares one source instead of each
    /// re-typing the same hex literal. Dark (Quar-sourced): `#1F2833`.
    ///
    /// Light: `#D4D9DE`, a soft mid-gray hairline — visible against both
    /// the `#F4F6F8` background and the white `card` without reading as a
    /// heavy rule, in the same family as iOS's own system separator color.
    static let cardStroke = Color("ThemeCardStroke")

    /// The "Network permission: none" chip's border on Onboarding
    /// (`s1_chip`'s "Rectangle ... stroke #1c5a2a 1px") — `successBackground`
    /// above is that same chip's fill; S3 had the fill but not this border.
    /// Dark (Quar-sourced): `#1C5A2A`.
    ///
    /// Light: `#7BC08C`, a medium, slightly muted green that frames the
    /// pale `successBackground` fill the same way the dark-mode border
    /// frames its near-black fill — a decorative 1px stroke, not text, so
    /// I didn't hold it to a WCAG text ratio, just checked by eye against
    /// both the fill and `background` that it stays visible.
    static let successBorder = Color("ThemeSuccessBorder")

    /// The Add-account viewfinder card's own background (`s4_view`'s
    /// "Rectangle 342x342 ... fill #0a0e13"), one shade darker than the
    /// ordinary `card` color — distinct enough in the live scene graph to
    /// not just reuse `card` here. Dark (Quar-sourced): `#0A0E13`.
    ///
    /// Light: `#E6E9ED`, one shade darker than `card`'s white — this fill
    /// is only actually visible while the camera is starting up / denied /
    /// needs an explanation (`AddAccountView`'s `scannerCard`); once
    /// authorized, the live camera preview covers it entirely, so unlike
    /// `card` there's no strong reason to mirror it all the way to white —
    /// keeping it a distinct, slightly recessed gray (rather than the
    /// brightest surface in the hierarchy) reads as "this is a placeholder
    /// panel," which is the same job it does in dark mode.
    static let viewfinderBackground = Color("ThemeViewfinderBackground")

    /// Sprint S5: the small-caps field labels on `s8` ("PASSPHRASE",
    /// "REPEAT PASSPHRASE") and the trailing chevrons / "Imported entries
    /// are checked for duplicates." footer on `s7` all sample as this one
    /// darker gray, distinct from `secondaryText` (`#93a0b0`) — every one
    /// of those nodes reads `#5c6877` in the live scene graph. Dark
    /// (Quar-sourced): `#5C6877`.
    ///
    /// Light: `#64707B`, a gray lighter than `secondaryText`'s `#4A5560` —
    /// i.e. closer to `background`, which is what "more muted" means once
    /// the background itself is light rather than dark. This is the
    /// tightest margin I designed in deliberately rather than by accident:
    /// it computes to ~4.68:1 against `background` and ~5.06:1 against
    /// `card`, just over the 4.5:1 AA floor on both. I'd call this the
    /// second-most-worth-double-checking value after `successBackground`'s
    /// pairing, precisely because "more muted than secondaryText" and
    /// "still passes AA" pull in opposite directions and I chose the
    /// narrowest gap that still passes rather than a larger safety margin.
    static let labelText = Color("ThemeLabelText")

    /// `s8_warn`'s border ("Rectangle ... stroke #5a4515 1px") — the
    /// passphrase-can't-be-recovered warning card's own border, distinct
    /// from `cardStroke`; `warningBackground`/`warningText` above are that
    /// same card's fill and text color. Dark (Quar-sourced): `#5A4515`.
    ///
    /// Light: `#D9A441`, a medium amber — decorative border, not text;
    /// checked by eye against the pale `warningBackground` fill rather than
    /// computed to a text ratio.
    static let warningBorder = Color("ThemeWarningBorder")

    /// LIGHT-MODE UPDATE, two additions: while sweeping the codebase for
    /// hardcoded-dark literals outside this file (see file header), two
    /// hex values turned up repeated verbatim at several call sites instead
    /// of going through a shared constant here — exactly the duplication
    /// `cardStroke`'s own S4 comment above was added to avoid — and both
    /// would have reproduced the dark-on-dark/dark-on-light bug this whole
    /// pass exists to fix if left as fixed hex. Promoted to real adaptive
    /// tokens instead of patching each call site with its own one-off
    /// Color Set.

    /// The unfilled track behind an accent-colored progress indicator
    /// (`EntryDetailView`'s TOTP time-left bar, `CodeRowView`'s
    /// `CountdownRing`) — both previously hardcoded `Color(hex: 0x1D2A21)`
    /// inline. Dark (Quar-sourced, `s3`'s row's own time-left ring track):
    /// `#1D2A21`.
    ///
    /// Light: `#DCE8E0`, a pale sage — a muted, desaturated tint of the
    /// same green family as `accent`'s fill, so the bright/dark accent arc
    /// still reads as "progress" against a visibly distinct but unobtrusive
    /// track, the same relationship the dark value has against the near-
    /// black page. Decorative (not text), checked by eye.
    static let trackBackground = Color("ThemeTrackBackground")

    /// The small rounded-square icon badge behind a glyph on Add-account's
    /// and Import's source rows (`AddAccountView.AddAccountRow`,
    /// `ImportView.ImportSourceRow`, `ThirdPartyImportView`'s equivalent
    /// row) — all three previously hardcoded `Color(hex: 0x141B24)` inline,
    /// cited to `s4_manual`/`s4_import`'s own icon container. Dark
    /// (Quar-sourced): `#141B24`.
    ///
    /// Light: `#EDF0F3`, a very light cool gray — one step down from the
    /// white `card` these rows sit on, distinct from `viewfinderBackground`
    /// and `cardStroke`'s own light values so it doesn't collide with
    /// either. This one mattered more than it looks: the glyph drawn inside
    /// it is tinted with `accent`, and in light mode `accent` is a *dark*
    /// green (see that constant's note) — if this badge had stayed at its
    /// dark-mode hex, the result would have been a dark-green icon on a
    /// near-black square, i.e. the exact dark-on-dark illegibility this
    /// whole pass exists to fix, just localized to a 36×36 badge instead of
    /// the full screen.
    static let iconBadgeBackground = Color("ThemeIconBadgeBackground")
}
