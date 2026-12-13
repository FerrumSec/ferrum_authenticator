package com.ferrumsec.authenticator.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/**
 * Design-fidelity pass (post-S7): every screen under `ui/` painted straight from the singleton
 * [FerrumColors] object below, which used to hold one fixed, always-dark set of hex values — so
 * flipping Settings -> Appearance -> Light had no visible effect anywhere except the handful of
 * roles [FerrumTheme] already fed into `MaterialTheme.colorScheme` (and native Material components
 * read *that*, not [FerrumColors]). Rather than rewrite every `FerrumColors.X` call site across 18+
 * files to `MaterialTheme.colorScheme.*` (Material3's role vocabulary doesn't have slots for
 * several of this app's custom roles — the amber backup-banner family, the viewfinder card, the
 * success-tinted copy button — without inventing a parallel "extended colors" object anyway), this
 * keeps [FerrumColors] as the one name every screen already imports and makes *it* theme-aware
 * instead: each property now reads [LocalFerrumColors], a CompositionLocal [FerrumTheme] provides
 * based on the resolved light/dark mode, through a `@Composable get()`. Every existing call site
 * (`FerrumColors.TextPrimary`, etc.) already only runs inside a `@Composable` function body, so
 * this is a load-bearing but call-site-invisible change: no screen file needed to change its color
 * references for the Appearance setting to start actually working on it.
 *
 * Light-mode values below are ported, 1:1 where a role exists, from
 * `ios/FerrumAuthenticator/FerrumAuthenticator/Theme/FerrumTheme.swift` — that file's own header
 * explains why light-mode values are hand-designed rather than Quar-sourced (the design file has
 * no light-mode artboards at all) and documents the contrast ratio computed for each one; this
 * file doesn't recompute that reasoning, it just carries the same decided values over so both
 * shells' light themes actually match rather than each shell inventing its own. A few of this
 * file's roles have no iOS counterpart (iOS never split them out); those are called out below.
 */
data class FerrumColorsPalette(
    val background: Color,
    val surface: Color,
    val surfaceVariant: Color,
    val border: Color,
    val accent: Color,
    val accentOnDark: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textTertiary: Color,
    val warning: Color,
    val warningSurface: Color,
    val danger: Color,
    val amberDot: Color,
    val amberText: Color,
    val amberSurface: Color,
    val amberBorder: Color,
    val viewfinderBackground: Color,
    val successBackground: Color,
    val successBorder: Color,
    val trackBackground: Color,
    val choiceTrack: Color,
)

/** Dark palette — unchanged from before this pass; every value Quar-sourced (see each field's old home in this file's history). */
val DarkFerrumColors = FerrumColorsPalette(
    background = Color(0xFF06090D),
    surface = Color(0xFF0E131A),
    surfaceVariant = Color(0xFF1C2420),
    border = Color(0xFF1F2833),
    accent = Color(0xFF6CF56A),
    accentOnDark = Color(0xFF04130A),
    textPrimary = Color(0xFFE9EEF4),
    textSecondary = Color(0xFF93A0B0),
    textTertiary = Color(0xFF5C6877),
    warning = Color(0xFFE0A530),
    warningSurface = Color(0xFF2E2612),
    danger = Color(0xFFE05A4D),
    amberDot = Color(0xFFFFC247),
    amberText = Color(0xFFFFD98A),
    amberSurface = Color(0xFF2A2110),
    amberBorder = Color(0xFF5A4515),
    // `s4_view`'s own fill ("Rectangle 342x342 ... fill #0a0e13"), one shade darker than `surface`
    // — matches FerrumTheme.swift's `viewfinderBackground` dark value exactly.
    viewfinderBackground = Color(0xFF0A0E13),
    // Entry detail's Copy-code button fill/border — matches FerrumTheme.swift's
    // `successBackground`/`successBorder` dark values exactly (both are literally the same role:
    // "accent-green text/glyph on a near-black green tint").
    successBackground = Color(0xFF0B2212),
    successBorder = Color(0xFF1C5A2A),
    // The unfilled track behind Entry detail's time-left bar — the literal that used to sit
    // inline in EntryDetailScreen. Matches FerrumTheme.swift's `trackBackground` dark value.
    trackBackground = Color(0xFF1D2A21),
    // The track behind a three-way choice — `s10_c1_track` on the "10 Import choices" artboard
    // ("Rectangle 294x40 ... fill #141b24"), one step lighter than the card it sits on.
    choiceTrack = Color(0xFF141B24),
)

/**
 * Light palette. Ported from `FerrumTheme.swift`'s light Color Set values where a 1:1 role exists;
 * three fields have no iOS counterpart and are called out individually below rather than silently
 * invented to match the dark set's relationships (same approach `FerrumTheme.swift` itself
 * documents for every one of its own light values).
 */
val LightFerrumColors = FerrumColorsPalette(
    background = Color(0xFFF4F6F8),
    surface = Color(0xFFFFFFFF),
    // No iOS equivalent (iOS never needed a distinct "highlighted row / icon badge / avatar
    // fallback" role — see FerrumApp's own survey of every call site). Reused the value
    // `iconBadgeBackground` was given on iOS (`#EDF0F3`) since that's this role's dominant use on
    // Android too (ImportScreen's/ImportOtherAppsScreen's 36dp icon badges already paint from this
    // same [surfaceVariant] field), rather than inventing a fourth light gray.
    surfaceVariant = Color(0xFFEDF0F3),
    border = Color(0xFFD4D9DE),
    accent = Color(0xFF1F7A32),
    accentOnDark = Color(0xFFF3FFF6),
    textPrimary = Color(0xFF0B1016),
    textSecondary = Color(0xFF4A5560),
    textTertiary = Color(0xFF64707B),
    // Same role as iOS's `warningText` (inline validation-error text — confirmed against every
    // iOS call site: ManualEntryView/OnboardingView's inline field errors use `warningText`
    // exactly where Android's [warning] is used here), even though the two shells' *dark* hex
    // happen to differ slightly (`#E0A530` vs `#FFD98A`) from having been picked independently
    // pre-light-mode.
    warning = Color(0xFF70480E),
    // Same role as iOS's `warningBackground`.
    warningSurface = Color(0xFFFDF3DD),
    // No iOS equivalent (iOS leaves this one as the system dynamic red and flags its own light-mode
    // contrast margin as the one color it isn't fully confident in — see `FerrumTheme.swift`'s
    // `destructive` comment). Picked Material3's own standard light-error red rather than iOS's
    // system red (which isn't expressible as a fixed hex on Android anyway), since this role
    // (Delete button, inline error text) needs the same >=4.5:1 floor against the new light
    // `background`/`surface` that every other text color here was held to.
    danger = Color(0xFFB3261E),
    // Dark `amberText`/`amberSurface`/`amberBorder` below are each *exact* matches for iOS's
    // `warningText`/`warningBackground`/`warningBorder` dark values, so their light counterparts
    // are ported 1:1 too.
    amberText = Color(0xFF70480E),
    amberSurface = Color(0xFFFDF3DD),
    amberBorder = Color(0xFFD9A441),
    // `amberDot` doubles as the backup banner's decorative dot *and* its "Export" link text, so it
    // needs to stay legible as text, not just visible as a dot — no iOS equivalent (iOS never
    // split this one out from `warningText`), so reusing `warningText`'s light value here instead
    // of inventing a separate dot color keeps it in the same family and guarantees the same
    // contrast margin already computed for that role.
    amberDot = Color(0xFF70480E),
    // Matches FerrumTheme.swift's `viewfinderBackground` light value exactly.
    viewfinderBackground = Color(0xFFE6E9ED),
    // Match FerrumTheme.swift's `successBackground`/`successBorder` light values exactly.
    successBackground = Color(0xFFE1F5E3),
    successBorder = Color(0xFF7BC08C),
    // Matches FerrumTheme.swift's `trackBackground` light value exactly (a pale sage).
    trackBackground = Color(0xFFDCE8E0),
    // No light artboard exists for `s10`. The role is "a recessed strip on a card", which on the
    // light theme's white cards is what `surfaceVariant` already is; the same value, so the
    // selected pill (`successBackground`) and the unselected labels (`textSecondary`) sit on a
    // fill they are already measured against elsewhere.
    choiceTrack = Color(0xFFEDF0F3),
)

/**
 * [FerrumTheme] provides the resolved palette for the current light/dark mode; [DarkFerrumColors]
 * is the default so anything rendered outside a [FerrumTheme] wrapper (a `@Preview`, say) still
 * gets the one palette this app shipped with before this pass, rather than an arbitrary fallback.
 */
val LocalFerrumColors = staticCompositionLocalOf { DarkFerrumColors }

object FerrumColors {
    val Background: Color @Composable get() = LocalFerrumColors.current.background
    val Surface: Color @Composable get() = LocalFerrumColors.current.surface
    val SurfaceVariant: Color @Composable get() = LocalFerrumColors.current.surfaceVariant
    val Border: Color @Composable get() = LocalFerrumColors.current.border
    val Accent: Color @Composable get() = LocalFerrumColors.current.accent
    val AccentOnDark: Color @Composable get() = LocalFerrumColors.current.accentOnDark
    val TextPrimary: Color @Composable get() = LocalFerrumColors.current.textPrimary
    val TextSecondary: Color @Composable get() = LocalFerrumColors.current.textSecondary
    /** Section labels ("SECURITY"), footers, and chevrons on the Settings/Lock screens. */
    val TextTertiary: Color @Composable get() = LocalFerrumColors.current.textTertiary
    val Warning: Color @Composable get() = LocalFerrumColors.current.warning
    val WarningSurface: Color @Composable get() = LocalFerrumColors.current.warningSurface
    val Danger: Color @Composable get() = LocalFerrumColors.current.danger

    /**
     * S5 addition, read from the live scene graph's "Backup banner" group on `s3` and "Warning"
     * group on `s8` (both use the exact same amber palette) — not re-derived from [Warning]/
     * [WarningSurface] above, which were S4's own approximation for inline validation-error text
     * and don't match these cards' real hex values (`#ffc247`/`#ffd98a`/`#2a2110`/`#5a4515`).
     */
    val AmberDot: Color @Composable get() = LocalFerrumColors.current.amberDot
    val AmberText: Color @Composable get() = LocalFerrumColors.current.amberText
    val AmberSurface: Color @Composable get() = LocalFerrumColors.current.amberSurface
    val AmberBorder: Color @Composable get() = LocalFerrumColors.current.amberBorder

    /** Add-account's viewfinder card base layer (`s4_view`), behind the live camera preview. */
    val ViewfinderBackground: Color @Composable get() = LocalFerrumColors.current.viewfinderBackground

    /**
     * The "green tint" fill and its 1dp border: Entry detail's Copy-code button, Onboarding's
     * "Network permission: none" chip, and the two import result cards. Text and glyphs drawn on
     * it are [Accent], [TextPrimary], [TextSecondary] or [AmberText] — all themed, which is why
     * the fill must be too: a fixed dark fill under light-theme text was the "dark text on a dark
     * green background" report.
     */
    val SuccessBackground: Color @Composable get() = LocalFerrumColors.current.successBackground
    val SuccessBorder: Color @Composable get() = LocalFerrumColors.current.successBorder

    /** The unfilled part of an [Accent] progress bar (Entry detail's time-left bar). */
    val TrackBackground: Color @Composable get() = LocalFerrumColors.current.trackBackground

    /** The strip behind the import choices' "This phone | The file | Keep both". */
    val ChoiceTrack: Color @Composable get() = LocalFerrumColors.current.choiceTrack
}

/**
 * How every exported icon is drawn. The vector drawables under `res/drawable` carry the *dark*
 * theme's colours baked in (`#6cf56a` strokes; `#04130a` for the plus glyph), because that is
 * what the design file exports. Drawn as-is they are right in dark mode only: bright mint on a
 * white card in light mode, and — in both modes — a mint check mark on a mint circle. So no
 * icon is drawn untinted; each call site says which role the glyph plays, exactly as iOS does
 * with its template images:
 *
 * - [onSurface] — a glyph on the page, a card or an icon badge: [FerrumColors.Accent].
 * - [onAccent] — a glyph on an accent-coloured fill (the Add button's plus, the check on a
 *   result card's accent circle): [FerrumColors.AccentOnDark].
 *
 * In dark mode both tints equal the colours baked into the drawables, so nothing changes there
 * except the check on the accent circle, which becomes visible.
 */
object FerrumIconTint {
    val onSurface: androidx.compose.ui.graphics.ColorFilter
        @Composable get() = androidx.compose.ui.graphics.ColorFilter.tint(FerrumColors.Accent)
    val onAccent: androidx.compose.ui.graphics.ColorFilter
        @Composable get() = androidx.compose.ui.graphics.ColorFilter.tint(FerrumColors.AccentOnDark)
}

/**
 * Real bug a direct user report found: every `Switch` in the app (Settings' toggle rows, Entry
 * detail's Favourite) only overrode `checkedThumbColor`/`checkedTrackColor` -- its *unchecked*
 * state was left at `SwitchDefaults.colors()`'s own default, which comes from Material3's
 * default color scheme, not this app's own green palette, and reads as a jarring pink/magenta
 * against this app's otherwise all-green accent language. A light green instead, in both states,
 * reusing [FerrumColors.Accent] at a lower alpha for the unchecked track so it still reads as
 * "this app's green," just dimmed to signal "off."
 */
val ferrumSwitchColors: androidx.compose.material3.SwitchColors
    @Composable get() = androidx.compose.material3.SwitchDefaults.colors(
        checkedThumbColor = FerrumColors.AccentOnDark,
        checkedTrackColor = FerrumColors.Accent,
        uncheckedThumbColor = FerrumColors.AccentOnDark,
        uncheckedTrackColor = FerrumColors.Accent.copy(alpha = 0.35f),
        uncheckedBorderColor = FerrumColors.Accent.copy(alpha = 0.35f),
    )
