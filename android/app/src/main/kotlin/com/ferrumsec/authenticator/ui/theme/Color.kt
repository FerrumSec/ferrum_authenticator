package com.ferrumsec.authenticator.ui.theme

import androidx.compose.ui.graphics.Color

/**
 * S4 update: these are now read directly from the Quar design file's scene graph
 * (`get_scene_context` against project `01M6KDRP11ZY3AA9REDMW6KX99`, page `pg_app`, artboards
 * `s2`/`s3`/`s9`), not re-derived from a screenshot — the hex values below are copy-pasted from
 * that graph's own `fill`/`stroke` fields. S3 had no live Quar session and approximated these from
 * a reference image (see git history); this sprint had one, so the near-black background, card
 * surface, border/divider, and text colors below replace those approximations with the exact
 * values the design file actually stores. The accent green and its on-dark pairing were already
 * exact (confirmed against `assets/README.md`'s recorded `#6cf56a`/`#04130a`).
 */
object FerrumColors {
    val Background = Color(0xFF06090D)
    val Surface = Color(0xFF0E131A)
    val SurfaceVariant = Color(0xFF1C2420)
    val Border = Color(0xFF1F2833)
    val Accent = Color(0xFF6CF56A)
    val AccentOnDark = Color(0xFF04130A)
    val TextPrimary = Color(0xFFE9EEF4)
    val TextSecondary = Color(0xFF93A0B0)
    /** Section labels ("SECURITY"), footers, and chevrons on the Settings/Lock screens. */
    val TextTertiary = Color(0xFF5C6877)
    val Warning = Color(0xFFE0A530)
    val WarningSurface = Color(0xFF2E2612)
    val Danger = Color(0xFFE05A4D)

    /**
     * S5 addition, read from the live scene graph's "Backup banner" group on `s3` and "Warning"
     * group on `s8` (both use the exact same amber palette) — not re-derived from [Warning]/
     * [WarningSurface] above, which were S4's own approximation for inline validation-error text
     * and don't match these cards' real hex values (`#ffc247`/`#ffd98a`/`#2a2110`/`#5a4515`).
     */
    val AmberDot = Color(0xFFFFC247)
    val AmberText = Color(0xFFFFD98A)
    val AmberSurface = Color(0xFF2A2110)
    val AmberBorder = Color(0xFF5A4515)
}
