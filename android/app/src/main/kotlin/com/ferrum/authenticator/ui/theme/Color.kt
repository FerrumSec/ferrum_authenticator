package com.ferrum.authenticator.ui.theme

import androidx.compose.ui.graphics.Color

/**
 * Colors read from the Quar design file's rendered screens (`docs/Ferrum Authenticator app
 * screens.png`, the same reference the PRD's UX section points to) and from `assets/README.md`'s
 * recorded hex values (the icons' accent green, `#6cf56a`, and the Add button glyph's dark
 * `#04130a`) — not invented. This subagent run has no live Quar MCP session available to call
 * `get_scene_context` directly (see the final report's "design source" note); these are the same
 * dark/near-black background, card surface, and accent green visible in every screen of that
 * reference image.
 */
object FerrumColors {
    val Background = Color(0xFF0A0F0D)
    val Surface = Color(0xFF141A17)
    val SurfaceVariant = Color(0xFF1C2420)
    val Border = Color(0xFF232B27)
    val Accent = Color(0xFF6CF56A)
    val AccentOnDark = Color(0xFF04130A)
    val TextPrimary = Color(0xFFF5F7F6)
    val TextSecondary = Color(0xFF8C968F)
    val Warning = Color(0xFFE0A530)
    val WarningSurface = Color(0xFF2E2612)
    val Danger = Color(0xFFE05A4D)
}
