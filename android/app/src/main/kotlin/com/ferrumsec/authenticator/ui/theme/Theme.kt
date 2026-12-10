package com.ferrumsec.authenticator.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import com.ferrumsec.authenticator.AppearanceMode

/**
 * Built straight from [DarkFerrumColors]/[LightFerrumColors]'s own fields (not through the
 * [FerrumColors] object) — this file runs at class-init time for these two top-level `val`s,
 * before any [FerrumTheme] composition exists to resolve [LocalFerrumColors] against, so it reads
 * the resolved palette data class directly instead.
 */
private val DarkColors = darkColorScheme(
    background = DarkFerrumColors.background,
    surface = DarkFerrumColors.surface,
    surfaceVariant = DarkFerrumColors.surfaceVariant,
    primary = DarkFerrumColors.accent,
    onPrimary = DarkFerrumColors.accentOnDark,
    onBackground = DarkFerrumColors.textPrimary,
    onSurface = DarkFerrumColors.textPrimary,
    secondary = DarkFerrumColors.textSecondary,
    error = DarkFerrumColors.danger,
    outline = DarkFerrumColors.border,
)

/**
 * A real light scheme (not Material's bare defaults) — [LightFerrumColors]' own doc comment has
 * the full provenance for each value (ported from `FerrumTheme.swift` where iOS has the same
 * role). This is what every native Material component (`AlertDialog`, `Switch`, `OutlinedTextField`
 * defaults, etc.) resolves against; every screen's own `FerrumColors.X` reference resolves against
 * [LocalFerrumColors] instead (set up below), which carries the same values.
 */
private val LightColors = lightColorScheme(
    background = LightFerrumColors.background,
    surface = LightFerrumColors.surface,
    surfaceVariant = LightFerrumColors.surfaceVariant,
    primary = LightFerrumColors.accent,
    onPrimary = LightFerrumColors.accentOnDark,
    onBackground = LightFerrumColors.textPrimary,
    onSurface = LightFerrumColors.textPrimary,
    secondary = LightFerrumColors.textSecondary,
    error = LightFerrumColors.danger,
    outline = LightFerrumColors.border,
)

/**
 * S4/FR-ST-1: [appearanceMode] is the user's Settings choice (system/light/dark); reading it here
 * means flipping that setting recomposes this immediately, no restart needed. [AppearanceMode
 * .SYSTEM] (the default) preserves S3's original behavior of following [isSystemInDarkTheme].
 *
 * Design-fidelity pass: besides picking [MaterialTheme]'s `colorScheme` (which only the native
 * Material components actually read), this now also provides [LocalFerrumColors] with the matching
 * palette — see that CompositionLocal's own doc comment in `Color.kt` for why this one change is
 * what makes every screen's existing `FerrumColors.X` reference (not just the four-ish screens that
 * read `MaterialTheme.colorScheme` directly) respond to the Appearance setting.
 */
@Composable
fun FerrumTheme(appearanceMode: AppearanceMode = AppearanceMode.SYSTEM, content: @Composable () -> Unit) {
    val useDark = when (appearanceMode) {
        AppearanceMode.SYSTEM -> isSystemInDarkTheme()
        AppearanceMode.DARK -> true
        AppearanceMode.LIGHT -> false
    }
    val materialColors = if (useDark) DarkColors else LightColors
    val ferrumPalette = if (useDark) DarkFerrumColors else LightFerrumColors
    CompositionLocalProvider(LocalFerrumColors provides ferrumPalette) {
        MaterialTheme(colorScheme = materialColors, content = content)
    }
}
