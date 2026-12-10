package com.ferrumsec.authenticator.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import com.ferrumsec.authenticator.AppearanceMode

private val DarkColors = darkColorScheme(
    background = FerrumColors.Background,
    surface = FerrumColors.Surface,
    surfaceVariant = FerrumColors.SurfaceVariant,
    primary = FerrumColors.Accent,
    onPrimary = FerrumColors.AccentOnDark,
    onBackground = FerrumColors.TextPrimary,
    onSurface = FerrumColors.TextPrimary,
    secondary = FerrumColors.TextSecondary,
    error = FerrumColors.Danger,
)

// The reference design (docs/Ferrum Authenticator app screens.png) is dark-themed throughout;
// light mode reuses Material's default light scheme with the same accent so the app still
// follows system light/dark appearance (per this shell's design rules) rather than forcing dark
// everywhere.
private val LightColors = lightColorScheme(
    primary = FerrumColors.Accent,
    onPrimary = FerrumColors.AccentOnDark,
)

/**
 * S4/FR-ST-1: [appearanceMode] is the user's Settings choice (system/light/dark); reading it here
 * means flipping that setting recomposes this immediately, no restart needed. [AppearanceMode
 * .SYSTEM] (the default) preserves S3's original behavior of following [isSystemInDarkTheme].
 */
@Composable
fun FerrumTheme(appearanceMode: AppearanceMode = AppearanceMode.SYSTEM, content: @Composable () -> Unit) {
    val useDark = when (appearanceMode) {
        AppearanceMode.SYSTEM -> isSystemInDarkTheme()
        AppearanceMode.DARK -> true
        AppearanceMode.LIGHT -> false
    }
    val colors = if (useDark) DarkColors else LightColors
    MaterialTheme(colorScheme = colors, content = content)
}
