package com.ferrum.authenticator.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable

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

@Composable
fun FerrumTheme(content: @Composable () -> Unit) {
    val colors = if (isSystemInDarkTheme()) DarkColors else LightColors
    MaterialTheme(colorScheme = colors, content = content)
}
