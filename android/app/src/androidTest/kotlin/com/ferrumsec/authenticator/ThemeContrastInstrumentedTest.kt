package com.ferrumsec.authenticator

import androidx.compose.ui.graphics.Color
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.theme.DarkFerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumColorsPalette
import com.ferrumsec.authenticator.ui.theme.LightFerrumColors
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * FR-AX-2 for the "green tint" surfaces: every text and glyph role drawn on the import result
 * cards, the onboarding chip, the Copy-code button, the icon badges and the accent fills must be
 * legible on the fill it actually sits on — in **both** palettes.
 *
 * The report this guards against: "the Last import finished card writes dark text on a dark green
 * background while the app is in the light mode." The card's fill was the dark palette's hex as
 * a literal, under text in themed roles. The same class of bug sat in the exported icons, whose
 * dark-theme colours are baked into the drawables.
 *
 * A test cannot see the screen (and FLAG_SECURE blocks screenshots), so what is pinned here is
 * the arithmetic: the WCAG 2 contrast ratio of each role pairing the fixed screens now use,
 * taken from the real palettes. Text must reach 4.5:1 (SC 1.4.3); a glyph or other meaningful
 * graphic 3:1 (SC 1.4.11). Borders and the fills themselves are decoration and are not held to
 * a ratio. The palettes' values come from the design file (dark) and from iOS's hand-designed
 * light theme; if one of them ever fails here, that is a finding to report, not a reason to
 * nudge a colour until the test passes.
 */
@RunWith(AndroidJUnit4::class)
class ThemeContrastInstrumentedTest {

    private val palettes = listOf("dark" to DarkFerrumColors, "light" to LightFerrumColors)

    /** WCAG 2 relative luminance of an opaque sRGB colour. */
    private fun luminance(color: Color): Double {
        fun channel(value: Float): Double {
            val v = value.toDouble()
            return if (v <= 0.04045) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * channel(color.red) + 0.7152 * channel(color.green) + 0.0722 * channel(color.blue)
    }

    /** WCAG 2 contrast ratio, 1.0 (identical) to 21.0 (black on white). */
    private fun contrast(foreground: Color, background: Color): Double {
        val a = luminance(foreground)
        val b = luminance(background)
        return (max(a, b) + 0.05) / (min(a, b) + 0.05)
    }

    private class Pairing(
        val what: String,
        val foreground: (FerrumColorsPalette) -> Color,
        val background: (FerrumColorsPalette) -> Color,
    )

    private fun assertAtLeast(minimum: Double, pairings: List<Pairing>) {
        for ((name, palette) in palettes) {
            for (pairing in pairings) {
                val ratio = contrast(pairing.foreground(palette), pairing.background(palette))
                assertTrue(
                    "$name theme: ${pairing.what} is %.2f:1, below %.1f:1".format(ratio, minimum),
                    ratio >= minimum,
                )
            }
        }
    }

    @Test
    fun theFormula_isTheWcagOne() {
        assertEquals(21.0, contrast(Color.Black, Color.White), 0.001)
        assertEquals(1.0, contrast(Color(0xFF6CF56A), Color(0xFF6CF56A)), 0.001)
        // A published reference pair: #767676 on white is the lightest gray that passes AA.
        assertEquals(4.54, contrast(Color(0xFF767676), Color.White), 0.01)
    }

    @Test
    fun textOnTheSuccessFill_isLegible_inBothThemes() {
        assertAtLeast(
            4.5,
            listOf(
                Pairing("result card title and counts (TextPrimary on SuccessBackground)", { it.textPrimary }, { it.successBackground }),
                Pairing("result card labels and skipped rows (TextSecondary on SuccessBackground)", { it.textSecondary }, { it.successBackground }),
                Pairing("result card callouts (AmberText on SuccessBackground)", { it.amberText }, { it.successBackground }),
                Pairing("onboarding chip text and 'Copy code' (Accent on SuccessBackground)", { it.accent }, { it.successBackground }),
            ),
        )
    }

    @Test
    fun theFieldLimitMessagesAndTheScreenLockNotices_areLegible_inBothThemes() {
        assertAtLeast(
            4.5,
            listOf(
                Pairing("a field's 'can be at most…' message on Manual entry (Warning on Background)", { it.warning }, { it.background }),
                Pairing("the same message in the Edit dialog (Warning on Surface)", { it.warning }, { it.surface }),
                Pairing("the backup note on Export and the notice on the lock step (TextSecondary on Background)", { it.textSecondary }, { it.background }),
            ),
        )
        // The outline of a field that is over its limit is a graphic, not text.
        assertAtLeast(
            3.0,
            listOf(
                Pairing("an over-limit field's outline on Manual entry (Warning on Background)", { it.warning }, { it.background }),
                Pairing("an over-limit field's outline in the Edit dialog (Warning on Surface)", { it.warning }, { it.surface }),
            ),
        )
    }

    @Test
    fun theImportChoicesScreen_isLegible_inBothThemes() {
        assertAtLeast(
            4.5,
            listOf(
                Pairing("a card's issuer and the kept column's values (TextPrimary on Surface)", { it.textPrimary }, { it.surface }),
                Pairing("a card's account name, column headers and row labels (TextSecondary on Surface)", { it.textSecondary }, { it.surface }),
                Pairing("an unselected choice (TextSecondary on ChoiceTrack)", { it.textSecondary }, { it.choiceTrack }),
                Pairing("the selected choice (Accent on SuccessBackground)", { it.accent }, { it.successBackground }),
                Pairing("the subtitle and the note above Import (TextSecondary on Background)", { it.textSecondary }, { it.background }),
                Pairing("'Set all' (Accent on Background)", { it.accent }, { it.background }),
                Pairing("'Import' (AccentOnDark on Accent)", { it.accentOnDark }, { it.accent }),
            ),
        )
    }

    @Test
    fun theImportChoicesScreensDimmedColumn_isTheOnlyTextBelowFullContrast_andIsMeantToBe() {
        // Since version 59 of the design (`s10`) the column headers and the note above the button
        // are in the secondary text colour (`#93a0b0`), which the test above holds to 4.5:1 in
        // both themes; they were in the tertiary one (`#5c6877`), about 3.3:1 on a dark card.
        // The tertiary colour is left for one thing: the column the choice would not keep,
        // which is dimmed to say exactly that. It stays readable as large text or a graphic
        // (3:1), and a screen reader is told the choice, not the dimming.
        assertAtLeast(3.0, listOf(Pairing("the column not kept (TextTertiary on Surface)", { it.textTertiary }, { it.surface })))
        assertEquals(3.29, contrast(DarkFerrumColors.textTertiary, DarkFerrumColors.surface), 0.05)

        // The track is the design's, one step lighter than the card it sits on.
        assertEquals(Color(0xFF141B24), DarkFerrumColors.choiceTrack)
    }

    @Test
    fun glyphs_areVisible_onTheFillTheySitOn_inBothThemes() {
        assertAtLeast(
            3.0,
            listOf(
                Pairing("check on the result card's circle / plus on the Add button (AccentOnDark on Accent)", { it.accentOnDark }, { it.accent }),
                Pairing("the result card's accent circle, the chip's dot, the copy glyph (Accent on SuccessBackground)", { it.accent }, { it.successBackground }),
                Pairing("an icon in its badge (Accent on SurfaceVariant)", { it.accent }, { it.surfaceVariant }),
                Pairing("the Lock screen's biometric glyph, a row's copy icon (Accent on Surface)", { it.accent }, { it.surface }),
                Pairing("the 'Passphrases match' check (Accent on Background)", { it.accent }, { it.background }),
                Pairing("the time-left bar on its track (Accent on TrackBackground)", { it.accent }, { it.trackBackground }),
            ),
        )
    }

    @Test
    fun theReportedBug_inNumbers_lightThemeTextOnTheDarkPalettesFill() {
        // What the two result cards and the onboarding chip drew in the light theme while their
        // fill was the literal 0xFF0B2212 — the dark palette's SuccessBackground.
        val hardCodedDarkFill = DarkFerrumColors.successBackground
        assertTrue(contrast(LightFerrumColors.textPrimary, hardCodedDarkFill) < 1.5)
        assertTrue(contrast(LightFerrumColors.textSecondary, hardCodedDarkFill) < 3.0)
        assertTrue(
            "the chip's and Copy button's dark-green text on that near-black green",
            contrast(LightFerrumColors.accent, hardCodedDarkFill) < 4.5,
        )
    }

    @Test
    fun theUntintedIcons_inNumbers() {
        // The drawables carry the dark palette's accent. Untinted, on the light theme's white
        // cards and pale badges, that is far short of visible...
        val bakedIntoTheDrawables = DarkFerrumColors.accent
        assertTrue(contrast(bakedIntoTheDrawables, LightFerrumColors.surface) < 3.0)
        assertTrue(contrast(bakedIntoTheDrawables, LightFerrumColors.surfaceVariant) < 3.0)
        // ...and the check mark on the result card's accent circle was that same colour on
        // itself, in the dark theme too: no contrast at all.
        assertEquals(1.0, contrast(bakedIntoTheDrawables, DarkFerrumColors.accent), 0.001)
    }

    @Test
    fun theDarkPalette_isTheDesignFiles_andTheTintsEqualWhatTheDrawablesCarry() {
        // "Dark mode comes out unchanged" rests on these: tinting a drawable with the role it
        // was exported in is a no-op, and the roles that replaced literals hold those literals.
        assertEquals(Color(0xFF6CF56A), DarkFerrumColors.accent) // icon strokes: #6cf56a
        assertEquals(Color(0xFF04130A), DarkFerrumColors.accentOnDark) // ic_add_plus: #04130a
        assertEquals(Color(0xFF0B2212), DarkFerrumColors.successBackground) // was a literal on three screens
        assertEquals(Color(0xFF1C5A2A), DarkFerrumColors.successBorder) // was a literal on the chip
        assertEquals(Color(0xFF1D2A21), DarkFerrumColors.trackBackground) // was a literal on Entry detail
    }

    @Test
    fun theLightPalettesNewRole_matchesIos() {
        assertEquals(Color(0xFFDCE8E0), LightFerrumColors.trackBackground)
        assertEquals(Color(0xFFE1F5E3), LightFerrumColors.successBackground)
        assertEquals(Color(0xFF7BC08C), LightFerrumColors.successBorder)
    }
}
