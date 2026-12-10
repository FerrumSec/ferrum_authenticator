package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiPassphraseStrength
import uniffi.ferrum_ffi.passphraseStrength

/**
 * FR-EX-1's "at least 12 characters... strength shown" rules, per this sprint's testing standing
 * rule: the inline-error-before-the-native-call gate ([ExportValidation.validate]) and the
 * strength-display mapping ([ExportValidation.strengthLabel]/[ExportValidation.filledSegments]),
 * the latter driven by the real native [passphraseStrength] call (not a mock) so this also proves
 * the UI-side mapping actually lines up with what `core/ffi` returns.
 */
@RunWith(AndroidJUnit4::class)
class ExportValidationInstrumentedTest {

    @Test
    fun shorterThan12_isRejected_withTheActualLengthInTheMessage() {
        val error = ExportValidation.validate("short1234", "short1234")
        assertTrue(error is ExportValidation.Error.TooShort)
        val tooShort = error as ExportValidation.Error.TooShort
        assertEquals(9, tooShort.got)
        assertEquals(12, tooShort.min)
        assertEquals(
            "Passphrase must be at least 12 characters (currently 9).",
            ExportValidation.message(error),
        )
    }

    @Test
    fun exactly12Characters_passesTheLengthGate() {
        val twelveChars = "abcdefghijkl"
        assertEquals(12, twelveChars.length)
        // Same value twice (matching) and long enough: no error.
        assertNull(ExportValidation.validate(twelveChars, twelveChars))
    }

    @Test
    fun lengthOk_butMismatched_isRejectedAsMismatch_notTooShort() {
        val error = ExportValidation.validate("correct-horse-battery", "correct-horse-battery-WRONG")
        assertEquals(ExportValidation.Error.Mismatch, error)
        assertEquals("Passphrases don't match.", ExportValidation.message(error!!))
    }

    @Test
    fun tooShort_isReportedBeforeMismatch_whenBothAreTrue() {
        // A short, *also* mismatched pair must surface the length problem first — it's the more
        // fundamental defect (the native call would reject it regardless of whether the two
        // fields ever matched).
        val error = ExportValidation.validate("short", "different")
        assertTrue(error is ExportValidation.Error.TooShort)
    }

    @Test
    fun strengthLabel_matchesTheDesignFile_formatExactly() {
        // "Strong, 16 characters" is the literal design-file copy (s8, node_..._53ehqt).
        assertEquals(
            "Strong, 16 characters",
            ExportValidation.strengthLabel(FfiPassphraseStrength.STRONG, length = 16),
        )
        assertEquals(
            "Too short — 12 characters minimum",
            ExportValidation.strengthLabel(FfiPassphraseStrength.TOO_SHORT, length = 5),
        )
    }

    @Test
    fun filledSegments_isStrictlyIncreasing_fromTooShortToStrong() {
        val values = FfiPassphraseStrength.values()
        var previous = -1
        for (strength in values) {
            val filled = ExportValidation.filledSegments(strength)
            assertTrue("filledSegments must strictly increase with strength", filled > previous)
            previous = filled
        }
        assertEquals(0, ExportValidation.filledSegments(FfiPassphraseStrength.TOO_SHORT))
        assertEquals(ExportValidation.SEGMENT_COUNT, ExportValidation.filledSegments(FfiPassphraseStrength.STRONG))
    }

    @Test
    fun realNativeCall_aShortPassphrase_scoresTooShort() {
        // Against the real `core/ffi` function, not a mock: anything under 12 chars must score
        // TOO_SHORT regardless of character variety.
        assertEquals(FfiPassphraseStrength.TOO_SHORT, passphraseStrength("Aa1!"))
    }

    @Test
    fun realNativeCall_aLongVariedPassphrase_scoresAboveWeak() {
        val strength = passphraseStrength("Correct-Horse-Battery-Staple-42!")
        assertTrue(
            "a long passphrase mixing several character classes should score better than WEAK",
            strength.ordinal > FfiPassphraseStrength.WEAK.ordinal,
        )
    }
}
