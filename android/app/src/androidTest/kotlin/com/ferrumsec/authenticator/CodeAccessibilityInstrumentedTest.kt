package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [CodeAccessibility]'s pure string-formatting (FR-AX-1): the digit-spacing trick that makes
 * TalkBack read a code digit by digit instead of parsing it as one large number, and the
 * full-sentence time-left text. Directly testable without a live Compose tree or screen reader —
 * same pattern as [CodeListSearchInstrumentedTest]/[EntryReorderInstrumentedTest].
 */
@RunWith(AndroidJUnit4::class)
class CodeAccessibilityInstrumentedTest {

    @Test
    fun digitsContentDescription_spacesEveryCharacter_sixDigitCode() {
        assertEquals("1 2 3 4 5 6", CodeAccessibility.digitsContentDescription("123456"))
    }

    @Test
    fun digitsContentDescription_spacesEveryCharacter_eightDigitCode() {
        // FR-AC-3: TOTP codes can be 6-8 digits — the formatter must not assume 6.
        assertEquals("1 2 3 4 5 6 7 8", CodeAccessibility.digitsContentDescription("12345678"))
    }

    @Test
    fun digitsContentDescription_doesNotCollapseRepeatedDigits() {
        // The exact failure mode this exists to avoid: "000000" must not read as empty or as
        // "zero" once, it must read as six separate zeros.
        assertEquals("0 0 0 0 0 0", CodeAccessibility.digitsContentDescription("000000"))
    }

    @Test
    fun secondsRemainingContentDescription_pluralizesNormally() {
        assertEquals("18 seconds remaining", CodeAccessibility.secondsRemainingContentDescription(18))
        assertEquals("0 seconds remaining", CodeAccessibility.secondsRemainingContentDescription(0))
    }

    @Test
    fun secondsRemainingContentDescription_singularForExactlyOneSecond() {
        assertEquals("1 second remaining", CodeAccessibility.secondsRemainingContentDescription(1))
    }

    @Test
    fun secondsRemainingContentDescription_clampsNegativeToZero() {
        // A brief tick-boundary race (the code's `validUntil` has just passed but this screen's
        // once-a-second ticker hasn't recomputed yet) must never read a negative duration.
        assertEquals("0 seconds remaining", CodeAccessibility.secondsRemainingContentDescription(-3))
    }
}
