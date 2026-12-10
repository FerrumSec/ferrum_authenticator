package com.ferrum.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiBadLine

/**
 * [ImportResultFormatting]'s display-string logic for FR-IM-2's unsupported-account callout and
 * "n of m" batch progress, and FR-IM-3's bad-line descriptions — kept out of any `@Composable` so
 * these can be unit-tested directly, per this sprint's testing standing rule.
 */
@RunWith(AndroidJUnit4::class)
class ImportResultFormattingInstrumentedTest {

    @Test
    fun unsupportedCallout_isNull_whenNothingWasUnsupported() {
        assertNull(ImportResultFormatting.unsupportedCalloutOrNull(0u))
    }

    @Test
    fun unsupportedCallout_singular_forExactlyOne() {
        assertEquals(
            "1 account uses an unsupported algorithm and was skipped.",
            ImportResultFormatting.unsupportedCalloutOrNull(1u),
        )
    }

    @Test
    fun unsupportedCallout_plural_forMoreThanOne() {
        assertEquals(
            "3 accounts use an unsupported algorithm and were skipped.",
            ImportResultFormatting.unsupportedCalloutOrNull(3u),
        )
    }

    @Test
    fun badLineDescription_namesTheLineNumberAndTheSpecificReason_notAGenericFailure() {
        val line = FfiBadLine(lineNumber = 7u, text = "not-a-uri", reason = "missing the otpauth:// scheme")
        assertEquals(
            "Line 7: missing the otpauth:// scheme",
            ImportResultFormatting.badLineDescription(line),
        )
    }

    @Test
    fun badLineDescription_distinctReasons_produceDistinctMessages() {
        val a = FfiBadLine(1u, "x", "reason A")
        val b = FfiBadLine(2u, "y", "reason B")
        val msgA = ImportResultFormatting.badLineDescription(a)
        val msgB = ImportResultFormatting.badLineDescription(b)
        assert(msgA != msgB) { "different bad lines must not collapse into the same displayed text" }
    }

    @Test
    fun batchProgressLabel_null_whenEitherFieldIsAbsent() {
        assertNull(ImportResultFormatting.batchProgressLabel(null, 3u))
        assertNull(ImportResultFormatting.batchProgressLabel(0u, null))
        assertNull(ImportResultFormatting.batchProgressLabel(null, null))
    }

    @Test
    fun batchProgressLabel_showsOneBasedIndex_fromAZeroBasedField() {
        // batchIndex is 0-based on the wire (Google's own field); the label shown to a human
        // must read "1 of 3" for batchIndex=0, not "0 of 3".
        assertEquals("Code 1 of 3", ImportResultFormatting.batchProgressLabel(0u, 3u))
        assertEquals("Code 3 of 3", ImportResultFormatting.batchProgressLabel(2u, 3u))
    }
}
