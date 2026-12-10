package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiBadLine
import uniffi.ferrum_ffi.FfiImportWarning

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
        val line = FfiBadLine(lineNumber = 7u, reason = "missing the otpauth:// scheme")
        assertEquals(
            "Line 7: missing the otpauth:// scheme",
            ImportResultFormatting.badLineDescription(line),
        )
    }

    @Test
    fun badLineDescription_distinctReasons_produceDistinctMessages() {
        val a = FfiBadLine(1u, "reason A")
        val b = FfiBadLine(2u, "reason B")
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

    // ---- S6: skipped-record display (FR-IM-4/FR-IM-5) ---------------------------------------

    @Test
    fun skippedWarningDescription_namesTheSafeContext_andTheSpecificReason() {
        val warning = FfiImportWarning(context = "item 3 (\"Carol's HOTP\")", reason = "HOTP is not supported by CXF 1.0")
        assertEquals(
            "item 3 (\"Carol's HOTP\"): HOTP is not supported by CXF 1.0",
            ImportResultFormatting.skippedWarningDescription(warning),
        )
    }

    @Test
    fun skippedWarningDescription_distinctReasons_produceDistinctMessages() {
        val a = FfiImportWarning("ctx A", "reason A")
        val b = FfiImportWarning("ctx B", "reason B")
        assertTrue(
            ImportResultFormatting.skippedWarningDescription(a) != ImportResultFormatting.skippedWarningDescription(b),
        )
    }

    @Test
    fun skippedCountSummary_singularAndPlural() {
        assertEquals("1 of 3 records could not be imported:", ImportResultFormatting.skippedCountSummary(1, 3u))
        assertEquals("2 of 3 records could not be imported:", ImportResultFormatting.skippedCountSummary(2, 3u))
    }
}
