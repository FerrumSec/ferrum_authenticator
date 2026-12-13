package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiBadLine
import uniffi.ferrum_ffi.FfiImportWarning

/**
 * Plain display-string logic shared by the Import screens (FR-IM-2's "n of m" progress and
 * unsupported-account callout, FR-IM-3's bad-line list), kept out of any `@Composable` so it's
 * directly unit-testable.
 */
object ImportResultFormatting {

    /**
     * FR-IM-2: "explicit callout for the `unsupported` count... rather than silently dropping
     * them." Returns `null` when there is nothing to call out (every account in the batch could
     * be converted).
     *
     * The count is every record the code held that was left out, for any reason — a type, an
     * algorithm or a digit count this app does not support, no secret, or a name or secret over
     * its length limit — and the one number does not tell them apart. So it says "could not be
     * imported". It used to say they "use an unsupported algorithm", which was untrue of most
     * of them.
     */
    fun unsupportedCalloutOrNull(unsupported: UInt): String? = when (unsupported) {
        0u -> null
        1u -> "1 account could not be imported."
        else -> "$unsupported accounts could not be imported."
    }

    /** FR-IM-3: one line per bad line, naming the specific reason — never just "some lines failed." */
    fun badLineDescription(line: FfiBadLine): String = "Line ${line.lineNumber}: ${line.reason}"

    /**
     * S6 (FR-IM-4/FR-IM-5): one line per skipped CXF/Aegis/2FAS/Proton record, naming its safe
     * `context` (an index or display name — never a secret, per [FfiImportWarning]'s own doc
     * comment) and the specific `reason` it couldn't become an entry — the same "never just one
     * generic count" discipline as [badLineDescription].
     */
    fun skippedWarningDescription(warning: FfiImportWarning): String = "${warning.context}: ${warning.reason}"

    /**
     * S6: "3 of 5 records could not be imported" — `total` is the format's own total record count
     * ([uniffi.ferrum_ffi.FfiThirdPartyImportResult.total]), which can exceed `report.added +
     * report.updated` even before counting duplicates, since `skipped.size` records never became
     * entries at all (wrong credential type, unsupported algorithm, encrypted, etc.) — distinct
     * from [FfiMergeReport.skipped], which counts *already-imported* duplicates.
     */
    fun skippedCountSummary(skippedCount: Int, total: UInt): String {
        // "1 of 3 records" — the plural tracks `total` (how many records the format had overall),
        // not `skippedCount`: "1 of 1 record" is singular, but "1 of 3 records" stays plural even
        // though exactly one of those three was skipped.
        val plural = if (total == 1u) "" else "s"
        return "$skippedCount of $total record$plural could not be imported:"
    }

    /**
     * FR-IM-2's "n of m" progress text for one scanned Google Authenticator migration QR code.
     * `null` when the scanned code carried no batch position (Google's own field is optional —
     * a single-code export has nothing to count against). `batchIndex` is treated as 0-based
     * (Google's `otpauth-migration` payload's own `batch_index` field is 0-based) and shown
     * 1-based for a human ("code 1 of 3", not "code 0 of 3").
     */
    fun batchProgressLabel(batchIndex: UInt?, batchSize: UInt?): String? {
        if (batchIndex == null || batchSize == null) return null
        return "Code ${batchIndex + 1u} of $batchSize"
    }
}
