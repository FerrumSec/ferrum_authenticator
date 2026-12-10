package com.ferrum.authenticator

import uniffi.ferrum_ffi.FfiBadLine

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
     */
    fun unsupportedCalloutOrNull(unsupported: UInt): String? {
        if (unsupported == 0u) return null
        val plural = if (unsupported == 1u) "" else "s"
        val verb = if (unsupported == 1u) "uses" else "use"
        return "$unsupported account$plural $verb an unsupported algorithm and ${if (unsupported == 1u) "was" else "were"} skipped."
    }

    /** FR-IM-3: one line per bad line, naming the specific reason — never just "some lines failed." */
    fun badLineDescription(line: FfiBadLine): String = "Line ${line.lineNumber}: ${line.reason}"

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
