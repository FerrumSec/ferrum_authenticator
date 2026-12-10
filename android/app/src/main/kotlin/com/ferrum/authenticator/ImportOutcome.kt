package com.ferrum.authenticator

import uniffi.ferrum_ffi.FfiBadLine
import uniffi.ferrum_ffi.FfiMergeReport

/**
 * What [AppViewModel] remembers about the most recently finished import, for the Import screen's
 * "Last import" result card (`s7`'s design) to render after any of the three sub-flows this
 * sprint builds returns — one shared shape so the card doesn't need to know which source was
 * used, plus each source's own extra, format-specific detail (FR-IM-2's unsupported-count
 * callout, FR-IM-3's bad-line list) rendered underneath it.
 */
sealed class ImportOutcome {
    abstract val report: FfiMergeReport

    data class FerrumVault(override val report: FfiMergeReport) : ImportOutcome()

    /** [scannedCodes] is how many separate QR codes were scanned into this running total. */
    data class GoogleAuthenticator(
        override val report: FfiMergeReport,
        val totalUnsupported: UInt,
        val scannedCodes: Int,
    ) : ImportOutcome()

    data class PlainOtpauthList(
        override val report: FfiMergeReport,
        val badLines: List<FfiBadLine>,
    ) : ImportOutcome()
}
