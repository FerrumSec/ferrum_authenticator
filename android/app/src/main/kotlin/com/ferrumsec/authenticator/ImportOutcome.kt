package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiBadLine
import uniffi.ferrum_ffi.FfiImportWarning
import uniffi.ferrum_ffi.FfiMergeReport

/**
 * What [AppViewModel] remembers about the most recently finished import, for the Import screen's
 * "Last import" result card (`s7`'s design) to render after any of the sub-flows this sprint
 * builds returns — one shared shape so the card doesn't need to know which source was used, plus
 * each source's own extra, format-specific detail (FR-IM-2's unsupported-count callout, FR-IM-3's
 * bad-line list, S6's `skipped`-with-reason list) rendered underneath it.
 */
sealed class ImportOutcome {
    abstract val report: FfiMergeReport

    /**
     * The counts, and nothing of the rows beside them: a skipped record's description names an
     * account of the imported file, which is the user's data and has no business in anything
     * that prints an object.
     */
    final override fun toString(): String =
        "ImportOutcome.${javaClass.simpleName}(added=${report.added}, updated=${report.updated}, skipped=${report.skipped})"

    /**
     * [skipped] are the entries of the file that could not be accounts here (no usable secret, a
     * text over its limit, …), each with its position, its name and the reason — shown exactly
     * as a third-party import's skipped records are. They are not in [report]'s `skipped`,
     * which counts entries the vault already had. [total] is every live entry the file held.
     */
    data class FerrumVault(
        override val report: FfiMergeReport,
        val total: UInt,
        val skipped: List<FfiImportWarning>,
    ) : ImportOutcome()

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

    /**
     * S6 (FR-IM-4/FR-IM-5): CXF, Aegis, 2FAS, and Proton Authenticator all return the same
     * [uniffi.ferrum_ffi.FfiThirdPartyImportResult] shape — [source] is this shell's own label for
     * which row the user picked, purely for the result card's heading, not anything the native
     * call itself reports.
     */
    data class ThirdParty(
        override val report: FfiMergeReport,
        val total: UInt,
        val skipped: List<FfiImportWarning>,
        val source: ThirdPartySource,
    ) : ImportOutcome()

    /**
     * S6 (FR-IM-5): Ente Auth's plaintext export is the same one-`otpauth://`-per-line shape S5's
     * plain-list importer already handles (`VaultHandle.importEnte` just labels that path), kept
     * as its own outcome case so the result card can say "Ente Auth" rather than the generic
     * "Plain otpauth:// list" heading [PlainOtpauthList] uses.
     */
    data class Ente(
        override val report: FfiMergeReport,
        val badLines: List<FfiBadLine>,
    ) : ImportOutcome()
}

/** Which "Other authenticator apps" row (`s7_apps`) produced a [ImportOutcome.ThirdParty]. */
enum class ThirdPartySource(val label: String) {
    CXF("Credential Exchange file"),
    AEGIS("Aegis"),
    TWOFAS("2FAS"),
    PROTON("Proton Authenticator"),
}
