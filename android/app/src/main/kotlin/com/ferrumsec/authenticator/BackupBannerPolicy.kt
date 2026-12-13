package com.ferrumsec.authenticator

/**
 * FR-EX-2's reminder-banner decision, kept independent of `VaultHandle.hasChangedSince` and of
 * Compose/Android so it can be unit-tested with an injected clock instead of a real 30-day wait —
 * same pattern as [AutoLockPolicy]. The "has anything changed" half of FR-EX-2 is the native
 * `hasChangedSince` call (I3: that comparison happens in Rust, against real entry timestamps, not
 * here); this class only owns the *dismiss-and-reappear* timing on top of that boolean.
 */
class BackupBannerPolicy(private val now: () -> Long = { System.currentTimeMillis() / 1000L }) {

    /**
     * `true` if the banner should be visible right now. [hasChangedSinceLastExport] is
     * [changedSinceLastExport]'s answer: the core's `hasChangedSince(lastExportTimestamp ?: 0L)`
     * (entries added, edited, or tombstoned since the last successful export — or "never
     * exported yet" when there is no last-export timestamp at all), or an import having changed
     * the vault since then. [lastDismissedAtUnixSeconds] is `null` if the user has
     * never dismissed the banner (or dismissed it for a since-superseded reason); a dismissal
     * only suppresses the banner for [THIRTY_DAYS_SECONDS] — FR-EX-2's "returns after 30 days"
     * applies even if the vault hasn't changed again in the meantime, as long as it was already
     * stale when dismissed.
     */
    fun shouldShow(hasChangedSinceLastExport: Boolean, lastDismissedAtUnixSeconds: Long?): Boolean {
        if (!hasChangedSinceLastExport) return false
        val dismissedAt = lastDismissedAtUnixSeconds ?: return true
        return (now() - dismissedAt) >= THIRTY_DAYS_SECONDS
    }

    companion object {
        const val THIRTY_DAYS_SECONDS = 30L * 24 * 60 * 60

        /**
         * "Has the vault changed since the last export?" — the question [shouldShow] is asked
         * with. Two things can say yes (owner's decision of 2026-12-13):
         *
         * - [coreSaysChanged]: `VaultHandle.hasChangedSince(lastExportAt ?: 0)` — an account
         *   added, edited or deleted since then, by its own dates (I3: compared in the core);
         * - **an import changed the vault after the last export**: [lastImportChangeAt] is
         *   later than [lastExportAt], or there has been no export at all. This is what the
         *   core cannot see — an account an import adds from a Ferrum backup keeps the file's
         *   dates.
         *
         * Both may be true of the same import (another app's file is dated at its import);
         * that is one "yes", not two. And an account added from a link, a scan or by hand is
         * the core's to report and is never recorded as an import, so it is neither missed nor
         * counted twice.
         *
         * "Later" is the core's own comparison, `>`, in the same whole seconds: the import's
         * time is treated exactly as one more date the core would have compared. That includes
         * what the core's comparison does about a clock that was set back, which is nothing —
         * a change dated before the last export does not count, whichever of the two reports
         * it. An export after the import quiets the reminder by being later; there is no
         * special case and nothing is cleared.
         *
         * The two times are the app's own records of when it did something, not anything read
         * from a file: comparing them is no parsing and no decision about an account (I3).
         */
        fun changedSinceLastExport(coreSaysChanged: Boolean, lastImportChangeAt: Long?, lastExportAt: Long?): Boolean =
            coreSaysChanged || (lastImportChangeAt != null && lastImportChangeAt > (lastExportAt ?: 0L))
    }
}
