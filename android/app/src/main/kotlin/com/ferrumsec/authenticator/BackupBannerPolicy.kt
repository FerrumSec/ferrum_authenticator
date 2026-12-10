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
     * `true` if the banner should be visible right now. [hasChangedSinceLastExport] is the
     * caller's own `VaultHandle.hasChangedSince(lastExportTimestamp ?: 0L)` result (entries added,
     * edited, or tombstoned since the last successful export — or "never exported yet" when there
     * is no last-export timestamp at all). [lastDismissedAtUnixSeconds] is `null` if the user has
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
    }
}
