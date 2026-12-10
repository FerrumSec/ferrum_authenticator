package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiEntry

/**
 * FR-OR-1's "results filter as the user types, across issuer and account name" — a plain,
 * directly-unit-testable function, not computed inline inside [ui.CodeListScreen]'s composable, so
 * the matching rule itself (case-insensitive substring, either field, blank query matches
 * everything) has a test that doesn't need a live Compose tree. No core call is needed or made
 * here: every field this matches against ([FfiEntry.issuer]/[FfiEntry.account]) is already in the
 * list the Code list screen holds from `listEntries()` — this is an in-memory filter over data the
 * shell already has, not a new parse of anything untrusted (I3).
 */
object CodeListSearch {

    /**
     * `query` blank (after trimming) returns [entries] unchanged, in order — "search" with nothing
     * typed yet means "show everything," matching the design's placeholder-only search field.
     * Otherwise keeps entries whose issuer *or* account contains `query`, case-insensitively.
     */
    fun filter(entries: List<FfiEntry>, query: String): List<FfiEntry> {
        val needle = query.trim()
        if (needle.isEmpty()) return entries
        return entries.filter { entry ->
            entry.issuer?.contains(needle, ignoreCase = true) == true ||
                entry.account.contains(needle, ignoreCase = true)
        }
    }
}
