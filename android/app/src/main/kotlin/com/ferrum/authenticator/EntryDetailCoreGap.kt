package com.ferrum.authenticator

/**
 * CORE GAP (reported in this sprint's hand-back): `VaultHandle` has no method to (a) update an
 * existing entry's issuer/account/note (FR-OR-3), (b) set its favorite flag or persist a new
 * order (FR-OR-2), (c) delete an entry (FR-OR-4), or (d) read a saved entry's secret/otpauth URI
 * back out for re-display as a QR code (FR-OR-5) — `FfiEntry` deliberately has no `secret` field
 * (its own doc comment: "a seed should cross this boundary only on add, import, export, or
 * show-as-QR" — but no `VaultHandle` method actually implements that fourth case yet).
 *
 * Per this sprint's task instructions, building a local-only workaround for any of these
 * (filtering a row out of the in-memory list to fake a delete, flipping `favorite` in `@State`
 * only, etc.) is deliberately not done here — none of those would survive a `listEntries()`
 * refresh, an app restart, or an export/import round trip, and would be actively misleading (e.g.
 * a user believing an account was deleted when its secret is still in the vault file).
 *
 * Instead, [ui.EntryDetailScreen] builds every one of these four actions *up to* the missing
 * call — Edit opens a real form (issuer/account/note, never the secret or generated code,
 * matching FR-OR-3's own acceptance test), Delete shows the required warning and re-authenticates
 * (FR-OR-4/FR-LK-5), the Favourite toggle attempts to persist immediately, and Show QR code
 * re-authenticates (FR-OR-5/FR-LK-5) — and each one's final step shows one of these specific
 * messages instead of pretending to succeed. This matches the equivalent iOS build for this same
 * sprint (`EntryDetailView.swift`'s own `EntryDetailCoreGap`), so neither shell quietly disables
 * the controls while the other names the gap.
 */
object EntryDetailCoreGap {
    const val EDIT =
        "Editing an account isn't available in this build yet — the vault core has no call to update " +
            "a saved entry's issuer, account name, or note."
    const val FAVORITE =
        "Marking an account as a favorite isn't available in this build yet — the vault core has no " +
            "call to update a saved entry's favorite flag."
    const val DELETE =
        "Deleting an account isn't available in this build yet — the vault core has no call to delete " +
            "a saved entry."
    const val SHOW_QR =
        "Showing this account as a QR code isn't available in this build yet — the vault core has no " +
            "way to read a saved entry's secret back out for re-display."
}
