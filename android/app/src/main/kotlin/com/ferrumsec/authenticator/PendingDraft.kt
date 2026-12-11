package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiEntryDraft

/**
 * An account that has been scanned, typed or opened from a link, and not yet saved — the thing
 * Confirm entry shows and `VaultHandle.addEntry` takes.
 *
 * This exists for what it does *not* do. The record the core hands over, [FfiEntryDraft], is a
 * generated data class: its `toString()` prints every field, the account's secret included, and
 * the generated file is not ours to change. Anything that ever formatted one — a string
 * template, an exception message, the `toString()` of whatever state object holds it — would
 * write a seed somewhere seeds must never go (I2). So the app carries a draft around inside
 * this, whose text form says nothing, and takes the record out only at the calls that need it:
 * showing its fields on Confirm entry, and handing it back to the core.
 *
 * Not a data class on purpose: no generated `toString`, no `copy`, no component functions.
 *
 * The build checks the other half ([ffi]'s type is named in very few files): see
 * `checkSeedHandling` in `app/build.gradle.kts`.
 */
class PendingDraft(internal val ffi: FfiEntryDraft) {
    override fun toString(): String = "PendingDraft(<redacted>)"
}
