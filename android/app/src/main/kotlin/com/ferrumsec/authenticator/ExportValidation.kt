package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiPassphraseStrength

/**
 * FR-EX-1's passphrase rules, kept as plain, UI-independent logic so [ExportScreen] (and this
 * class's own instrumented tests) don't need a live Compose/Activity to exercise them.
 *
 * The 12-character minimum mirrors `core/ffi`'s own `MIN_EXPORT_PASSPHRASE_LEN` (verified against
 * `core/ffi/src/vault_handle.rs`) — [validate] enforces it *before* [uniffi.ferrum_ffi.VaultHandle
 * .exportToPassphrase] is ever called, so the inline error shown here is specific ("at least 12,
 * currently N") rather than waiting on the native call's own [uniffi.ferrum_ffi.FfiVaultException
 * .PassphraseTooShort] to surface a generic failure. That native check still exists and is still
 * the actually-enforced floor (defence in depth, not a reason to skip either check).
 */
object ExportValidation {

    /** Mirrors `core/ffi`'s `MIN_EXPORT_PASSPHRASE_LEN` (see this object's class doc). */
    const val MIN_PASSPHRASE_LENGTH = 12

    sealed class Error {
        data class TooShort(val got: Int, val min: Int = MIN_PASSPHRASE_LENGTH) : Error()
        object Mismatch : Error()

        /** Half an emoji in it: not text the core — or any other app — can take as a passphrase. */
        object Unusable : Error()
    }

    /** `null` means the pair is valid and ready to hand to `exportToPassphrase`. */
    fun validate(passphrase: String, confirmation: String): Error? {
        if (!UsableText.isWellFormed(passphrase)) {
            return Error.Unusable
        }
        if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
            return Error.TooShort(got = passphrase.length)
        }
        if (passphrase != confirmation) {
            return Error.Mismatch
        }
        return null
    }

    fun message(error: Error): String = when (error) {
        is Error.TooShort ->
            "Passphrase must be at least ${error.min} characters (currently ${error.got})."
        Error.Mismatch ->
            "Passphrases don't match."
        Error.Unusable ->
            UsableText.PASSPHRASE_PROBLEM
    }

    /**
     * The Export screen's first line: what the file will hold. [entryCount] is `null` when the
     * count could not be read (the core broke the read off); the sentence then does without
     * the number rather than give a wrong one.
     */
    fun summary(entryCount: Int?): String {
        val accounts = when (entryCount) {
            null -> "all your accounts"
            1 -> "all 1 account"
            else -> "all $entryCount accounts"
        }
        return "One encrypted file with $accounts. Only your passphrase can open it."
    }

    /**
     * Matches the Quar design file's own label format on `s8` ("Strong, 16 characters") — see
     * `node_1796813747062_53ehqt` on the Export artboard.
     */
    fun strengthLabel(strength: FfiPassphraseStrength, length: Int): String = when (strength) {
        FfiPassphraseStrength.TOO_SHORT -> "Too short — $MIN_PASSPHRASE_LENGTH characters minimum"
        FfiPassphraseStrength.WEAK -> "Weak, $length characters"
        FfiPassphraseStrength.FAIR -> "Fair, $length characters"
        FfiPassphraseStrength.GOOD -> "Good, $length characters"
        FfiPassphraseStrength.STRONG -> "Strong, $length characters"
    }

    /**
     * Number of filled segments out of [SEGMENT_COUNT] for the strength bar — a direct, strictly
     * increasing mapping of the enum's own ordinal (`TOO_SHORT`=0 .. `STRONG`=4), not re-derived
     * per segment. The design file's own mockup for the "Strong" state happens to show 3 filled
     * segments rather than 4 (a static illustration, not a literal fill-count spec — `STRONG`
     * reaching all 4 is the more intuitive, standard meaning for a maxed-out strength meter).
     */
    fun filledSegments(strength: FfiPassphraseStrength): Int = strength.ordinal

    const val SEGMENT_COUNT = 4
}
