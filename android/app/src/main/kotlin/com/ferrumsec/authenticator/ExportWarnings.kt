package com.ferrumsec.authenticator

/**
 * FR-EX-1's and FR-EX-3's warning copy, as plain constants rather than string literals buried
 * inside [ui.ExportScreen]/[ui.PlaintextExportScreen] — so this sprint's "distinct wording" claim
 * (an encrypted export's "can't recover this passphrase" warning vs. a plaintext export's "this
 * file is NOT encrypted" warning are about two different risks, not the same warning reworded) is
 * something a test can actually assert, not just eyeball in two Compose files.
 */
object ExportWarnings {

    /** `s8`'s "Warning" card (encrypted `.ferrumvault` export, FR-EX-1): about losing the passphrase. */
    const val ENCRYPTED_EXPORT_WARNING =
        "Ferrum cannot recover this passphrase.\nKeep it in your password manager."

    /**
     * `s8`'s "Backup is the only way back" note (Quar node `s8_backup_note`; wording approved by
     * the owner): why to export at all. The vault key lives in this phone's secure hardware and
     * is lost with the phone, with a reset — and with the screen lock, which is the case nobody
     * expects: removing it makes the platform destroy the key, and the vault can then never be
     * opened again. The onboarding step that sets up the lock says the same from the other
     * side (`ui.OnboardingCopy.SCREEN_LOCK_NOTICE`).
     */
    const val BACKUP_IS_THE_ONLY_WAY_BACK =
        "A backup is the only way to get your accounts back if this phone is lost, reset, or its " +
            "screen lock is removed."

    /** FR-EX-3 (plaintext export): about the file itself being readable, with no passphrase at all. */
    const val PLAINTEXT_EXPORT_WARNING_TITLE = "This file is NOT encrypted."
    const val PLAINTEXT_EXPORT_WARNING_BODY =
        "Anyone who gets this file can see every one of your accounts and generate their codes. " +
            "Only use this to move accounts to another app you trust, and delete the file afterwards."

    /** The second, explicit-tap confirmation dialog's body — distinct from both warnings above. */
    fun plaintextExportConfirmation(formatLabel: String): String =
        "This $formatLabel file will contain every account's secret in plain text, readable by " +
            "anyone who gets it. This cannot be undone once you share or store the file."
}
