package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * FR-EX-3's "explicit warning that is distinct from the encrypted export's warning" — a plain
 * assertion on [ExportWarnings]'s own constants, not an eyeballed comparison of two Compose files.
 */
@RunWith(AndroidJUnit4::class)
class ExportWarningsInstrumentedTest {

    @Test
    fun plaintextWarning_isDistinctFromEncryptedWarning() {
        assertNotEquals(ExportWarnings.ENCRYPTED_EXPORT_WARNING, ExportWarnings.PLAINTEXT_EXPORT_WARNING_TITLE)
        assertNotEquals(ExportWarnings.ENCRYPTED_EXPORT_WARNING, ExportWarnings.PLAINTEXT_EXPORT_WARNING_BODY)
    }

    @Test
    fun plaintextWarning_isAboutTheFileBeingReadable_notAboutLosingAPassphrase() {
        val combined = ExportWarnings.PLAINTEXT_EXPORT_WARNING_TITLE + " " + ExportWarnings.PLAINTEXT_EXPORT_WARNING_BODY
        assertTrue(combined.contains("NOT encrypted"))
        assertTrue(combined.contains("Anyone who gets"))
        // The encrypted export's warning is specifically about an *unrecoverable passphrase* —
        // the plaintext warning must not be a reworded copy of that same concern, since there is
        // no passphrase at all in this flow.
        assertFalse(combined.contains("passphrase"))
    }

    @Test
    fun encryptedWarning_isAboutLosingThePassphrase_notFileReadability() {
        assertTrue(ExportWarnings.ENCRYPTED_EXPORT_WARNING.contains("passphrase"))
        assertFalse(ExportWarnings.ENCRYPTED_EXPORT_WARNING.contains("NOT encrypted"))
    }

    // --- The screen-lock notices (wording approved by the owner, 2026-12-11) --------------------------

    @Test
    fun theExportScreensBackupNote_isTheApprovedSentence_asInTheDesignFile() {
        // Quar `s8_backup_note`. It names the three ways the key is lost — the third is the one
        // nobody expects, and the reason the note exists.
        assertEquals(
            "A backup is the only way to get your accounts back if this phone is lost, reset, or its screen lock is removed.",
            ExportWarnings.BACKUP_IS_THE_ONLY_WAY_BACK,
        )
        assertNotEquals(ExportWarnings.ENCRYPTED_EXPORT_WARNING, ExportWarnings.BACKUP_IS_THE_ONLY_WAY_BACK)
    }

    @Test
    fun theLockSetupStepsNotice_isTheApprovedSentence() {
        assertEquals(
            "If you remove this phone's screen lock, Ferrum can no longer open your vault. Keep a backup.",
            com.ferrumsec.authenticator.ui.OnboardingCopy.SCREEN_LOCK_NOTICE,
        )
    }

    @Test
    fun confirmationDialog_namesTheChosenFormat_andDiffersPerFormat() {
        val otpauthText = ExportWarnings.plaintextExportConfirmation("otpauth:// list")
        val cxfText = ExportWarnings.plaintextExportConfirmation("Credential Exchange file")

        assertTrue(otpauthText.contains("otpauth:// list"))
        assertTrue(cxfText.contains("Credential Exchange file"))
        assertNotEquals(otpauthText, cxfText)
    }
}
