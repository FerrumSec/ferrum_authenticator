package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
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

    @Test
    fun confirmationDialog_namesTheChosenFormat_andDiffersPerFormat() {
        val otpauthText = ExportWarnings.plaintextExportConfirmation("otpauth:// list")
        val cxfText = ExportWarnings.plaintextExportConfirmation("Credential Exchange file")

        assertTrue(otpauthText.contains("otpauth:// list"))
        assertTrue(cxfText.contains("Credential Exchange file"))
        assertNotEquals(otpauthText, cxfText)
    }
}
