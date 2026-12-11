package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiVaultException

/**
 * S6's new [FfiVaultException] variants (CXF/Aegis/2FAS/Proton import errors), mapped through
 * [FfiErrorMessages.forVaultError] — same "every variant gets a distinct, specific, non-blank
 * message" discipline as [FfiParsingErrorMappingInstrumentedTest], and the same I2 non-
 * interpolation requirement: none of these messages may echo the exception's own `v1` diagnostic
 * payload (which, for a malformed-file case, could be an arbitrary fragment of the picked file).
 */
@RunWith(AndroidJUnit4::class)
class FfiVaultErrorMessagesInstrumentedTest {

    @Test
    fun everyS6VaultErrorVariant_mapsToADistinctNonBlankMessage() {
        val cases: List<FfiVaultException> = listOf(
            FfiVaultException.CxfMalformed("some diagnostic fragment from the file"),
            FfiVaultException.AegisMalformed("some diagnostic fragment from the file"),
            FfiVaultException.AegisEncrypted(),
            FfiVaultException.TwoFasMalformed("some diagnostic fragment from the file"),
            FfiVaultException.TwoFasEncrypted(),
            FfiVaultException.ProtonMalformed("some diagnostic fragment from the file"),
            FfiVaultException.ProtonUnsupportedVersion(99UL),
            FfiVaultException.ProtonPasswordProtected(),
        )

        val messages = cases.map { error ->
            val message = FfiErrorMessages.forVaultError(error)!!
            assertFalse("message for ${error.javaClass.simpleName} must not be blank", message.isBlank())
            // I2: never echo a `v1` diagnostic payload (could be a secret-bearing fragment of the
            // picked file) into a user-facing message.
            assertFalse(
                "message for ${error.javaClass.simpleName} must not leak its v1 diagnostic payload",
                message.contains("some diagnostic fragment from the file"),
            )
            message
        }

        assertEquals(
            "every S6 FfiVaultException variant must map to a distinct message",
            cases.size,
            messages.toSet().size,
        )
    }

    @Test
    fun aegisEncrypted_and_twoFasEncrypted_eachNameTheirOwnApp_notAGenericEncryptedMessage() {
        val aegisMessage = FfiErrorMessages.forVaultError(FfiVaultException.AegisEncrypted())!!
        val twoFasMessage = FfiErrorMessages.forVaultError(FfiVaultException.TwoFasEncrypted())!!

        assertFalse(aegisMessage == twoFasMessage)
        assert(aegisMessage.contains("Aegis"))
        assert(twoFasMessage.contains("2FAS"))
    }

    @Test
    fun notApplicableForHotp_mapsToANonBlankFixedMessage() {
        // FR-CD-4 (nextCode): closes the one `when (error)` branch newly required by
        // `VaultHandle.nextCode`'s `FfiVaultException.NotApplicableForHotp`. `NextCodePreview`'s
        // TOTP-only gate means shell code should never actually trigger this for a saved entry,
        // but the mapper must still have a fixed, non-blank message for it rather than an
        // unhandled branch.
        val message = FfiErrorMessages.forVaultError(FfiVaultException.NotApplicableForHotp())!!
        assertFalse(message.isBlank())
    }

    @Test
    fun notApplicableForTotp_mapsToANonBlankFixedMessage() {
        // FR-AC-4 (generateHotpCode): closes the `when (error)` branch newly required by
        // `VaultHandle.generateHotpCode`'s `FfiVaultException.NotApplicableForTotp` — thrown only
        // if shell code mistakenly calls it on a TOTP entry, but the mapper must still have a
        // fixed, non-blank message for it rather than an unhandled branch.
        val message = FfiErrorMessages.forVaultError(FfiVaultException.NotApplicableForTotp())!!
        assertFalse(message.isBlank())
    }

    @Test
    fun aLockedVault_isNotAnError_andHasNoMessage() {
        // The vault locked before or during the call. Nothing happened, the Lock screen is what
        // the user sees, and there is nothing to tell them: every caller shows what it is
        // given, and for this it is given nothing.
        assertNull(FfiErrorMessages.forVaultError(FfiVaultException.Locked()))
    }

    @Test
    fun everyOtherVaultError_hasAMessage_andNoneOfThemIsEmpty() {
        // Locked is the only variant that says nothing. A second `null` (or a blank) would be a
        // real failure shown to nobody.
        val others: List<FfiVaultException> = listOf(
            FfiVaultException.Io("x"), FfiVaultException.Malformed("x"),
            FfiVaultException.UnsupportedFormat(""), FfiVaultException.UnsupportedVersion(9u),
            FfiVaultException.UnsupportedCipher(""), FfiVaultException.NoPassphraseSlot(),
            FfiVaultException.Tampered(), FfiVaultException.WrongPassphrase(), FfiVaultException.Kdf("x"),
            FfiVaultException.InvalidKeyLength(31u), FfiVaultException.EntryNotFound(),
            FfiVaultException.CodeGeneration("x"), FfiVaultException.NotApplicableForHotp(),
            FfiVaultException.NotApplicableForTotp(), FfiVaultException.PassphraseTooShort(12u, 3u),
            FfiVaultException.MigrationMalformed("x"), FfiVaultException.MigrationWrongScheme(""),
            FfiVaultException.MigrationMissingData(), FfiVaultException.MigrationInvalidBase64(""),
            FfiVaultException.MigrationInvalidProtobuf("x"), FfiVaultException.CxfMalformed("x"),
            FfiVaultException.AegisMalformed("x"), FfiVaultException.AegisEncrypted(),
            FfiVaultException.TwoFasMalformed("x"), FfiVaultException.TwoFasEncrypted(),
            FfiVaultException.ProtonMalformed("x"), FfiVaultException.ProtonUnsupportedVersion(7UL),
            FfiVaultException.ProtonPasswordProtected(),
        )
        for (error in others) {
            val message = FfiErrorMessages.forVaultError(error)
            assertFalse("${error.javaClass.simpleName} must say something", message.isNullOrBlank())
        }
    }

    @Test
    fun theFourVaultErrorsWhosePayloadIsNowAlwaysEmpty_readAsWholeSentences() {
        // The core no longer says what a file had for a format, a cipher or a scheme: those
        // payloads are always "". A message built around one would read as `'' isn't supported`.
        val emptied: List<FfiVaultException> = listOf(
            FfiVaultException.UnsupportedFormat(""),
            FfiVaultException.UnsupportedCipher(""),
            FfiVaultException.MigrationWrongScheme(""),
            FfiVaultException.MigrationInvalidBase64(""),
        )
        for (error in emptied) {
            val message = FfiErrorMessages.forVaultError(error)!!
            assertWholeSentence(error.javaClass.simpleName, message)
        }
    }

    private fun assertWholeSentence(what: String, message: String) {
        assertTrue("$what: ends as a sentence", message.endsWith("."))
        for (hole in listOf("''", "\"\"", "()", "  ", " .", " ,", ": .", "null")) {
            assertFalse("$what: \"$message\" has a hole where a value used to go ($hole)", message.contains(hole))
        }
        assertFalse("$what: shows a bare capped number", message.contains("100000"))
    }

    @Test
    fun protonPasswordProtected_namesProton_distinctFromProtonUnsupportedVersion() {
        val passwordMessage = FfiErrorMessages.forVaultError(FfiVaultException.ProtonPasswordProtected())!!
        val versionMessage = FfiErrorMessages.forVaultError(FfiVaultException.ProtonUnsupportedVersion(7UL))!!

        assertFalse(passwordMessage == versionMessage)
        assert(passwordMessage.contains("Proton"))
        assert(versionMessage.contains("Proton"))
    }
}
