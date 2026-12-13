package com.ferrumsec.authenticator

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.parseOtpauth
import uniffi.ferrum_ffi.validateManualEntry

/**
 * What the user is told when the **core** refuses a text for its length — the ways in that are
 * not a typed field (a scanned code, a link from another app), and the last line of defence
 * behind the fields that are.
 *
 * The core has no error of its own for this: the refusal is `Malformed`, carrying one of four
 * fixed texts, and [FfiErrorMessages] recognises them by exact match. That makes the match the
 * thing that can silently break — reword one of the texts in the core and a perfectly good code
 * with a long name is back to "isn't a valid otpauth:// link". So every case here goes through
 * the **real core**, by the real call, and asserts the sentence the user ends up with: a change
 * of wording in the core fails these tests, not a user.
 */
@RunWith(AndroidJUnit4::class)
class LengthRefusalMessagesInstrumentedTest {

    private val key = "JBSWY3DPEHPK3PXP"
    private val vaultFile = File(ApplicationProvider.getApplicationContext<android.content.Context>().cacheDir, "scratch-length-refusals.ferrumvault")
    private lateinit var handle: VaultHandle

    @Before
    fun openAScratchVault() {
        vaultFile.delete()
        handle = VaultHandle(vaultFile.absolutePath, ByteArray(32) { 0x5A })
    }

    @After
    fun closeIt() {
        handle.close()
        vaultFile.delete()
        File(vaultFile.path + ".tmp").delete()
    }

    private fun parseRefusal(call: () -> Any?): FfiParseException.Malformed =
        try {
            call()
            throw AssertionError("the core took it")
        } catch (e: FfiParseException.Malformed) {
            e
        }

    private fun vaultRefusal(call: () -> Any?): FfiVaultException.Malformed =
        try {
            call()
            throw AssertionError("the core took it")
        } catch (e: FfiVaultException.Malformed) {
            e
        }

    private fun typed(issuer: String? = "Example", account: String = "alice@example.com", secret: String = key): FfiEntryDraft =
        validateManualEntry(
            otpType = FfiOtpType.TOTP,
            issuer = issuer,
            account = account,
            secretBase32 = secret,
            algorithm = FfiAlgorithm.SHA1,
            digits = 6u,
            periodSecs = 30UL,
            counter = null,
        )

    // --- A scanned code or a link ---------------------------------------------------------------------

    @Test
    fun aScannedCodeWithANameOrKeyOverTheLimit_isToldWhichOne_notThatItIsNotALink() {
        val longAccount = parseRefusal { parseOtpauth("otpauth://totp/${"a".repeat(256)}?secret=$key") }
        assertEquals("the account name is longer than 255 characters", longAccount.v1)
        assertEquals(
            "This code's account name is too long for Ferrum (255 characters at most).",
            FfiErrorMessages.forParseError(longAccount),
        )

        val longIssuer = parseRefusal { parseOtpauth("otpauth://totp/alice?secret=$key&issuer=${"i".repeat(256)}") }
        assertEquals("the issuer is longer than 255 characters", longIssuer.v1)
        assertEquals(
            "This code's issuer is too long for Ferrum (255 characters at most).",
            FfiErrorMessages.forParseError(longIssuer),
        )

        // 1,026 Base32 characters are 641 bytes: one more than a secret may be.
        val longSecret = parseRefusal { parseOtpauth("otpauth://totp/alice?secret=${"A".repeat(1_026)}") }
        assertEquals("the secret is longer than 1,024 Base32 characters (640 bytes)", longSecret.v1)
        assertEquals(
            "This code's secret key is too long for Ferrum (1,024 characters at most).",
            FfiErrorMessages.forParseError(longSecret),
        )
    }

    @Test
    fun aCodeExactlyAtTheLimits_isADraft() {
        // The control for the test above: it is the 256th character that is refused.
        val draft = parseOtpauth("otpauth://totp/${"a".repeat(255)}?secret=${"A".repeat(1_024)}&issuer=${"i".repeat(255)}")
        assertEquals(255, draft.account.length)
        assertEquals(255, draft.issuer?.length)
        // Counted in characters, not bytes or UTF-16 units: 255 emoji in the label.
        val emoji = parseOtpauth("otpauth://totp/${"%F0%9F%91%8D".repeat(255)}?secret=$key")
        assertEquals("👍".repeat(255), emoji.account)
        val oneMore = parseRefusal { parseOtpauth("otpauth://totp/${"%F0%9F%91%8D".repeat(256)}?secret=$key") }
        assertEquals(FieldLimits.Field.ACCOUNT.coreRefusal, oneMore.v1)
    }

    @Test
    fun aTypedEntryTheCoreRefusesForItsLength_getsTheSameThreeTexts() {
        // Manual entry stops these under the field (`FieldLimitsInstrumentedTest`); this is what
        // the core says if one reaches it anyway.
        assertEquals(FieldLimits.Field.ISSUER.coreRefusal, parseRefusal { typed(issuer = "i".repeat(256)) }.v1)
        assertEquals(FieldLimits.Field.ACCOUNT.coreRefusal, parseRefusal { typed(account = "a".repeat(256)) }.v1)
        assertEquals(FieldLimits.Field.SECRET.coreRefusal, parseRefusal { typed(secret = "A".repeat(1_026)) }.v1)
    }

    // --- Saving and editing ---------------------------------------------------------------------------

    @Test
    fun anEditTheCoreRefusesForItsLength_isToldWhichField_notThatAFileIsInvalid() {
        val saved = handle.addEntry(typed())

        val longIssuer = vaultRefusal { handle.updateEntry(saved.id, "i".repeat(256), saved.account, null) }
        assertEquals("the issuer is longer than 255 characters", longIssuer.v1)
        assertEquals("The issuer is too long for Ferrum (255 characters at most).", FfiErrorMessages.forVaultError(longIssuer))

        val longAccount = vaultRefusal { handle.updateEntry(saved.id, saved.issuer, "a".repeat(256), null) }
        assertEquals("the account name is longer than 255 characters", longAccount.v1)
        assertEquals("The account name is too long for Ferrum (255 characters at most).", FfiErrorMessages.forVaultError(longAccount))

        val longNote = vaultRefusal { handle.updateEntry(saved.id, saved.issuer, saved.account, "n".repeat(4_097)) }
        assertEquals("the note is longer than 4,096 characters", longNote.v1)
        assertEquals("The note is too long for Ferrum (4,096 characters at most).", FfiErrorMessages.forVaultError(longNote))

        // Nothing was changed by any of the three.
        val after = handle.listEntries().single()
        assertEquals(saved.issuer, after.issuer)
        assertEquals(saved.account, after.account)
        assertEquals(null, after.note)
    }

    @Test
    fun anEditAtTheLimits_isSaved_andTheFieldsAgree() {
        val saved = handle.addEntry(typed())
        // In emoji, so that "characters" cannot be mistaken for UTF-16 units: these three are
        // 510, 510 and 8,192 of those.
        val issuer = "👍".repeat(255)
        val account = "東".repeat(255)
        val note = "👍".repeat(4_096)
        assertEquals(null, FieldLimits.problemWithEdit(FieldLimits.Field.ISSUER, issuer, saved.issuer))
        assertEquals(null, FieldLimits.problemWithEdit(FieldLimits.Field.ACCOUNT, account, saved.account))
        assertEquals(null, FieldLimits.problemWithEdit(FieldLimits.Field.NOTE, note, saved.note))

        val edited = handle.updateEntry(saved.id, issuer, account, note)
        assertEquals(issuer, edited.issuer)
        assertEquals(account, edited.account)
        assertEquals(note, edited.note)

        // One more character of each is refused by the field and by the core alike.
        for ((field, text) in listOf(
            FieldLimits.Field.ISSUER to issuer + "👍",
            FieldLimits.Field.ACCOUNT to account + "東",
            FieldLimits.Field.NOTE to note + "👍",
        )) {
            assertEquals(field.tooLong, FieldLimits.problemWithEdit(field, text, "something else"))
        }
        assertEquals(FieldLimits.Field.ISSUER.coreRefusal, vaultRefusal { handle.updateEntry(saved.id, issuer + "👍", account, note) }.v1)
        assertEquals(FieldLimits.Field.ACCOUNT.coreRefusal, vaultRefusal { handle.updateEntry(saved.id, issuer, account + "東", note) }.v1)
        assertEquals(FieldLimits.Field.NOTE.coreRefusal, vaultRefusal { handle.updateEntry(saved.id, issuer, account, note + "👍") }.v1)
    }

    @Test
    fun aDraftTheCoreRefusesToSaveForItsLength_isToldWhichField() {
        // No screen can hand `addEntry` such a draft — both ways of making one have refused it
        // already — so it is built here by hand, to see the fourth text come out of the vault.
        val draft = typed()

        val longSecret = vaultRefusal { handle.addEntry(draft.copy(secretBase32 = "A".repeat(1_026))) }
        assertEquals("the secret is longer than 1,024 Base32 characters (640 bytes)", longSecret.v1)
        assertEquals("The secret key is too long for Ferrum (1,024 characters at most).", FfiErrorMessages.forVaultError(longSecret))

        val longAccount = vaultRefusal { handle.addEntry(draft.copy(account = "a".repeat(256))) }
        assertEquals(FieldLimits.Field.ACCOUNT.coreRefusal, longAccount.v1)
        val longIssuer = vaultRefusal { handle.addEntry(draft.copy(issuer = "i".repeat(256))) }
        assertEquals(FieldLimits.Field.ISSUER.coreRefusal, longIssuer.v1)

        assertTrue("nothing was saved", handle.listEntries().isEmpty())
    }

    // --- Everything else stays as it was --------------------------------------------------------------

    @Test
    fun anyOtherMalformed_keepsItsGeneralSentence() {
        val notALink = parseRefusal { parseOtpauth("not a url at all") }
        assertEquals("This QR code isn't a valid otpauth:// link.", FfiErrorMessages.forParseError(notALink))

        assertEquals(
            "This isn't a valid Ferrum vault file.",
            FfiErrorMessages.forVaultError(FfiVaultException.Malformed("not a vault file: it is not valid JSON (line 1, column 1)")),
        )
        // Only the exact text is a length refusal — not one that contains it or resembles it.
        for (field in FieldLimits.Field.values()) {
            for (nearMiss in listOf(field.coreRefusal + " ", field.coreRefusal.uppercase(), "line 3: " + field.coreRefusal, "")) {
                assertEquals(
                    "This QR code isn't a valid otpauth:// link.",
                    FfiErrorMessages.forParseError(FfiParseException.Malformed(nearMiss)),
                )
                assertEquals(
                    "This isn't a valid Ferrum vault file.",
                    FfiErrorMessages.forVaultError(FfiVaultException.Malformed(nearMiss)),
                )
            }
        }
    }

    @Test
    fun noSentence_isTheCoresText_orCarriesAnythingFromThePayload() {
        // I2: the payload is compared, never shown. A message is one of this app's own fixed
        // sentences whatever the payload holds — including a payload that looks like a secret.
        val planted = "PLANTED-JBSWY3DPEHPK3PXP-otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"
        assertFalse(FfiErrorMessages.forParseError(FfiParseException.Malformed(planted)).contains("PLANTED"))
        assertFalse(FfiErrorMessages.forVaultError(FfiVaultException.Malformed(planted))!!.contains("PLANTED"))

        val sentences = mutableSetOf<String>()
        for (field in FieldLimits.Field.values()) {
            val forACode = FfiErrorMessages.forParseError(FfiParseException.Malformed(field.coreRefusal))
            val forAnAccount = FfiErrorMessages.forVaultError(FfiVaultException.Malformed(field.coreRefusal))!!
            for (sentence in listOf(forACode, forAnAccount)) {
                assertNotEquals(field.coreRefusal, sentence)
                assertFalse("\"$sentence\" quotes the core", sentence.contains(field.coreRefusal))
                assertTrue(sentence.endsWith("."))
                sentences += sentence
            }
            assertTrue(forACode.startsWith("This code's "))
        }
        assertEquals("eight distinct sentences: four fields, said of a code and of an account", 8, sentences.size)
    }

    // --- An import: skipped, and said so, in the core's own fixed words ------------------------------

    @Test
    fun anOverLongRecordInAnImport_isSkippedAndNamed_withoutItsText() {
        // An import has no fields to explain anything under. A record over a limit is left out
        // by the core and listed with its reason, which the Import screens show as the core
        // gives it (`ImportResultFormatting`) — fixed text, with the line or record it is about.
        val longName = "a".repeat(256)
        val list = handle.importPlainOtpauthList(
            "otpauth://totp/$longName?secret=$key\notpauth://totp/Example:alice?secret=$key\n",
        )
        assertEquals(1u, list.outcome.imported.added)
        assertEquals(1, list.badLines.size)
        assertEquals(
            "Line 1: the account name is longer than 255 characters",
            ImportResultFormatting.badLineDescription(list.badLines.single()),
        )

        val aegis = """
            { "version": 1, "header": { "slots": null, "params": null },
              "db": { "version": 3, "entries": [
                { "type": "totp", "name": "bob", "issuer": "Aegis", "note": "${"n".repeat(4_097)}",
                  "info": { "secret": "$key", "algo": "SHA1", "digits": 6, "period": 30 } }
              ] } }
        """.trimIndent()
        val result = handle.importAegis(aegis)
        assertEquals(0u, result.outcome.imported.added)
        assertEquals(1, result.skipped.size)
        val row = ImportResultFormatting.skippedWarningDescription(result.skipped.single())
        assertTrue("\"${row.take(80)}\"", row.endsWith(": the note is longer than 4,096 characters"))
        assertFalse("the over-long text itself is not shown", row.contains("n".repeat(100)))
        assertTrue("a row is a line, not the record", row.length < 200)

        assertEquals("only the one good line came in", listOf("alice"), handle.listEntries().map { it.account })
    }
}
