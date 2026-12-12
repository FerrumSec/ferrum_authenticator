package com.ferrumsec.authenticator

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle

/**
 * An account saved **before** the length limits, with a longer name and note than an account
 * may now be given, must stay editable — and the Edit form must agree with the core about
 * exactly which edits of it are allowed.
 *
 * The core's rule (`VaultHandle.updateEntry`, `FORMAT.md` §3a): the limits are not applied to a
 * vault that is opened or saved, and an edit is refused only for a field it *changes* to
 * something over the limit; a field passed back exactly as it is stored is not looked at. The
 * form's rule is [FieldLimits.problemWithEdit]. Each case below asks both, about the same edit.
 *
 * ## The fixture
 *
 * `androidTest/assets/over_limit_vault.ferrumvault`, 7,044 bytes, SHA-256 `a724ed5c…3355459`.
 * No call of the bindings can make such a vault — every way in refuses an over-long field — so
 * it is a file: an on-device vault (format version 1, payload schema 1, no slots) written with
 * the core's `vault::seal_vault` under the key `00 01 … 1f`, holding
 *
 * - `0f0e0d0c-0b0a-4908-8706-050403020100`, TOTP: issuer `é` + 255 × `i` (256 characters),
 *   account 256 × `a`, note 4,097 × `n` — each one over its limit — secret `JBSWY3DPEHPK3PXP`;
 * - `1f1e1d1c-1b1a-4918-9716-151413121110`, TOTP: `Example` / `ordinary@example.com`.
 *
 * It is byte for byte the file the iOS tests use (`OverLimitVaultFixture.swift`), so both
 * shells are held to the same vault. If the on-device format ever changes so that it no longer
 * opens, [openTheFixture] fails and it has to be made again.
 */
@RunWith(AndroidJUnit4::class)
class OverLimitVaultInstrumentedTest {

    private val overLimitId = "0f0e0d0c-0b0a-4908-8706-050403020100"
    private val storedIssuer = "é" + "i".repeat(255)
    private val storedAccount = "a".repeat(256)
    private val storedNote = "n".repeat(4_097)

    private val vaultFile =
        File(ApplicationProvider.getApplicationContext<android.content.Context>().cacheDir, "scratch-over-limit.ferrumvault")
    private val vaultKey = ByteArray(32) { it.toByte() }
    private lateinit var handle: VaultHandle

    @Before
    fun openTheFixture() {
        val fixture = InstrumentationRegistry.getInstrumentation().context.assets
            .open("over_limit_vault.ferrumvault").use { it.readBytes() }
        vaultFile.writeBytes(fixture)
        handle = VaultHandle(vaultFile.absolutePath, vaultKey)
    }

    @After
    fun removeIt() {
        handle.close()
        vaultFile.delete()
        File(vaultFile.path + ".tmp").delete()
    }

    private fun stored(): FfiEntry = handle.listEntries().single { it.id == overLimitId }

    /** What the Edit form says about passing these three to the core, for the entry as stored. */
    private fun formProblems(entry: FfiEntry, issuer: String?, account: String, note: String?): List<String> =
        listOfNotNull(
            FieldLimits.problemWithEdit(FieldLimits.Field.ISSUER, issuer, entry.issuer),
            FieldLimits.problemWithEdit(FieldLimits.Field.ACCOUNT, account, entry.account),
            FieldLimits.problemWithEdit(FieldLimits.Field.NOTE, note, entry.note),
        )

    /** The core's answer to the same edit: `null` if it was saved, else the refused field. */
    private fun coreRefuses(issuer: String?, account: String, note: String?): FieldLimits.Field? =
        try {
            handle.updateEntry(overLimitId, issuer, account, note)
            null
        } catch (e: FfiVaultException.Malformed) {
            assertNotNull("refused, but not for a length", FieldLimits.fieldRefusedByCore(e.v1))
            FieldLimits.fieldRefusedByCore(e.v1)
        }

    @Test
    fun aVaultFromBeforeTheLimits_opens_withEveryCharacterOfItsLongFields() {
        val entry = stored()
        assertEquals(storedIssuer, entry.issuer)
        assertEquals(storedAccount, entry.account)
        assertEquals(storedNote, entry.note)
        assertEquals(256, FieldLimits.counted(FieldLimits.Field.ISSUER, entry.issuer!!))
        assertEquals(2, handle.listEntries().size)
        // It still does what an account is for.
        assertEquals(6, handle.currentCode(overLimitId).code.length)
        // As a *new* value each of the three would be refused: that is what makes them a test.
        assertEquals(FieldLimits.Field.ISSUER.tooLong, FieldLimits.problem(FieldLimits.Field.ISSUER, entry.issuer))
        assertEquals(FieldLimits.Field.ACCOUNT.tooLong, FieldLimits.problem(FieldLimits.Field.ACCOUNT, entry.account))
        assertEquals(FieldLimits.Field.NOTE.tooLong, FieldLimits.problem(FieldLimits.Field.NOTE, entry.note))
    }

    @Test
    fun openingTheEditFormAndSavingItUnchanged_isAllowedByTheFormAndByTheCore() {
        val entry = stored()
        assertEquals(emptyList<String>(), formProblems(entry, entry.issuer, entry.account, entry.note))
        assertNull(coreRefuses(entry.issuer, entry.account, entry.note))
        val after = stored()
        assertEquals(storedIssuer, after.issuer)
        assertEquals(storedAccount, after.account)
        assertEquals(storedNote, after.note)
    }

    @Test
    fun oneLongFieldCanBeShortened_whileTheOtherTwoStayAsTheyAre() {
        val entry = stored()
        // The note is brought within its limit; the issuer and the name are passed back as
        // stored, still over theirs.
        val shorterNote = "n".repeat(4_096)
        assertEquals(emptyList<String>(), formProblems(entry, entry.issuer, entry.account, shorterNote))
        assertNull(coreRefuses(entry.issuer, entry.account, shorterNote))

        val after = stored()
        assertEquals(shorterNote, after.note)
        assertEquals(storedIssuer, after.issuer)
        assertEquals(storedAccount, after.account)

        // And now that the stored note is within the limit, putting the long one back is a
        // change that makes it too long: refused by both.
        assertEquals(listOf(FieldLimits.Field.NOTE.tooLong), formProblems(after, after.issuer, after.account, storedNote))
        assertEquals(FieldLimits.Field.NOTE, coreRefuses(after.issuer, after.account, storedNote))
    }

    @Test
    fun aLongFieldThatIsChangedButStillTooLong_isRefusedByTheFormAndByTheCore_andNothingIsSaved() {
        val entry = stored()
        val stillTooLong = "A" + storedAccount.drop(1) // one character different, same length
        assertEquals(listOf(FieldLimits.Field.ACCOUNT.tooLong), formProblems(entry, entry.issuer, stillTooLong, entry.note))
        assertEquals(FieldLimits.Field.ACCOUNT, coreRefuses(entry.issuer, stillTooLong, entry.note))

        val lastLetterChanged = storedIssuer.dropLast(1) + "I" // still 256 characters
        assertEquals(listOf(FieldLimits.Field.ISSUER.tooLong), formProblems(entry, lastLetterChanged, entry.account, entry.note))
        assertEquals(FieldLimits.Field.ISSUER, coreRefuses(lastLetterChanged, entry.account, entry.note))

        val after = stored()
        assertEquals(storedIssuer, after.issuer)
        assertEquals(storedAccount, after.account)
        assertEquals(storedNote, after.note)
    }

    @Test
    fun shorteningALongFieldToExactlyItsLimit_isAllowed_byBoth() {
        val entry = stored()
        val issuerAtTheLimit = storedIssuer.dropLast(1) // é + 254 × i: 255 characters
        val accountAtTheLimit = storedAccount.dropLast(1)
        assertEquals(255, FieldLimits.counted(FieldLimits.Field.ISSUER, issuerAtTheLimit))
        assertEquals(emptyList<String>(), formProblems(entry, issuerAtTheLimit, accountAtTheLimit, entry.note))
        assertNull(coreRefuses(issuerAtTheLimit, accountAtTheLimit, entry.note))
        assertEquals(issuerAtTheLimit, stored().issuer)
        assertEquals(accountAtTheLimit, stored().account)
    }

    @Test
    fun clearingALongIssuerOrNote_isAllowed_byBoth() {
        // The form passes a blank issuer or note on as "none".
        val entry = stored()
        assertEquals(emptyList<String>(), formProblems(entry, null, entry.account, null))
        assertNull(coreRefuses(null, entry.account, null))
        assertNull(stored().issuer)
        assertNull(stored().note)
        assertEquals(storedAccount, stored().account)
    }

    @Test
    fun whyItHasToStayEditable_theVaultCannotBeBackedUpUntilTheLongFieldsAreShortened_andThenItCan() {
        // The core will not write a backup it would itself skip an account of on import
        // (`FORMAT.md` §6). So for such a vault, editing is not a nicety: shortening the long
        // fields is the only way to a backup that holds every account.
        val passphrase = "correct horse battery staple"
        val refused = try {
            handle.exportToPassphrase(passphrase)
            null
        } catch (e: FfiVaultException.Malformed) {
            e
        }
        assertNotNull("a vault with an over-long field is not exported", refused)
        assertNull(
            "that refusal is about the vault as a whole; it is not one of the four field refusals",
            FieldLimits.fieldRefusedByCore(refused!!.v1),
        )

        val entry = stored()
        val issuer = storedIssuer.dropLast(1)
        val account = storedAccount.dropLast(1)
        val note = storedNote.dropLast(1)
        assertEquals(emptyList<String>(), formProblems(entry, issuer, account, note))
        assertNull(coreRefuses(issuer, account, note))

        val backup = handle.exportToPassphrase(passphrase)
        assertTrue("and now it is", backup.size > 1_000)
    }

    @Test
    fun theOtherThingsDoneToThatAccount_stillWork() {
        // Editing is not the only save that passes over the long fields.
        assertTrue(handle.setFavorite(overLimitId, true).favorite)
        val after = stored()
        assertEquals(storedIssuer, after.issuer)
        assertEquals(storedNote, after.note)
        assertTrue(handle.entryOtpauthUri(overLimitId).startsWith("otpauth://totp/"))
    }
}
