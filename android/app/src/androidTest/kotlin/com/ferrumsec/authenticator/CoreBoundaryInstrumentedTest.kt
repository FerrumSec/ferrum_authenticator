package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.charset.CharacterCodingException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.FfiPassphraseStrength
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * A string that cannot cross into the core must not take the app down — whichever way it came
 * in.
 *
 * The generated binding throws `CharacterCodingException` for a Kotlin string holding half of a
 * surrogate pair, which no screen's `catch` is for. Round 1 stopped it at the four fields of an
 * account; everything else that hands the core a string was still open, some of it to anyone:
 * an `otpauth://` link from any installed app crashed Ferrum after the next unlock.
 *
 * Every way in is driven here with such a string, through the path the app itself takes
 * (`Core`, the handle `VaultRepository` hands out, `AppViewModel` for a link, the file reader),
 * and each must end in the answer that flow already has for input it cannot read.
 */
@RunWith(AndroidJUnit4::class)
class CoreBoundaryInstrumentedTest {

    private val scratch = ScratchVault("boundary")

    @After
    fun tearDown() {
        scratch.tearDown()
    }

    /** Half an emoji: a high surrogate with no low one after it. */
    private val half = "👍".substring(0, 1)
    private val key = "JBSWY3DPEHPK3PXP"

    private fun openRepository(): VaultRepository {
        scratch.writeVaultFile()
        return VaultRepository(scratch.vaultFile).also { it.open(scratch.vaultKey.copyOf()) }
    }

    private inline fun <reified E : Exception> refusal(call: () -> Any?): E {
        try {
            call()
        } catch (e: Exception) {
            assertTrue("expected ${E::class.java.simpleName}, got ${e.javaClass.name}", e is E)
            return e as E
        }
        throw AssertionError("expected ${E::class.java.simpleName}, but the call went through")
    }

    // ---- What happens without the boundary ---------------------------------------------------------------

    @Test
    fun theBindingItself_throwsAnExceptionNoScreenCatches_forEveryStringItIsHanded() {
        // The reason for everything below, on the raw handle and the raw functions.
        scratch.writeVaultFile()
        VaultHandle(scratch.vaultFile.absolutePath, scratch.vaultKey.copyOf()).use { raw ->
            assertThrows(CharacterCodingException::class.java) { raw.importPlainOtpauthList("otpauth://totp/a$half?secret=$key") }
            assertThrows(CharacterCodingException::class.java) { raw.importGoogleMigration("otpauth-migration://offline?data=$half") }
            assertThrows(CharacterCodingException::class.java) { raw.importAegis("{$half}") }
            assertThrows(CharacterCodingException::class.java) { raw.exportToPassphrase("long enough to pass $half") }
            assertThrows(CharacterCodingException::class.java) { raw.currentCode(half) }
        }
        assertThrows(CharacterCodingException::class.java) { uniffi.ferrum_ffi.parseOtpauth("otpauth://totp/a$half?secret=$key") }
        assertThrows(CharacterCodingException::class.java) { uniffi.ferrum_ffi.passphraseStrength("abc$half") }
    }

    // ---- A link from another app --------------------------------------------------------------------------

    @Test
    fun aLinkFromAnotherAppWithHalfAnEmojiInIt_isALinkThatCannotBeRead_notACrash() {
        scratch.writeVaultFile()
        scratch.setOnboardingFlag(true)
        val viewModel = scratch.newViewModel()
        // Any installed app can send this; it is held behind the Lock screen like any link.
        scratch.onMain { viewModel.handleDeepLinkUri("otpauth://totp/Example:alice$half?secret=$key&issuer=Example") }
        scratch.onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }

        // What the app does once it is unlocked. This call used to end the process.
        var opened = true
        scratch.onMain { opened = viewModel.openPendingDeepLink() }

        assertFalse(opened)
        assertEquals("This QR code isn't a valid otpauth:// link.", viewModel.deepLinkError)
        assertNull("nothing to confirm", viewModel.pendingDraft)
        assertNull("and the link is gone: it is not tried again on the next unlock", viewModel.pendingDeepLinkUri)
        assertEquals(1, viewModel.vaultRepository.requireHandle().listEntries().size)

        // A good link still opens.
        scratch.onMain {
            viewModel.dismissDeepLinkError()
            viewModel.handleDeepLinkUri("otpauth://totp/Example:bob?secret=$key&issuer=Example")
            opened = viewModel.openPendingDeepLink()
        }
        assertTrue(opened)
        assertNotNull(viewModel.pendingDraft)
    }

    // ---- A scanned code -----------------------------------------------------------------------------------

    @Test
    fun aScannedCodeWithHalfAnEmojiInIt_isACodeThatCannotBeRead_onBothScanners() {
        // Add-by-QR.
        val notALink = refusal<FfiParseException.Malformed> { Core.parseOtpauth("otpauth://totp/a$half?secret=$key") }
        assertEquals("This QR code isn't a valid otpauth:// link.", FfiErrorMessages.forParseError(notALink))
        assertEquals("a good code is still a draft", "alice", Core.parseOtpauth("otpauth://totp/alice?secret=$key").ffi.account)

        // The Google Authenticator import.
        val handle = openRepository().requireHandle()
        val notAnExport = refusal<FfiVaultException.MigrationMalformed> {
            handle.importGoogleMigration("otpauth-migration://offline?data=$half")
        }
        assertEquals("This QR code isn't a valid Google Authenticator export.", FfiErrorMessages.forVaultError(notAnExport))
        assertEquals(1, handle.listEntries().size)
    }

    // ---- A picked file ------------------------------------------------------------------------------------

    @Test
    fun aPickedFileWhoseTextHasHalfAnEmojiInIt_isAFileThatCannotBeRead() {
        val handle = openRepository().requireHandle()
        val unreadable = "{ \"$half\": 1 }"
        // Whatever reaches the handle is answered as that format's own "not a valid export".
        assertEquals(
            "This isn't a valid Aegis export file.",
            FfiErrorMessages.forVaultError(refusal<FfiVaultException.AegisMalformed> { handle.importAegis(unreadable) }),
        )
        assertEquals(
            "This isn't a valid 2FAS backup file.",
            FfiErrorMessages.forVaultError(refusal<FfiVaultException.TwoFasMalformed> { handle.importTwofas(unreadable) }),
        )
        assertEquals(
            "This isn't a valid Proton Authenticator export file.",
            FfiErrorMessages.forVaultError(refusal<FfiVaultException.ProtonMalformed> { handle.importProton(unreadable) }),
        )
        assertEquals(
            "This isn't a valid Credential Exchange (CXF) file.",
            FfiErrorMessages.forVaultError(refusal<FfiVaultException.CxfMalformed> { handle.importCxf(unreadable) }),
        )
        refusal<FfiVaultException.Malformed> { handle.importEnte("otpauth://totp/a$half?secret=$key") }
        assertEquals(1, handle.listEntries().size)
    }

    @Test
    fun noBytesAFileCanHold_decodeToTextWithHalfASurrogatePair() {
        // A file's text reaches the core as whatever its bytes decode to — and decoding never
        // produces half of a pair: every encoding of a lone surrogate (three bytes, `ED A0..BF
        // xx`, which some writers produce and which is not UTF-8) and every other malformed
        // sequence comes out as U+FFFD. So the reader has no check of its own for it. (It had
        // one, with an exception of its own that nothing could ever make it throw.) This is the
        // fact that rests on: every such three-byte sequence, alone and inside text.
        for (second in 0xA0..0xBF) {
            for (third in 0x80..0xBF) {
                val lone = byteArrayOf(0xED.toByte(), second.toByte(), third.toByte())
                for (bytes in listOf(lone, "a".toByteArray() + lone + "b".toByteArray(), lone + lone)) {
                    val text = ImportSizeLimit.readText({ ByteArrayInputStream(bytes) })
                    assertTrue("ED %02X %02X".format(second, third), UsableText.isWellFormed(text))
                    assertTrue(text.contains('\uFFFD'))
                }
            }
        }
        // Other bytes that are not UTF-8: a continuation byte alone, a sequence cut short, an
        // overlong form, a code point past the end of Unicode.
        val malformed = listOf(
            byteArrayOf(0x80.toByte()), byteArrayOf(0xF0.toByte(), 0x9F.toByte(), 0x91.toByte()),
            byteArrayOf(0xC0.toByte(), 0xAF.toByte()), byteArrayOf(0xF4.toByte(), 0x90.toByte(), 0x80.toByte(), 0x80.toByte()),
        )
        for (bytes in malformed) {
            assertTrue(UsableText.isWellFormed(ImportSizeLimit.readText({ ByteArrayInputStream(bytes) })))
        }

        // Ordinary text, emoji included, is read as it is.
        assertEquals("a👍b", ImportSizeLimit.readText({ ByteArrayInputStream("a👍b".toByteArray()) }))
        // And if a text with half a pair in it did reach a call into the core, by any road: the
        // boundary answers it as a file of that format that cannot be read — the test above.
    }

    // ---- Passphrases ---------------------------------------------------------------------------------------

    @Test
    fun aPassphraseWithHalfAnEmojiInIt_isSaidSoUnderItsField_andNeverReachesAnExportOrAnImport() {
        val passphrase = "correct horse $half battery"
        // The strength meter, called on every keystroke, used to crash here.
        assertEquals(FfiPassphraseStrength.TOO_SHORT, Core.passphraseStrength(passphrase))
        assertEquals(
            "This passphrase has a character Ferrum can't use. Delete it and try again.",
            UsableText.passphraseProblem(passphrase),
        )
        assertNull(UsableText.passphraseProblem("correct horse 👍 battery staple"))
        // The Export screen's own check refuses it before anything is sealed.
        val refused = ExportValidation.validate(passphrase, passphrase)
        assertEquals(ExportValidation.Error.Unusable, refused)
        assertEquals("This passphrase has a character Ferrum can't use. Delete it and try again.", ExportValidation.message(refused!!))

        // And if either reached the handle anyway:
        val repository = openRepository()
        val handle = repository.requireHandle()
        val export = refusal<FfiVaultException.Malformed> { handle.exportToPassphrase(passphrase) }
        // The Export screen takes every `Malformed` from an export for "the core will not write
        // this backup" and asks which accounts are in the way. For this one that would end in
        // "Ferrum couldn't write this backup." — untrue: no account is in the way and the vault
        // is fine. It is told apart first, and said about the passphrase.
        assertEquals(ExportBlockers.Explanation.UnusablePassphrase, ExportBlockers.explain(export, repository))
        assertEquals(ExportBlockers.Explanation.General, ExportBlockers.explain(repository))
        assertEquals("Ferrum couldn't write this backup.", ExportBlockers.GENERAL)
        // (The general mapper's sentence for it, which no screen reaches from an export.)
        assertEquals(
            "Something you entered has a character Ferrum can't use. Delete it and try again.",
            FfiErrorMessages.forVaultError(export),
        )
        // Any other refusal of an export still goes to the accounts, as before.
        assertEquals(
            ExportBlockers.Explanation.General,
            ExportBlockers.explain(FfiVaultException.Malformed("an entry is too large to export"), repository),
        )
        // No file was sealed with a passphrase that cannot be typed into anything.
        val import = refusal<FfiVaultException.WrongPassphrase> { handle.importFerrumvault(byteArrayOf(1, 2, 3), passphrase) }
        assertEquals("That passphrase doesn't open this file. Check it and try again.", FfiErrorMessages.forVaultError(import))
    }

    // ---- The pasted list ------------------------------------------------------------------------------------

    @Test
    fun aPastedListWithHalfAnEmojiInIt_isSaidSoUnderTheField_andIsNotImported() {
        val pasted = "otpauth://totp/Example:alice?secret=$key\notpauth://totp/Example:bob$half?secret=$key"
        assertEquals("This list has a character that can't be saved. Delete it and try again.", UsableText.listProblem(pasted))
        assertNull(UsableText.listProblem("otpauth://totp/Example:alice?secret=$key"))

        val handle = openRepository().requireHandle()
        val refused = refusal<FfiVaultException.Malformed> { handle.importPlainOtpauthList(pasted) }
        assertEquals(
            "Something you entered has a character Ferrum can't use. Delete it and try again.",
            FfiErrorMessages.forVaultError(refused),
        )
        assertEquals("not even the good line: the text never reached the core", 1, handle.listEntries().size)
    }

    // ---- Typed fields, and ids --------------------------------------------------------------------------------

    @Test
    fun theTypedEntryFields_areStoppedByTheBoundaryToo_ifAFieldEverForgets() {
        fun typed(issuer: String? = "Example", account: String = "alice", setupKey: String = key) =
            Core.validateManualEntry(FfiOtpType.TOTP, issuer, account, setupKey, FfiAlgorithm.SHA1, 6u, 30uL, null)

        refusal<FfiParseException.Malformed> { typed(issuer = "Ex$half") }
        refusal<FfiParseException.Malformed> { typed(account = "al$half") }
        assertEquals(
            "The secret key isn't valid Base32 text.",
            FfiErrorMessages.forParseError(refusal<FfiParseException.InvalidSecret> { typed(setupKey = key + half) }),
        )
        assertEquals("alice", typed().ffi.account)

        val handle = openRepository().requireHandle()
        val entry: FfiEntry = handle.listEntries().single()
        for (edit in listOf<(VaultHandleInterface) -> Any?>(
            { it.updateEntry(entry.id, "Ex$half", entry.account, null) },
            { it.updateEntry(entry.id, entry.issuer, "al$half", null) },
            { it.updateEntry(entry.id, entry.issuer, entry.account, "note $half") },
        )) {
            refusal<FfiVaultException.Malformed> { edit(handle) }
        }
        assertEquals(entry, handle.listEntries().single())
    }

    @Test
    fun anIdThatCannotBePassed_isNoEntrysId() {
        val handle = openRepository().requireHandle()
        val calls = listOf<(VaultHandleInterface) -> Any?>(
            { it.currentCode(half) },
            { it.nextCode(half) },
            { it.generateHotpCode(half) },
            { it.deleteEntry(half) },
            { it.setFavorite(half, true) },
            { it.entryOtpauthUri(half) },
            { it.reorder(listOf(half)) },
        )
        for (call in calls) {
            assertEquals(
                "That account couldn't be found.",
                FfiErrorMessages.forVaultError(refusal<FfiVaultException.EntryNotFound> { call(handle) }),
            )
        }
        assertEquals(1, handle.listEntries().size)
    }

    // ---- Search ------------------------------------------------------------------------------------------------

    @Test
    fun search_doesNotReachTheCore_andTakesAnyText() {
        val handle = openRepository().requireHandle()
        val entries = handle.listEntries()
        assertEquals(emptyList<FfiEntry>(), CodeListSearch.filter(entries, "al$half"))
        assertEquals(entries, CodeListSearch.filter(entries, "ali"))
    }

    // ---- The app cannot lock the handle behind the session's back ------------------------------------------------

    @Test
    fun theHandleTheAppIsGiven_isTheGuardedOne_andCannotBeLockedFromAScreen() {
        val repository = openRepository()
        val handle = repository.requireHandle()
        assertFalse("screens are never handed the raw handle", handle is VaultHandle)
        assertThrows(UnsupportedOperationException::class.java) { handle.lock() }
        // ...and the vault is still open and answering.
        assertTrue(repository.isOpen())
        assertEquals(1, handle.listEntries().size)
        val seenInRead = repository.read(whenLocked = null, whenBrokenOff = { null }) { it }
        assertFalse(seenInRead is VaultHandle)
        repository.lock()
    }

    @Test
    fun wellFormedText_isRecognised_andSoIsEveryWayOfNotBeingIt() {
        for (fine in listOf("", "plain", "👍", "a👍b東é", "\u0000", "é")) assertTrue(UsableText.isWellFormed(fine))
        val low = "👍".substring(1)
        for (broken in listOf(half, low, "a$half", "${low}a", low + half, "a${half}b", half + half)) {
            assertFalse(UsableText.isWellFormed(broken))
        }
        // The file under the scratch directory is untouched by any of this.
        assertFalse(File(scratch.vaultDir, "never-written").exists())
    }
}
