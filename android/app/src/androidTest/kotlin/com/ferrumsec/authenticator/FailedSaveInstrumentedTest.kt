package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandleInterface
import uniffi.ferrum_ffi.validateManualEntry

/**
 * A change that could not be saved says so — "Ferrum couldn't save your vault. Nothing was
 * changed." — and what it says is true.
 *
 * Adding an account, editing or deleting one, a favourite, a new order and the next HOTP code
 * all used to answer a failed save with "This file couldn't be read.": the mapper had one
 * sentence for the core's `Io`, written for a picked file. But the shell reads picked files
 * itself; the only file the core touches in these calls is the vault, and it is writing it.
 *
 * The second half of the sentence is the core's guarantee (a call that changes the vault and
 * does not succeed leaves the vault in memory as it was before the call, and the vault file is
 * replaced whole or not at all). It is held here against the real core with a save that really
 * fails — the vault's directory made read-only, so the temporary file the save starts with
 * cannot be created — for each of the six:
 * the file is byte for byte what it was, the list is what it was, the HOTP counter has not
 * moved, and the same call goes through once the directory can be written again.
 */
@RunWith(AndroidJUnit4::class)
class FailedSaveInstrumentedTest {

    private val scratch = ScratchVault("failedsave")

    @After
    fun tearDown() {
        scratch.vaultDir.setWritable(true)
        scratch.tearDown()
    }

    private val notSaved = "Ferrum couldn't save your vault. Nothing was changed."

    private fun draft(account: String, type: FfiOtpType = FfiOtpType.TOTP, secret: String = "JBSWY3DPEHPK3PXP") = validateManualEntry(
        otpType = type,
        issuer = "Example",
        account = account,
        secretBase32 = secret,
        algorithm = FfiAlgorithm.SHA1,
        digits = 6u,
        periodSecs = if (type == FfiOtpType.TOTP) 30uL else null,
        counter = if (type == FfiOtpType.HOTP) 0uL else null,
    )

    @Test
    fun eachOfTheSixChanges_whenItsSaveFails_saysSo_andHasChangedNothing_inMemoryOrOnDisk() {
        val handle = VaultRepository(scratch.vaultFile).also { it.open(scratch.vaultKey.copyOf()) }.requireHandle()
        val alice = handle.addEntry(draft("alice"))
        // RFC 4226's secret: its codes are 755224, then 287082.
        val bob = handle.addEntry(draft("bob", FfiOtpType.HOTP, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
        assertEquals("755224", handle.generateHotpCode(bob.id).code)
        val before: List<FfiEntry> = handle.listEntries()
        val fileBefore = scratch.vaultFile.readBytes()

        val changes: List<Pair<String, (VaultHandleInterface) -> Any?>> = listOf(
            "add" to { it.addEntry(draft("carol")) },
            "edit" to { it.updateEntry(alice.id, "Example", "alice2", "a note") },
            "favourite" to { it.setFavorite(alice.id, true) },
            "reorder" to { it.reorder(listOf(bob.id, alice.id)) },
            "delete" to { it.deleteEntry(alice.id) },
            "next HOTP code" to { it.generateHotpCode(bob.id) },
        )

        assertTrue(scratch.vaultDir.setWritable(false))
        // Permission bits do not bind a privileged process; then this cannot force the failure.
        val probe = File(scratch.vaultDir, "probe")
        assumeFalse("this process can write a read-only directory", runCatching { probe.createNewFile() }.getOrDefault(false))

        for ((name, change) in changes) {
            val failure = try {
                change(handle)
                null
            } catch (e: FfiVaultException) {
                e
            }
            assertTrue("$name: the save failed as ${failure?.javaClass?.simpleName}", failure is FfiVaultException.Io)
            assertEquals(name, notSaved, FfiErrorMessages.forChangeError(failure!!))
            // "Nothing was changed":
            assertEquals("$name: the vault in memory is as it was", before, handle.listEntries())
            assertArrayEquals("$name: the vault file is byte for byte as it was", fileBefore, scratch.vaultFile.readBytes())
            assertFalse("$name: no temporary file is left", File(scratch.vaultFile.path + ".tmp").exists())
        }

        // Writable again: the handle goes on from the vault as it was before those calls. The
        // counter did not move, so the next code is the second, not the third.
        assertTrue(scratch.vaultDir.setWritable(true))
        assertEquals("287082", handle.generateHotpCode(bob.id).code)
        assertTrue(handle.setFavorite(alice.id, true).favorite)
        assertEquals("carol", handle.addEntry(draft("carol")).account)
        assertEquals(3, handle.listEntries().size)
    }

    @Test
    fun aFailedSave_isNeverAboutAFileTheUserPicked_whicheverMapperAScreenUses() {
        val io = FfiVaultException.Io("No space left on device (os error 28)")
        assertEquals(notSaved, FfiErrorMessages.forVaultError(io))
        assertEquals(notSaved, FfiErrorMessages.forChangeError(io))
        // In an import, what did not happen is an import.
        assertEquals("Ferrum couldn't save your vault. Nothing was imported.", FfiErrorMessages.forImportError(io))
        // The OS's own description is not shown.
        assertFalse(FfiErrorMessages.forVaultError(io)!!.contains("space"))
        assertEquals(notSaved, FfiErrorMessages.VAULT_NOT_SAVED)
    }

    @Test
    fun aDraftTheCoreRefuses_isNotCalledAFailedSave_andTheVaultIsAsItWas() {
        // A real refusal that is not a save and not a field over its length: a draft whose
        // secret is not Base32, handed to the core past the checks the screens make. The core
        // answers `Malformed` with a reason of its own.
        val handle = VaultRepository(scratch.vaultFile).also { it.open(scratch.vaultKey.copyOf()) }.requireHandle()
        handle.addEntry(draft("alice"))
        val before = handle.listEntries()
        val refused = draft("carol").copy(secretBase32 = "not base32 at all !!")

        val refusal = try {
            handle.addEntry(refused)
            null
        } catch (e: FfiVaultException) {
            e
        }

        assertTrue("the core refused it as ${refusal?.javaClass?.simpleName}", refusal is FfiVaultException.Malformed)
        assertEquals("Ferrum couldn't make that change. Nothing was changed.", FfiErrorMessages.forChangeError(refusal!!))
        assertEquals("nothing was changed", before, handle.listEntries())
    }

    @Test
    fun aSaveWhoseReadBackFails_isAFailedSaveToo_inTheFlowsThatChangeTheVault() {
        // The core checks what it sealed before it writes; a mismatch arrives as `Malformed`
        // with a text of the core's, nothing is written, and memory is as it was, as for `Io`.
        val readBack = FfiVaultException.Malformed(
            "the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged",
        )
        assertEquals(notSaved, FfiErrorMessages.forChangeError(readBack))
        assertEquals(FfiErrorMessages.SAVE_NOT_READ_BACK, readBack.v1)
        // In an import it is the import's failed save — from every importer, since it comes
        // from the save they share and not from any of them: it used to read "This isn't a
        // valid Ferrum vault file." for a pasted list and for another app's file too.
        assertEquals("Ferrum couldn't save your vault. Nothing was imported.", FfiErrorMessages.forImportError(readBack))

        // Any other `Malformed` in these flows is not known to be a failed save — the core can
        // refuse a draft, too — and is not called one. What is said is true whatever it was:
        // an error from one of these calls always leaves the vault as it was. And it is never
        // "isn't a valid Ferrum vault file": no file is being read.
        val unknown = FfiVaultException.Malformed("anything else the core may say")
        assertEquals("Ferrum couldn't make that change. Nothing was changed.", FfiErrorMessages.forChangeError(unknown))
        assertEquals(FfiErrorMessages.CHANGE_NOT_MADE, FfiErrorMessages.forChangeError(unknown))
        // Almost the read-back text is not the read-back text.
        assertEquals(
            FfiErrorMessages.CHANGE_NOT_MADE,
            FfiErrorMessages.forChangeError(FfiVaultException.Malformed(FfiErrorMessages.SAVE_NOT_READ_BACK + " ")),
        )
        // The same text in another variant is not a save: only the importer's own sentence.
        assertEquals(
            "This isn't a valid Aegis export file.",
            FfiErrorMessages.forImportError(FfiVaultException.AegisMalformed(FfiErrorMessages.SAVE_NOT_READ_BACK)),
        )

        // What a `Malformed` does mean in them keeps its own sentence: a field over its
        // length, text the core could not be handed, a call the core broke off.
        for (field in FieldLimits.Field.values()) {
            val refusal = FfiVaultException.Malformed(field.coreRefusal)
            assertEquals(FfiErrorMessages.forVaultError(refusal), FfiErrorMessages.forChangeError(refusal))
            assertFalse(FfiErrorMessages.forChangeError(refusal) == notSaved)
            assertFalse(FfiErrorMessages.forChangeError(refusal) == FfiErrorMessages.CHANGE_NOT_MADE)
        }
        assertEquals(FfiErrorMessages.UNUSABLE_TEXT, FfiErrorMessages.forChangeError(FfiVaultException.Malformed(Core.UNUSABLE_TEXT)))
        assertEquals("Something went wrong. Try again.", FfiErrorMessages.forChangeError(FfiVaultException.Malformed(Core.BROKE_OFF)))

        // And everything else is as the general mapper has it — a vault that locked says nothing.
        assertNull(FfiErrorMessages.forChangeError(FfiVaultException.Locked()))
        assertEquals("That account couldn't be found.", FfiErrorMessages.forChangeError(FfiVaultException.EntryNotFound()))
    }
}
