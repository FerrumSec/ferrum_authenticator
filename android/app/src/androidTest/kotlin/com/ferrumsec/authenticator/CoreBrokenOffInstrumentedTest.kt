package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.LockScreenCopy
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Modifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.FfiPassphraseStrength
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.InternalException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.VaultHandleInterface
import uniffi.ferrum_ffi.validateManualEntry

/**
 * A panic inside the core must not close the app — from any call — and must not be heard from
 * either: one fixed sentence where it happened, the screen where it was, the vault still
 * unlocked, the next call made as usual, and **nothing of the panic's text anywhere** (owner's
 * decision of 2026-12-13, "say so, stay open").
 *
 * A panic arrives as the binding's own `InternalException`, which is not one of the core's
 * errors and which no screen catches. Until this round only unlock and the imports dealt with
 * it; add, edit, delete, favourite, show QR, reorder, next HOTP code, both exports, the
 * export-blocker lookup, the codes on the list and on Entry detail, scan, link and manual entry
 * all closed the app. Now there is one rule, in one place (`CoreBoundary.kt`), and it is tested
 * in three ways here:
 *
 * 1. **The rule itself, for every call there is** — every method of the handle's interface,
 *    found by reflection, over a core that breaks every call off; and every free function. A
 *    method the core gains is covered the day it is added.
 * 2. **Every kind of call site** — on a real vault, with one call at a time breaking off, each
 *    made the way its screen makes it (the same repository call, the same mapper). The suite
 *    does not drive composables, so "the way its screen makes it" is the call and the mapping;
 *    what the screen does with the sentence is one assignment to the state it already shows
 *    failures in.
 * 3. **Nothing of the text** — in what is thrown onward, in any sentence, in this process's
 *    log.
 *
 * The real core cannot be made to panic, so there is no live check of this on the emulator:
 * these doubles raise the binding's exception where the core would (`BrokenCore.kt`).
 */
@RunWith(AndroidJUnit4::class)
class CoreBrokenOffInstrumentedTest {

    private val scratch = ScratchVault("brokenoff")
    private val vaults = mutableListOf<BreakableVault>()

    @After
    fun tearDown() {
        CoreFreeFunctions.restore()
        scratch.tearDown()
    }

    private val sentence = "Something went wrong. Try again."
    private val key = "JBSWY3DPEHPK3PXP"

    private fun draft(account: String, type: FfiOtpType = FfiOtpType.TOTP, secret: String = key): FfiEntryDraft = validateManualEntry(
        otpType = type,
        issuer = "Example",
        account = account,
        secretBase32 = secret,
        algorithm = FfiAlgorithm.SHA1,
        digits = 6u,
        periodSecs = if (type == FfiOtpType.TOTP) 30uL else null,
        counter = if (type == FfiOtpType.HOTP) 0uL else null,
    )

    /** An unlocked app over a real vault whose calls can be made to break off: alice (TOTP) and bob (HOTP). */
    private fun unlocked(): Pair<AppViewModel, BreakableVault> {
        VaultHandle(scratch.vaultFile.absolutePath, scratch.vaultKey.copyOf()).use { vault ->
            vault.addEntry(draft("alice"))
            // RFC 4226's own secret: its first two codes are 755224 and 287082.
            vault.addEntry(draft("bob", FfiOtpType.HOTP, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
        }
        scratch.setOnboardingFlag(true)
        val repository = VaultRepository(
            scratch.vaultFile,
            openHandle = { path, vaultKey -> BreakableVault(path, vaultKey).also { vaults += it } },
        )
        val viewModel = scratch.newViewModel(repository = repository)
        scratch.onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        return viewModel to vaults.last()
    }

    private fun AppViewModel.entries(): List<FfiEntry> = vaultRepository.requireHandle().listEntries()
    private fun AppViewModel.entry(account: String): FfiEntry = entries().single { it.account == account }

    /**
     * What a screen does with a call that changes or reads the vault: on the main thread, in the
     * session, off the main thread for the call itself — and the sentence its `catch` would
     * show, by [mapper]. `null` if the call went through (or the mapper has nothing to say).
     */
    private fun <T> AppViewModel.sentenceFor(
        mapper: (FfiVaultException) -> String?,
        call: suspend (VaultHandleInterface) -> T,
    ): Pair<T?, String?> = runBlocking(Dispatchers.Main) {
        withTimeout(30_000) {
            try {
                vaultRepository.inSession { handle -> call(handle) } to null
            } catch (e: FfiVaultException) {
                assertNothingOfThePanicIn(e)
                null to mapper(e)
            }
        }
    }

    private fun assertNothingOfThePanicIn(thrown: Throwable) {
        val said = Panic.everythingSaidBy(thrown)
        for (piece in listOf(Panic.MARKER, "panicked", "alice@example.com", "lib.rs")) {
            assertFalse("\"$piece\" of the panic's text is in what was thrown onward", said.contains(piece))
        }
        assertNull("the binding's exception is not passed on as a cause", thrown.cause)
        assertFalse(thrown is InternalException)
    }

    private fun assertStillOpenAndUnchanged(viewModel: AppViewModel, before: List<FfiEntry>, what: String) {
        assertFalse("$what: the app is still unlocked", viewModel.isLocked)
        assertTrue("$what: the vault is still open", viewModel.vaultRepository.isOpen())
        assertNull("$what: no verdict on the vault", viewModel.vaultUnopenable)
        assertEquals("$what: the vault is as it was", before, viewModel.entries())
    }

    // ---- 1. The rule, for every call there is ------------------------------------------------------------

    @Test
    fun everyMethodOfTheHandle_brokenOff_endsAsTheOneStandIn_withNothingOfThePanicInIt() {
        val guarded = GuardedVault(CoreThatBreaksEveryCallOff)
        val methods = VaultHandleInterface::class.java.declaredMethods
            .filter { !it.isSynthetic && !Modifier.isStatic(it.modifiers) }
        // The interface as it is today; more is fine, fewer means the reflection found nothing.
        assertTrue("found ${methods.size} methods", methods.size >= 27)

        fun sample(type: Class<*>, of: String): Any = when {
            type == String::class.java -> "0f0e0d0c-0b0a-4908-8706-050403020100"
            type == java.lang.Boolean.TYPE -> true
            type == java.lang.Long.TYPE -> 1L // a Long, or a ULong as the JVM sees it
            type == ByteArray::class.java -> ByteArray(1)
            type == List::class.java -> emptyList<Any>()
            type == FfiEntryDraft::class.java -> draft("x")
            else -> throw AssertionError("$of takes a ${type.name}: give this test a value for it, so the method is covered")
        }

        for (method in methods) {
            val name = method.name.substringBefore('-') // a method taking a ULong has a mangled name
            val arguments = method.parameterTypes.map { sample(it, name) }.toTypedArray()
            val thrown = try {
                method.invoke(guarded, *arguments)
                null
            } catch (e: InvocationTargetException) {
                e.targetException
            }
            assertNotNull("$name: over a core that breaks every call off, it cannot have answered", thrown)
            if (name == "lock") {
                // Not the app's to call, and so never passed on to the core at all.
                assertTrue(thrown is UnsupportedOperationException)
                continue
            }
            assertTrue("$name: ended as ${thrown!!.javaClass.name}, which no screen catches", thrown is FfiVaultException.Malformed)
            thrown as FfiVaultException.Malformed
            assertEquals("$name", Core.BROKE_OFF, thrown.v1)
            assertTrue(name, Core.brokeOff(thrown))
            assertNothingOfThePanicIn(thrown)
            // Whichever mapper a screen uses, it is the one sentence — or, in an import, the
            // import's own for the same thing.
            assertEquals(name, sentence, FfiErrorMessages.forVaultError(thrown))
            assertEquals(name, sentence, FfiErrorMessages.forChangeError(thrown))
            assertEquals(name, "Ferrum couldn't finish this import. Nothing was imported.", FfiErrorMessages.forImportError(thrown))
        }
    }

    @Test
    fun theSentence_isTheOneTheOwnerIsGiven_andIsNoOtherSentenceOfTheApps() {
        assertEquals(sentence, Core.BROKE_OFF_MESSAGE)
        // What stands for the broken call is the app's own text, and is never what is shown.
        assertFalse(Core.BROKE_OFF == Core.BROKE_OFF_MESSAGE)
        assertFalse(Core.BROKE_OFF == Core.UNUSABLE_TEXT)
        // An ordinary refusal of the same variant is not mistaken for it, either way round.
        assertFalse(Core.brokeOff(FfiVaultException.Malformed("anything else")))
        assertFalse(Core.brokeOff(FfiVaultException.Malformed(Core.UNUSABLE_TEXT)))
        assertFalse(Core.brokeOff(FfiVaultException.Io(Core.BROKE_OFF)))
        assertFalse(Core.brokeOff(FfiParseException.Malformed("anything else")))
        assertFalse(Core.brokeOff(FfiParseException.InvalidSecret(Core.BROKE_OFF)))
        val others = listOf(
            FfiErrorMessages.forVaultError(FfiVaultException.Malformed("x")),
            FfiErrorMessages.forVaultError(FfiVaultException.Io("x")),
            FfiErrorMessages.forVaultError(FfiVaultException.EntryNotFound()),
            FfiErrorMessages.forVaultError(FfiVaultException.CodeGeneration("x")),
            FfiErrorMessages.forParseError(FfiParseException.Malformed("x")),
            FfiErrorMessages.UNUSABLE_TEXT, FfiErrorMessages.VAULT_NOT_SAVED, FfiErrorMessages.IMPORT_NOT_SAVED,
            FfiErrorMessages.IMPORT_NOT_FINISHED, ImportChoicesCopy.INTERRUPTED, ExportBlockers.GENERAL,
            LockScreenCopy.UNLOCK_FAILED, ExportActions.NOT_CONFIRMED_MESSAGE, ExportFileWriter.WRITE_FAILED_MESSAGE,
        )
        assertFalse("another failure of the app's reads the same", sentence in others)
    }

    @Test
    fun theFreeFunctions_brokenOff_scanLinkAndManualEntrySayTheSentence_andThePreviewAndTheMeterShowNothing() {
        val (viewModel, _) = unlocked()
        val before = viewModel.entries()
        CoreFreeFunctions.replaceWith(FreeFunctionsThatBreakOff)

        // A scanned code (`ScanQrScreen`) and a link read the same way.
        val scanned = try {
            Core.parseOtpauth("otpauth://totp/Example:carol?secret=$key&issuer=Example")
            null
        } catch (e: FfiParseException) {
            e
        }
        assertNotNull(scanned)
        assertNothingOfThePanicIn(scanned!!)
        assertTrue(Core.brokeOff(scanned))
        assertEquals(sentence, FfiErrorMessages.forParseError(scanned))

        // A link from another app, the way the app itself opens one (`FerrumApp`'s effect).
        var opened = true
        scratch.onMain {
            viewModel.handleDeepLinkUri("otpauth://totp/Example:carol?secret=$key&issuer=Example")
            opened = viewModel.openPendingDeepLink()
        }
        assertFalse("no draft to confirm", opened)
        assertNull(viewModel.pendingDraft)
        assertEquals(sentence, viewModel.deepLinkError)

        // Add by hand (`ManualEntryScreen`).
        val typed = try {
            Core.validateManualEntry(FfiOtpType.TOTP, "Example", "carol", key, FfiAlgorithm.SHA1, 6u, 30uL, null)
            null
        } catch (e: FfiParseException) {
            e
        }
        assertNotNull(typed)
        assertNothingOfThePanicIn(typed!!)
        assertEquals(sentence, FfiErrorMessages.forParseError(typed))

        // Confirm entry's preview: no code, which is the state it already has for one it cannot make.
        assertNull(Core.previewCode(draft("carol"), 1_700_000_000uL))
        // The Export screen's meter: no strength — not "Too short" under a passphrase that is not.
        assertNull(Core.passphraseStrength("correct horse battery staple"))

        assertStillOpenAndUnchanged(viewModel, before, "the free functions")

        // And the next call of each is made normally.
        CoreFreeFunctions.restore()
        scratch.onMain { viewModel.dismissDeepLinkError() }
        assertNotNull(Core.parseOtpauth("otpauth://totp/Example:carol?secret=$key&issuer=Example"))
        assertNotNull(Core.validateManualEntry(FfiOtpType.TOTP, "Example", "carol", key, FfiAlgorithm.SHA1, 6u, 30uL, null))
        assertEquals(6, Core.previewCode(draft("carol"), 1_700_000_000uL)!!.length)
        assertEquals(FfiPassphraseStrength.TOO_SHORT, Core.passphraseStrength("Aa1!"))
        scratch.onMain {
            viewModel.handleDeepLinkUri("otpauth://totp/Example:carol?secret=$key&issuer=Example")
            opened = viewModel.openPendingDeepLink()
        }
        assertTrue(opened)
        assertNull(viewModel.deepLinkError)
    }

    // ---- 2. Every kind of call site --------------------------------------------------------------------------

    @Test
    fun addAndItsDuplicateCheck_brokenOff_sayTheSentenceOnConfirmEntry_andSaveWorksNextTime() {
        val (viewModel, vault) = unlocked()
        val before = viewModel.entries()
        val carol = draft("carol")

        // Confirm entry's Save asks for a duplicate first (`FerrumApp`).
        vault.broken += "findDuplicate"
        val (_, checked) = viewModel.sentenceFor(FfiErrorMessages::forVaultError) { handle ->
            withContext(Dispatchers.IO) { handle.findDuplicate(carol) }
        }
        assertEquals(sentence, checked)
        assertStillOpenAndUnchanged(viewModel, before, "the duplicate check")
        vault.broken.clear()

        vault.broken += "addEntry"
        val (_, saved) = viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { handle.addEntry(carol) }
        }
        assertEquals(sentence, saved)
        assertStillOpenAndUnchanged(viewModel, before, "the save")
        vault.broken.clear()

        // The next Save is made normally, and saves.
        val (added, said) = viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { handle.addEntry(carol) }
        }
        assertNull(said)
        assertEquals("carol", added!!.account)
        assertEquals(3, viewModel.entries().size)
    }

    @Test
    fun theAppKeepsNoBeliefOfItsOwnAboutAChangeThatBrokeOff_itShowsWhatTheVaultNextSays() {
        // The sentence promises nothing about what became of the call. What the vault then
        // holds is the core's to guarantee (after a change broken off by a panic, memory is as
        // it was before the call); what is held here is the app's half: it adds no belief of
        // its own, in either direction. This double stands for the one thing the app cannot
        // rule out from where it is — an answer lost after the core had finished — and the
        // list then simply shows the account, and a second Save meets the duplicate check.
        val (viewModel, vault) = unlocked()
        val carol = draft("carol")
        vault.brokenAfterwards += "addEntry"

        val (_, saved) = viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { handle.addEntry(carol) }
        }
        assertEquals(sentence, saved)
        vault.brokenAfterwards.clear()

        // The list is read again within a second and shows what is true...
        assertEquals(listOf("alice", "bob", "carol"), viewModel.entries().map { it.account }.sorted())
        // ...and Save again is stopped by the duplicate check, not a second copy made silently.
        val (duplicate, _) = viewModel.sentenceFor(FfiErrorMessages::forVaultError) { handle ->
            withContext(Dispatchers.IO) { handle.findDuplicate(carol) }
        }
        assertEquals("carol", duplicate!!.account)
        assertFalse(viewModel.isLocked)
    }

    @Test
    fun editFavouriteDeleteAndTheNextHotpCode_brokenOff_sayTheSentenceOnEntryDetail_andWorkNextTime() {
        val (viewModel, vault) = unlocked()
        val before = viewModel.entries()
        val alice = viewModel.entry("alice")
        val bob = viewModel.entry("bob")

        fun change(name: String, call: suspend (VaultHandleInterface) -> Any?) = name to call
        val changes = listOf(
            change("updateEntry") { handle ->
                withContext(Dispatchers.IO) { EntryDetailActions.updateEntry(handle, alice.id, "Example", "alice2", "a note") }
            },
            change("setFavorite") { handle -> withContext(Dispatchers.IO) { EntryDetailActions.setFavorite(handle, alice.id, true) } },
            change("deleteEntry") { handle -> EntryDetailActions.deleteEntry(handle, alice.id) { true } },
            change("generateHotpCode") { handle -> withContext(Dispatchers.IO) { handle.generateHotpCode(bob.id) } },
        )
        for ((name, change) in changes) {
            vault.broken += name
            val (answer, said) = viewModel.sentenceFor(FfiErrorMessages::forChangeError, change)
            assertNull("$name: nothing came back", answer)
            assertEquals(name, sentence, said)
            assertStillOpenAndUnchanged(viewModel, before, name)
            vault.broken.clear()
        }

        // Each, made again, is made normally.
        assertEquals("755224", viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { handle.generateHotpCode(bob.id) }
        }.first!!.code)
        assertTrue(viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { EntryDetailActions.setFavorite(handle, alice.id, true) }
        }.first!!.favorite)
        assertEquals("alice2", viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { EntryDetailActions.updateEntry(handle, alice.id, "Example", "alice2", "a note") }
        }.first!!.account)
        assertEquals(true, viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            EntryDetailActions.deleteEntry(handle, alice.id) { true }
        }.first)
        assertEquals(listOf("bob"), viewModel.entries().map { it.account })
    }

    @Test
    fun showQr_brokenOff_drawsNothing_andSaysTheSentence() {
        val (viewModel, vault) = unlocked()
        val before = viewModel.entries()
        val alice = viewModel.entry("alice")
        vault.broken += "entryOtpauthUri"

        val (link, said) = viewModel.sentenceFor(FfiErrorMessages::forVaultError) { handle ->
            EntryDetailActions.showQr(handle, alice.id) { true }
        }

        assertNull("no link came back, so the screen has nothing to draw a code from", link)
        assertEquals(sentence, said)
        assertStillOpenAndUnchanged(viewModel, before, "show QR")

        vault.broken.clear()
        val (again, _) = viewModel.sentenceFor(FfiErrorMessages::forVaultError) { handle ->
            EntryDetailActions.showQr(handle, alice.id) { true }
        }
        assertTrue(again!!.startsWith("otpauth://totp/"))
    }

    @Test
    fun reorder_brokenOff_saysTheSentence_andTheStoredOrderIsWhatTheListGoesBackTo() {
        val (viewModel, vault) = unlocked()
        val before = viewModel.entries()
        val reversed = before.map { it.id }.reversed()
        vault.broken += "reorder"

        val (_, said) = viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { handle.reorder(reversed) }
        }

        assertEquals(sentence, said)
        assertStillOpenAndUnchanged(viewModel, before, "reorder")

        vault.broken.clear()
        val (_, next) = viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { handle.reorder(reversed) }
        }
        assertNull(next)
        assertEquals(reversed, viewModel.entries().map { it.id })
    }

    @Test
    fun theExports_brokenOff_handNothingToThePicker_andSayTheSentence() {
        val (viewModel, vault) = unlocked()
        val before = viewModel.entries()
        val passphrase = "correct horse battery staple"

        // The encrypted backup (`ExportScreen`): the broken call arrives as the variant the
        // screen takes for "the core will not write this backup", so it is asked about first.
        vault.broken += "exportToPassphrase"
        val refusal = try {
            runBlocking(Dispatchers.Main) {
                viewModel.vaultRepository.inSession { handle -> ExportActions.sealEncrypted(handle, passphrase) { true } }
            }
            null
        } catch (e: FfiVaultException.Malformed) {
            e
        }
        assertNotNull("no bytes came back: there is nothing to hold and no picker is opened", refusal)
        assertNothingOfThePanicIn(refusal!!)
        vault.calls.clear()
        assertSame(ExportBlockers.Explanation.BrokenOff, ExportBlockers.explain(refusal, viewModel.vaultRepository))
        assertEquals("nothing is asked of the core about a call that was not a refusal", emptyList<String>(), vault.calls.toList())
        assertStillOpenAndUnchanged(viewModel, before, "the encrypted export")
        vault.broken.clear()

        // The two unprotected ones (`PlaintextExportScreen`).
        for (name in listOf("exportOtpauthList", "exportCxf")) {
            vault.broken += name
            val (bytes, said) = viewModel.sentenceFor(FfiErrorMessages::forVaultError) { handle ->
                if (name == "exportCxf") ExportActions.plainCxf(handle) { true } else ExportActions.plainOtpauthList(handle) { true }
            }
            assertNull("$name: no bytes", bytes)
            assertEquals(name, sentence, said)
            assertStillOpenAndUnchanged(viewModel, before, name)
            vault.broken.clear()
        }

        // Each works the next time.
        val sealed = runBlocking(Dispatchers.Main) {
            viewModel.vaultRepository.inSession { handle -> ExportActions.sealEncrypted(handle, passphrase) { true } }
        }
        assertTrue(sealed!!.isNotEmpty())
        assertTrue(viewModel.sentenceFor(FfiErrorMessages::forVaultError) { handle -> ExportActions.plainOtpauthList(handle) { true } }.first!!.isNotEmpty())
    }

    @Test
    fun theExportBlockerLookup_brokenOff_saysTheSentence_whicheverOfItsTwoQuestionsBroke() {
        val (viewModel, vault) = unlocked()
        val before = viewModel.entries()
        // A real refusal of the export, whose explanation is then asked for.
        val refused = FfiVaultException.Malformed("the vault holds an account this version cannot write to a backup")

        for (name in listOf("entriesBlockingExport", "listEntries")) {
            vault.broken += name
            assertSame(name, ExportBlockers.Explanation.BrokenOff, ExportBlockers.explain(refused, viewModel.vaultRepository))
            assertSame(name, ExportBlockers.Explanation.BrokenOff, ExportBlockers.explain(viewModel.vaultRepository))
            vault.broken.clear()
            assertStillOpenAndUnchanged(viewModel, before, name)
        }

        // Asked again, the core answers: no account is in the way of this vault's export.
        assertSame(ExportBlockers.Explanation.General, ExportBlockers.explain(refused, viewModel.vaultRepository))
    }

    @Test
    fun aCodeThatCannotBeRead_isTheRowsOwnNoCode_onTheListAndOnEntryDetail_andIsBackTheNextSecond() {
        val (viewModel, vault) = unlocked()
        val before = viewModel.entries()
        val alice = viewModel.entry("alice")
        vault.broken += "currentCode"

        // Both screens ask the same way, once a second, for every row.
        assertNull(viewModel.vaultRepository.codeToShow(alice.id))
        assertNull(viewModel.vaultRepository.codeToShow(viewModel.entry("bob").id))
        // What the row then reads out, which is what it reads out for any code it cannot show.
        assertStillOpenAndUnchanged(viewModel, before, "the codes")

        vault.broken.clear()
        assertEquals(6, viewModel.vaultRepository.codeToShow(alice.id)!!.code.length)

        // The same for a vault that locked under the row, as before.
        scratch.onMain { viewModel.lockVault() }
        assertNull(viewModel.vaultRepository.codeToShow(alice.id))
    }

    @Test
    fun theListAScreenDraws_keepsWhatItLastRead_whenARead_isBrokenOff_andForgetsItOnALock() {
        val (viewModel, vault) = unlocked()
        val repository = viewModel.vaultRepository
        val before = viewModel.entries()
        val alice = viewModel.entry("alice")

        // The code list.
        val list = DrawnRead<List<FfiEntry>>(emptyList())
        assertEquals(before, list.read(repository) { it.listEntries() })
        assertFalse(list.isStale)
        // Entry detail.
        val shown = DrawnRead<FfiEntry?>(null)
        assertEquals(alice, shown.read(repository) { handle -> handle.listEntries().firstOrNull { it.id == alice.id } })

        vault.broken += "listEntries"
        assertEquals("not \"No accounts yet\"", before, list.read(repository) { it.listEntries() })
        assertTrue(list.isStale)
        assertEquals("not gone, and so not a reason to leave the screen", alice, shown.read(repository) { handle ->
            handle.listEntries().firstOrNull { it.id == alice.id }
        })
        assertTrue(shown.isStale)
        assertFalse(viewModel.isLocked)

        // The next read is made normally and shows what is true by then.
        vault.broken.clear()
        runBlocking(Dispatchers.Main) {
            repository.inSession { handle -> withContext(Dispatchers.IO) { handle.setFavorite(alice.id, true) } }
        }
        assertTrue(list.read(repository) { it.listEntries() }.single { it.id == alice.id }.favorite)
        assertFalse(list.isStale)

        // A screen that has read nothing yet has nothing to keep: the stand-in, and it says so.
        vault.broken += "listEntries"
        val fresh = DrawnRead<FfiEntry?>(null)
        assertNull(fresh.read(repository) { handle -> handle.listEntries().firstOrNull() })
        assertTrue("Entry detail waits for the next read instead of leaving", fresh.isStale)
        vault.broken.clear()

        // Nothing is kept across a lock (I8): a locked vault reads as the stand-in, and that
        // is then what was read last — also for a read broken off after the next unlock.
        scratch.onMain { viewModel.lockVault() }
        assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
        assertFalse(list.isStale)
        scratch.onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        vaults.last().broken += "listEntries"
        assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
    }

    // ---- "No accounts yet" is said only of a vault that said so -------------------------------------------
    //
    // Both apps' rule (2026-12-13): the empty state may be shown only when the latest read of
    // this session has answered with an empty list. A list that could not be read is not an
    // empty vault, and someone with no other copy must not be told it is.

    private fun <T> DrawnRead<T>.whatStandsInTheListsPlace() = NothingToList.of(this)

    @Test
    fun theFirstReadAfterAnUnlock_brokenOff_isNotDrawnAsAnEmptyVault_howeverLongItGoesOnBreaking() {
        val (viewModel, vault) = unlocked() // alice and bob are in it
        val repository = viewModel.vaultRepository
        vault.broken += "listEntries"
        // The code list as it is first composed after the unlock: nothing read yet.
        val list = DrawnRead<List<FfiEntry>>(emptyList())
        assertEquals(NothingToList.NOTHING_IS_KNOWN, list.whatStandsInTheListsPlace())

        // The first read breaks off, and so does every tick's after it.
        repeat(4) {
            assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
            assertFalse("no read of this session has answered", list.hasAnswered)
            assertTrue(list.isStale)
            assertEquals(
                "the sentence stands where \"No accounts yet\" would",
                NothingToList.THE_LIST_COULD_NOT_BE_READ,
                list.whatStandsInTheListsPlace(),
            )
        }
        assertFalse(viewModel.isLocked)
        assertEquals(sentence, Core.BROKE_OFF_MESSAGE)

        // The tick goes on asking; the first read that answers is what is drawn.
        vault.broken.clear()
        assertEquals(listOf("alice", "bob"), list.read(repository) { it.listEntries() }.map { it.account }.sorted())
        assertTrue(list.hasAnswered)
        assertFalse(list.isStale)
    }

    /**
     * An unlocked app over a real vault with nothing in it — a new phone, or one restored with
     * no accounts yet — whose calls can be made to break off.
     */
    private fun unlockedAndEmpty(): Pair<AppViewModel, BreakableVault> {
        scratch.setOnboardingFlag(true)
        val repository = VaultRepository(
            scratch.vaultFile,
            openHandle = { path, vaultKey -> BreakableVault(path, vaultKey).also { vaults += it } },
        )
        val viewModel = scratch.newViewModel(repository = repository)
        scratch.onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        assertEquals(emptyList<FfiEntry>(), viewModel.entries())
        return viewModel to vaults.last()
    }

    @Test
    fun anEmptyVault_isDrawnAsEmpty_onlyWhileTheLatestReadSaysItIs() {
        // A vault with nothing in it, opened for the first time.
        val (viewModel, vault) = unlockedAndEmpty()
        val repository = viewModel.vaultRepository
        val list = DrawnRead<List<FfiEntry>>(emptyList())

        // Its list cannot be read: that it happens to be empty is not known, and is not said.
        vault.broken += "listEntries"
        assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
        assertEquals(NothingToList.THE_LIST_COULD_NOT_BE_READ, list.whatStandsInTheListsPlace())

        // A read answers: empty. Now it is the vault saying so.
        vault.broken.clear()
        assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
        assertTrue(list.hasAnswered)
        assertEquals(NothingToList.THE_VAULT_IS_EMPTY, list.whatStandsInTheListsPlace())

        // A later read that breaks off, with nothing changed in between: the empty answer before
        // it is not taken for "empty now". The sentence, not "No accounts yet". (Until 2026-12-13
        // this kept the empty state. This is the one case of the new rule the app's own code
        // list can meet: it is composed anew after every add or import — see the tests below.)
        vault.broken += "listEntries"
        assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
        assertTrue(list.isStale)
        assertTrue("the earlier answer is still of this session", list.hasAnswered)
        assertEquals(NothingToList.THE_LIST_COULD_NOT_BE_READ, list.whatStandsInTheListsPlace())

        // The next read that answers empty brings the empty state back.
        vault.broken.clear()
        assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
        assertEquals(NothingToList.THE_VAULT_IS_EMPTY, list.whatStandsInTheListsPlace())
        assertFalse(viewModel.isLocked)
    }

    // ---- ... and not over the first accounts, saved after an empty answer ----------------------------------
    //
    // Found by the iOS review (2026-12-13): a new or restored phone reads "none"; the user adds
    // or imports the first accounts; the save goes through; the read after it breaks off. A list
    // that kept the empty answer drew "No accounts yet" — under an import's "N added". With no
    // backups, that can make someone believe the only copy is gone. The empty state now needs
    // the *latest* read to have answered empty, in both apps.
    //
    // Android's own code list does not meet this as things are: it is left for every add and
    // import (Confirm entry and the import screens are destinations over it) and composed anew,
    // with a new `DrawnRead`, when it is returned to. These tests pin the rule itself, through
    // the real repository: one `DrawnRead` read before and after the change, as a screen that
    // outlived it would be — and what stands in the list's place is `NothingToList.of`, which is
    // all the code list consults. (The suite does not drive composables.)

    /** The code list's tick, once: what it holds afterwards, by account name. */
    private fun DrawnRead<List<FfiEntry>>.tick(repository: VaultRepository): List<String> =
        read(repository) { it.listEntries() }.map { it.account }.sorted()

    @Test
    fun theFirstAccountAddedByHand_thenAReadBrokenOff_isTheSentence_notNoAccountsYet_untilAReadAnswersWithIt() {
        val (viewModel, vault) = unlockedAndEmpty()
        val repository = viewModel.vaultRepository
        val list = DrawnRead<List<FfiEntry>>(emptyList())
        assertEquals(emptyList<String>(), list.tick(repository))
        assertEquals(NothingToList.THE_VAULT_IS_EMPTY, list.whatStandsInTheListsPlace())

        // Confirm entry's Save (`FerrumApp`): the save goes through.
        val (added, said) = viewModel.sentenceFor(FfiErrorMessages::forChangeError) { handle ->
            withContext(Dispatchers.IO) { handle.addEntry(draft("carol")) }
        }
        assertNull(said)
        assertEquals("carol", added!!.account)

        // The read after it breaks off — tick after tick.
        vault.broken += "listEntries"
        repeat(3) {
            assertEquals("what is held is the empty answer from before", emptyList<String>(), list.tick(repository))
            assertEquals(
                "the sentence stands where \"No accounts yet\" would",
                NothingToList.THE_LIST_COULD_NOT_BE_READ,
                list.whatStandsInTheListsPlace(),
            )
        }
        assertFalse(viewModel.isLocked)

        // The tick goes on asking; the first read that answers draws the row.
        vault.broken.clear()
        assertEquals(listOf("carol"), list.tick(repository))
        assertTrue(list.hasAnswered)
        assertFalse(list.isStale)

        // Rows held from an answer stay as they are when a later read breaks off.
        vault.broken += "listEntries"
        assertEquals(listOf("carol"), list.tick(repository))
        assertTrue(list.isStale)
    }

    @Test
    fun theFirstAccountsImported_nAdded_thenAReadBrokenOff_isTheSentence_notNoAccountsYet_untilAReadAnswersWithThem() {
        val (viewModel, vault) = unlockedAndEmpty()
        val repository = viewModel.vaultRepository
        val list = DrawnRead<List<FfiEntry>>(emptyList())
        assertEquals(emptyList<String>(), list.tick(repository))
        assertEquals(NothingToList.THE_VAULT_IS_EMPTY, list.whatStandsInTheListsPlace())

        // A pasted list, imported the way its screen imports it: through the controller, from
        // the screen on top. It goes straight in: "2 added".
        val pasted = "otpauth://totp/Example:carol?secret=$key&issuer=Example\n" +
            "otpauth://totp/Example:dave?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example"
        scratch.onMain { viewModel.importChoices.onScreenShown(ImportOrigin.PLAIN_LIST) }
        val came = runBlocking(Dispatchers.Main) {
            withTimeout(30_000) {
                viewModel.importChoices.importing(ImportOrigin.PLAIN_LIST, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
                    handle.importPlainOtpauthList(pasted)
                }
            }
        }
        assertTrue("got $came", came is ImportCall.Answered<*>)
        assertEquals(2u, (came as ImportCall.Answered<*>).report!!.added)

        // The read after it breaks off: not "No accounts yet" under "2 added".
        vault.broken += "listEntries"
        repeat(3) {
            assertEquals(emptyList<String>(), list.tick(repository))
            assertEquals(NothingToList.THE_LIST_COULD_NOT_BE_READ, list.whatStandsInTheListsPlace())
        }
        assertFalse(viewModel.isLocked)

        // The first read that answers draws the rows.
        vault.broken.clear()
        assertEquals(listOf("carol", "dave"), list.tick(repository))
        assertFalse(list.isStale)
    }

    @Test
    fun anImportBrokenOffAfterItsSave_thenAReadBrokenOff_isTheSentence_andTheNextReadShowsWhatTheVaultHolds() {
        // The import's own sentence says "Nothing was imported." for a call broken off, which is
        // not true when it broke off after its save had gone through (an open decision of the
        // owner's). A list read across it does not say the same thing a second time.
        val (viewModel, vault) = unlockedAndEmpty()
        val repository = viewModel.vaultRepository
        val list = DrawnRead<List<FfiEntry>>(emptyList())
        assertEquals(emptyList<String>(), list.tick(repository))
        assertEquals(NothingToList.THE_VAULT_IS_EMPTY, list.whatStandsInTheListsPlace())

        vault.brokenAfterwards += "importPlainOtpauthList"
        scratch.onMain { viewModel.importChoices.onScreenShown(ImportOrigin.PLAIN_LIST) }
        val came = runBlocking(Dispatchers.Main) {
            withTimeout(30_000) {
                viewModel.importChoices.importing(ImportOrigin.PLAIN_LIST, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
                    handle.importPlainOtpauthList("otpauth://totp/Example:carol?secret=$key&issuer=Example")
                }
            }
        }
        vault.brokenAfterwards.clear()
        assertTrue("got $came", came is ImportCall.Failed)
        assertEquals(FfiErrorMessages.IMPORT_NOT_FINISHED, (came as ImportCall.Failed).message)

        vault.broken += "listEntries"
        assertEquals(emptyList<String>(), list.tick(repository))
        assertEquals(NothingToList.THE_LIST_COULD_NOT_BE_READ, list.whatStandsInTheListsPlace())

        vault.broken.clear()
        assertEquals("the vault as it next reads", listOf("carol"), list.tick(repository))
        assertFalse(viewModel.isLocked)
    }

    @Test
    fun afterALockAndAnUnlockInTheSameProcess_nothingOfTheSessionBeforeIsKept_neitherItsListNorThatItAnswered() {
        val (viewModel, vault) = unlocked()
        val repository = viewModel.vaultRepository
        val list = DrawnRead<List<FfiEntry>>(emptyList())
        assertEquals(2, list.read(repository) { it.listEntries() }.size)
        assertTrue(list.hasAnswered)

        // Locked and unlocked again with no read in between to see the lock — the same object
        // goes on being read, as a screen that outlived the lock would.
        scratch.onMain {
            viewModel.lockVault()
            viewModel.openVault(scratch.vaultKey.copyOf())
        }
        val reopened = vaults.last()
        assertFalse(reopened === vault)
        reopened.broken += "listEntries"

        // The first read of the new session breaks off. What the session before read is gone:
        // not its two accounts, and not its having answered.
        assertEquals("not the list of the session before", emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
        assertFalse(list.hasAnswered)
        assertTrue(list.isStale)
        assertEquals(NothingToList.THE_LIST_COULD_NOT_BE_READ, list.whatStandsInTheListsPlace())

        // The same when a read did fall in between and saw the vault locked: nothing is known,
        // and nothing is drawn — not "no accounts" either.
        scratch.onMain { viewModel.lockVault() }
        assertEquals(emptyList<FfiEntry>(), list.read(repository) { it.listEntries() })
        assertFalse(list.hasAnswered)
        assertFalse(list.isStale)
        assertEquals(NothingToList.NOTHING_IS_KNOWN, list.whatStandsInTheListsPlace())
        scratch.onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        vaults.last().broken += "listEntries"
        list.read(repository) { it.listEntries() }
        assertEquals(NothingToList.THE_LIST_COULD_NOT_BE_READ, list.whatStandsInTheListsPlace())

        // And a screen made new after the unlock — the ordinary case — starts the same way.
        val madeAfterTheUnlock = DrawnRead<List<FfiEntry>>(emptyList())
        madeAfterTheUnlock.read(repository) { it.listEntries() }
        assertEquals(NothingToList.THE_LIST_COULD_NOT_BE_READ, madeAfterTheUnlock.whatStandsInTheListsPlace())

        // Until a read of this session answers.
        vaults.last().broken.clear()
        assertEquals(2, list.read(repository) { it.listEntries() }.size)
        assertTrue(list.hasAnswered)
        assertEquals(2, madeAfterTheUnlock.read(repository) { it.listEntries() }.size)
    }

    @Test
    fun anEntryThatIsNotThere_isAnAnswer_andOneThatCouldNotBeRead_isNot() {
        // Entry detail reads one entry, and "no such entry" (null) is one of its answers: it
        // must be told apart from "not read".
        val (viewModel, vault) = unlocked()
        val repository = viewModel.vaultRepository
        val shown = DrawnRead<FfiEntry?>(null)

        vault.broken += "listEntries"
        assertNull(shown.read(repository) { handle -> handle.listEntries().firstOrNull { it.account == "nobody" } })
        assertFalse("not read: the screen does not leave", shown.hasAnswered)
        assertTrue(shown.isStale)
        assertTrue("it says the sentence, with its Back control", shown.couldNotBeRead)

        vault.broken.clear()
        assertNull(shown.read(repository) { handle -> handle.listEntries().firstOrNull { it.account == "nobody" } })
        assertTrue("read, and it is not there: the screen leaves", shown.hasAnswered)
        assertFalse(shown.isStale)
        assertFalse(shown.couldNotBeRead)
    }

    @Test
    fun entryDetail_saysItCouldNotReadItsEntry_onlyWhileNoReadOfTheSessionHasAnswered() {
        // What Entry detail draws in place of an entry is decided by `couldNotBeRead`: the
        // sentence and the Back control. Every state its read can be in, in turn.
        val (viewModel, vault) = unlocked()
        val repository = viewModel.vaultRepository
        val alice = viewModel.entry("alice")
        fun DrawnRead<FfiEntry?>.readAlice() = read(repository) { handle -> handle.listEntries().firstOrNull { it.id == alice.id } }

        // Opened, and its first read breaks off — tick after tick.
        val shown = DrawnRead<FfiEntry?>(null)
        assertFalse("before any read: nothing is said yet", shown.couldNotBeRead)
        vault.broken += "listEntries"
        repeat(3) {
            assertNull(shown.readAlice())
            assertTrue(shown.couldNotBeRead)
            assertFalse("and it does not leave: nobody said the entry is gone", shown.hasAnswered)
        }
        assertFalse(viewModel.isLocked)

        // The first read that answers replaces the sentence with the entry.
        vault.broken.clear()
        assertEquals(alice, shown.readAlice())
        assertFalse(shown.couldNotBeRead)

        // A read that breaks off after that keeps the entry on screen: no sentence.
        vault.broken += "listEntries"
        assertEquals(alice, shown.readAlice())
        assertTrue(shown.isStale)
        assertFalse("the screen simply stays as it was", shown.couldNotBeRead)
        vault.broken.clear()

        // Locked under the screen: nothing is said (the Lock screen is), and nothing is kept.
        scratch.onMain { viewModel.lockVault() }
        assertNull(shown.readAlice())
        assertFalse(shown.couldNotBeRead)
        assertFalse(shown.hasAnswered)

        // Unlocked again, and the first read of the new session breaks off: the sentence — not
        // the entry of the session before.
        scratch.onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        vaults.last().broken += "listEntries"
        assertNull("nothing of the session before", shown.readAlice())
        assertTrue(shown.couldNotBeRead)
        vaults.last().broken.clear()
        assertEquals(alice.id, shown.readAlice()!!.id)
        assertFalse(shown.couldNotBeRead)
    }

    @Test
    fun theBackupRemindersQuestion_andTheExportScreensCount_brokenOff_keepWhatTheyHad_orDoWithoutANumber() {
        val (viewModel, vault) = unlocked()
        val repository = viewModel.vaultRepository

        val changed = DrawnRead(false)
        assertTrue(changed.read(repository) { it.hasChangedSince(0L) })
        vault.broken += "hasChangedSince"
        assertTrue("the answer before, not \"nothing changed\"", changed.read(repository) { it.hasChangedSince(0L) })
        assertTrue("and the list asks again at its next tick", changed.isStale)
        vault.broken.clear()

        // The Export screen's first line.
        assertEquals(2, repository.read<Int?>(whenLocked = 0, whenBrokenOff = { null }) { it.listEntries().size })
        vault.broken += "listEntries"
        val count = repository.read<Int?>(whenLocked = 0, whenBrokenOff = { null }) { it.listEntries().size }
        assertNull(count)
        assertEquals("One encrypted file with all your accounts. Only your passphrase can open it.", ExportValidation.summary(count))
        assertEquals("One encrypted file with all 2 accounts. Only your passphrase can open it.", ExportValidation.summary(2))
        assertEquals("One encrypted file with all 1 account. Only your passphrase can open it.", ExportValidation.summary(1))
        // Any other error of a read still propagates: only "locked" and "broken off" are answers.
        try {
            repository.read(whenLocked = -1, whenBrokenOff = { -2 }) { throw FfiVaultException.Io("disk") }
            fail("an error that is neither propagates")
        } catch (e: FfiVaultException.Io) {
            // as before
        }
        assertEquals(-2, repository.read(whenLocked = -1, whenBrokenOff = { -2 }) { it.listEntries().size })
        assertFalse(viewModel.isLocked)
    }

    // ---- Opening the vault: its own sentence, and never a verdict ---------------------------------------------

    @Test
    fun anOpenTheCoreBreaksOff_isTryAgain_neverEvidenceAboutTheVault_andTheNextUnlockOpensIt() {
        scratch.writeVaultFile()
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        var breaksOff = true
        val repository = VaultRepository(
            scratch.vaultFile,
            openHandle = { path, vaultKey -> if (breaksOff) Panic.raise() else VaultHandle(path, vaultKey) },
        )
        val viewModel = scratch.newViewModel(repository = repository)
        val fileBefore = scratch.vaultFile.readBytes()

        val failure = try {
            runBlocking(Dispatchers.Main) {
                viewModel.unlockVault(awaitHostResumed = {}, obtainKey = { scratch.vaultKey.copyOf() })
            }
            null
        } catch (e: Exception) {
            e
        }

        assertTrue("got ${failure?.javaClass?.name}", failure is CoreBrokeOffException)
        assertNothingOfThePanicIn(failure!!)
        // Not one of the core's errors: those are what an unlock reads for proof that the
        // vault can never be opened, and that offers to erase it.
        assertFalse(failure is FfiVaultException)
        assertNull("no \"this vault can't be opened\"", viewModel.vaultUnopenable)
        assertTrue(viewModel.isLocked)
        assertFalse(repository.isOpen())
        assertArrayEquals(fileBefore, scratch.vaultFile.readBytes())
        // The Lock screen's own sentence for a failed attempt, as before.
        assertEquals("Unlock failed. Try again.", LockScreenCopy.afterAttemptEndedWith(failure))

        breaksOff = false
        runBlocking(Dispatchers.Main) {
            viewModel.unlockVault(awaitHostResumed = {}, obtainKey = { scratch.vaultKey.copyOf() })
        }
        assertFalse(viewModel.isLocked)
        assertEquals(1, viewModel.entries().size)
    }

    // ---- A lock that breaks off, and the straggler that calls afterwards -----------------------------------

    @Test
    fun whenTheCoresLockBreaksOff_andTheHandleIsClosedInstead_aStragglerIsAnsweredLocked_byEveryMethod() {
        // The double fault: the core's `lock()` breaks off, the wipe falls back to closing the
        // native handle, and something that still holds the handle from before calls it. The
        // binding answers a destroyed handle with an IllegalStateException that nothing
        // catches; it used to reach the caller, and the app closed after all.
        scratch.writeVaultFile()
        val repository = VaultRepository(scratch.vaultFile, lockHandle = { Panic.raise() })
        repository.open(scratch.vaultKey.copyOf())
        val heldFromBefore = repository.requireHandle()
        assertEquals(1, heldFromBefore.listEntries().size)

        repository.lock()
        assertTrue("the wipe still reports that it ended", repository.lastEndedSession!!.awaitWiped(5_000))
        assertFalse(repository.isOpen())

        val methods = VaultHandleInterface::class.java.declaredMethods
            .filter { !it.isSynthetic && !Modifier.isStatic(it.modifiers) }
        assertTrue(methods.size >= 27)
        for (method in methods) {
            val name = method.name.substringBefore('-')
            if (name == "lock") continue
            val arguments = method.parameterTypes.map { type ->
                when {
                    type == String::class.java -> "0f0e0d0c-0b0a-4908-8706-050403020100"
                    type == java.lang.Boolean.TYPE -> true
                    type == java.lang.Long.TYPE -> 1L
                    type == ByteArray::class.java -> ByteArray(1)
                    type == List::class.java -> emptyList<Any>()
                    type == FfiEntryDraft::class.java -> draft("x")
                    else -> throw AssertionError("$name takes a ${type.name}: give this test a value for it")
                }
            }.toTypedArray()
            val thrown = try {
                method.invoke(heldFromBefore, *arguments)
                null
            } catch (e: InvocationTargetException) {
                e.targetException
            }
            assertTrue(
                "$name on a handle closed in place of a lock: ${thrown?.javaClass?.name ?: "it answered"}",
                thrown is FfiVaultException.Locked,
            )
        }
        // What every screen does with that: nothing is said, nothing is shown.
        assertNull(FfiErrorMessages.forVaultError(FfiVaultException.Locked()))
        assertNull(repository.codeToShow("0f0e0d0c-0b0a-4908-8706-050403020100"))

        // And the vault opens again afterwards, with what it held.
        val reopened = VaultRepository(scratch.vaultFile).also { it.open(scratch.vaultKey.copyOf()) }
        assertEquals(1, reopened.requireHandle().listEntries().size)
        reopened.lock()
    }

    @Test
    fun aHandleDestroyedUnderACall_isLocked_onlyWhenItWasClosedInPlaceOfALock() {
        // The other half of the same answer: a call that was already past the check when the
        // handle was closed meets the binding's exception itself. It reads as locked if — and
        // only if — the session closed the handle; the same exception from anywhere else is
        // not this file's to explain away.
        var destroyed = false
        val handle = object : VaultHandleInterface by CoreThatBreaksEveryCallOff {
            override fun listEntries(): List<FfiEntry> =
                if (destroyed) throw IllegalStateException("VaultHandle object has already been destroyed") else emptyList()
        }
        val guarded = GuardedVault(handle)
        assertEquals(emptyList<FfiEntry>(), guarded.listEntries())

        destroyed = true
        try {
            guarded.listEntries()
            fail("a destroyed handle answered")
        } catch (e: IllegalStateException) {
            // Not closed by the session: passed on as it came.
        }

        // Closed by the session between the check and the call: the flag is set first, so the
        // exception is read as what it is.
        var closedByTheSession = false
        val closing = object : VaultHandleInterface by CoreThatBreaksEveryCallOff {
            override fun listEntries(): List<FfiEntry> {
                closedByTheSession = true
                throw IllegalStateException("VaultHandle object has already been destroyed")
            }
        }
        // The guard is given a question to ask, not a switch: only whoever made it can answer.
        val guardedClosing = GuardedVault(closing) { closedByTheSession }
        try {
            guardedClosing.listEntries()
            fail("a destroyed handle answered")
        } catch (e: FfiVaultException.Locked) {
            // as every call on an ended session
        }
    }

    // ---- 3. Nothing of the text, anywhere --------------------------------------------------------------------

    @Test
    fun nothingOfThePanicsText_reachesThisProcesssLog_afterEveryKindOfCallHasBrokenOff() {
        val (viewModel, vault) = unlocked()
        val alice = viewModel.entry("alice")
        val everything = listOf(
            "addEntry", "findDuplicate", "updateEntry", "listEntries", "deleteEntry", "setFavorite", "reorder",
            "entryOtpauthUri", "currentCode", "nextCode", "generateHotpCode", "exportToPassphrase", "entriesBlockingExport",
            "exportOtpauthList", "exportCxf", "hasChangedSince",
        )
        vault.broken += everything
        val handle = viewModel.vaultRepository.requireHandle()
        val calls: List<() -> Any?> = listOf(
            { handle.addEntry(draft("carol")) }, { handle.findDuplicate(draft("carol")) },
            { handle.updateEntry(alice.id, null, "a", null) }, { handle.listEntries() }, { handle.deleteEntry(alice.id) },
            { handle.setFavorite(alice.id, true) }, { handle.reorder(listOf(alice.id)) }, { handle.entryOtpauthUri(alice.id) },
            { handle.currentCode(alice.id) }, { handle.nextCode(alice.id) }, { handle.generateHotpCode(alice.id) },
            { handle.exportToPassphrase("correct horse battery staple") }, { handle.entriesBlockingExport() },
            { handle.exportOtpauthList() }, { handle.exportCxf() }, { handle.hasChangedSince(0L) },
        )
        assertEquals(everything.size, calls.size)
        for (call in calls) {
            try {
                call()
                fail("a broken call answered")
            } catch (e: FfiVaultException) {
                assertNothingOfThePanicIn(e)
            }
        }
        CoreFreeFunctions.replaceWith(FreeFunctionsThatBreakOff)
        try {
            Core.parseOtpauth("otpauth://totp/a?secret=$key")
        } catch (e: FfiParseException) {
            assertNothingOfThePanicIn(e)
        }
        Core.previewCode(draft("carol"), 1uL)
        Core.passphraseStrength("x")
        CoreFreeFunctions.restore()
        vault.broken.clear()
        scratch.onMain { viewModel.lockVault() }

        // Everything this process has logged, by whatever route: the app's code logs nothing
        // (`checkSeedHandling`), and neither the binding nor the runtime has been handed the
        // exception to log.
        val logged = Runtime.getRuntime()
            .exec(arrayOf("logcat", "-d", "--pid", android.os.Process.myPid().toString()))
            .inputStream.bufferedReader().use { it.readText() }
        assertTrue("this process's log could be read (${logged.length} characters)", logged.length > 200)
        assertFalse("the panic's text is in the log", logged.contains(Panic.MARKER))
        assertFalse(File(scratch.vaultDir, "never-written").exists())
    }
}
