package com.ferrumsec.authenticator

import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.Routes
import com.ferrumsec.authenticator.ui.ScreenScopedSecrets
import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiConflictChoice
import uniffi.ferrum_ffi.FfiConflictField
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiFerrumVaultImportResult
import uniffi.ferrum_ffi.FfiGoogleMigrationImportResult
import uniffi.ferrum_ffi.FfiImportForecast
import uniffi.ferrum_ffi.FfiImportOutcome
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiPlainListImportResult
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.VaultHandleInterface
import uniffi.ferrum_ffi.validateManualEntry

/**
 * An import that asks which one to keep, against the **real core**: what [ImportChoicesController]
 * holds while the choices screen is up, what it sends when the user confirms, and every way the
 * wait can end — confirmed, backed out of, refused by the core, cut short by a lock.
 *
 * A real `AppViewModel` over a scratch vault file is used throughout, because two of the things
 * pinned here are its own: `lockVault()` drops the waiting import with everything else, and a
 * link from another app waits while one is waiting.
 */
@RunWith(AndroidJUnit4::class)
class ImportChoicesInstrumentedTest {

    private val scratch = ScratchVault("choices")

    @After
    fun tearDown() {
        gates.forEach { it.countDown() }
        scratch.tearDown()
    }

    private fun onMain(block: () -> Unit) = scratch.onMain(block)

    // ---- Accounts and files -------------------------------------------------------------------------

    private val keyA = "JBSWY3DPEHPK3PXP"
    private val keyB = "GEZDGNBVGY3TQOJQ"
    private val keyC = "KRSXG5CTMVRXEZLU"
    private val keyD = "MFRGGZDFMZTWQ2LK"

    private fun typed(
        account: String,
        key: String,
        issuer: String? = "Example",
        type: FfiOtpType = FfiOtpType.TOTP,
        digits: UInt = 6u,
        counter: ULong? = null,
    ) = validateManualEntry(
        otpType = type,
        issuer = issuer,
        account = account,
        secretBase32 = key,
        algorithm = FfiAlgorithm.SHA1,
        digits = digits,
        periodSecs = if (type == FfiOtpType.TOTP) 30uL else null,
        counter = counter,
    )

    private fun totpLine(account: String, key: String, extra: String = "") =
        "otpauth://totp/Example:$account?secret=$key&issuer=Example$extra"

    private fun hotpLine(account: String, key: String, counter: Int, extra: String = "") =
        "otpauth://hotp/Example:$account?secret=$key&issuer=Example&counter=$counter$extra"

    /** An unlocked view model over a vault holding [accounts]. */
    private fun unlocked(repository: VaultRepository = VaultRepository(scratch.vaultFile), accounts: (VaultHandle) -> Unit): AppViewModel {
        VaultHandle(scratch.vaultFile.absolutePath, scratch.vaultKey.copyOf()).use(accounts)
        scratch.setOnboardingFlag(true)
        val viewModel = scratch.newViewModel(repository = repository)
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        return viewModel
    }

    private fun AppViewModel.entries(): List<FfiEntry> = vaultRepository.requireHandle().listEntries()

    private fun AppViewModel.entry(account: String): FfiEntry = entries().single { it.account == account }

    /** The navigation says [origin]'s screen is the one on top (`null`: none of the import screens is). */
    private fun AppViewModel.onTop(origin: ImportOrigin?) = onMain { importChoices.onScreenShown(origin) }

    /**
     * What an import screen does: one call through the controller, on the main thread, from the
     * screen on top — whichever way it comes out. Fails the test if the controller would not
     * start it.
     */
    private fun <R> AppViewModel.tryImportFrom(
        origin: ImportOrigin,
        outcomeOf: (R) -> FfiImportOutcome,
        extrasOf: (R) -> ImportExtras,
        call: (VaultHandleInterface) -> R,
    ): ImportCall<R> {
        onTop(origin)
        return runBlocking(Dispatchers.Main) { withTimeout(30_000) { importChoices.importing(origin, outcomeOf, extrasOf, call) } }
            ?: throw AssertionError("the import was not started")
    }

    /** [tryImportFrom], for an import the core is expected to answer. */
    private fun <R> AppViewModel.importFrom(
        origin: ImportOrigin,
        outcomeOf: (R) -> FfiImportOutcome,
        extrasOf: (R) -> ImportExtras,
        call: (VaultHandleInterface) -> R,
    ): ImportCall.Answered<R> = when (val came = tryImportFrom(origin, outcomeOf, extrasOf, call)) {
        is ImportCall.Answered -> came
        is ImportCall.Failed -> throw AssertionError("the import failed, saying: ${came.message}")
    }

    /** The pasted-list screen's import, as a call that may fail: what the screen would be told. */
    private fun AppViewModel.tryImportList(text: String, origin: ImportOrigin = ImportOrigin.PLAIN_LIST): ImportCall<FfiPlainListImportResult> =
        tryImportFrom(origin, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
            handle.importPlainOtpauthList(text)
        }

    private fun AppViewModel.importList(text: String, origin: ImportOrigin = ImportOrigin.PLAIN_LIST): Pair<FfiPlainListImportResult, FfiMergeReport?> {
        val call = importFrom(origin, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
            handle.importPlainOtpauthList(text)
        }
        return call.result to call.report
    }

    /** Waits — for as long as it takes, up to a limit — for something the main thread will make true. */
    private fun eventually(what: String, condition: () -> Boolean) {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (true) {
            var holds = false
            onMain { holds = condition() }
            if (holds) return
            if (System.nanoTime() > deadline) throw AssertionError("never happened: $what")
            Thread.sleep(5)
        }
    }

    private fun AppViewModel.confirm() = runBlocking { withTimeout(20_000) { importChoices.confirm().join() } }

    private fun AppViewModel.back() = runBlocking { withTimeout(20_000) { importChoices.back().join() } }

    /** Three accounts on the phone at six digits; the list has the same three at eight, one new one and a bad line. */
    private fun threeQuestions(repository: VaultRepository = VaultRepository(scratch.vaultFile)): AppViewModel =
        unlocked(repository) { vault ->
            vault.addEntry(typed("alice", keyA))
            vault.addEntry(typed("bob", keyB))
            vault.addEntry(typed("carol", keyC))
        }

    private val listWithThreeQuestions = listOf(
        totpLine("alice", keyA, "&digits=8"),
        "this is not a link",
        totpLine("bob", keyB, "&digits=8"),
        totpLine("carol", keyC, "&digits=8"),
        totpLine("dave", keyD),
    ).joinToString("\n")

    // ---- Asking changes nothing ----------------------------------------------------------------------

    @Test
    fun anImportThatAsks_hasChangedNothing_andTheScreenHoldsItsQuestionsInTheFilesOrder() {
        val viewModel = threeQuestions()
        val fileBefore = scratch.vaultFile.readBytes()
        val before = viewModel.entries()

        val (result, report) = viewModel.importList(listWithThreeQuestions)

        assertNull("an import that asks hands back no report: nothing was imported", report)
        assertTrue(result.outcome is FfiImportOutcome.NeedsChoices)
        assertArrayEquals("the vault file is byte for byte what it was", fileBefore, scratch.vaultFile.readBytes())
        assertEquals(before, viewModel.entries())

        val pending = viewModel.importChoices.pending!!
        assertEquals(ImportOrigin.PLAIN_LIST, pending.origin)
        assertEquals(listOf("alice", "bob", "carol"), pending.cards.map { it.account })
        assertEquals(listOf("Example", "Example", "Example"), pending.cards.map { it.title })
        for (card in pending.cards) {
            assertEquals(listOf(ConflictRow("Digits", "6", "8")), card.rows)
        }
        assertEquals("Example, alice. Digits: this phone 6, the file 8.", pending.cards.first().spoken)
        // The rest of the file: dave is new. The bad line is not an account at all.
        assertEquals(FfiImportForecast(toAdd = 1u, toSkip = 0u), pending.rest)
        assertEquals("1 other account in this file will be added.", ImportChoicesCopy.forecast(pending.rest))
        assertEquals(
            "3 accounts in this file are already on this phone, with different settings.",
            ImportChoicesCopy.subtitle(pending.cards.size),
        )
        assertFalse(pending.busy)
    }

    // ---- The choices: defaults, Set all, and the order they are sent in -------------------------------

    @Test
    fun everyCardStartsOnThisPhone_andConfirmingThatImportsOnlyTheRestOfTheFile() {
        val viewModel = threeQuestions()
        val (first, _) = viewModel.importList(listWithThreeQuestions)
        val pending = viewModel.importChoices.pending!!
        assertEquals(List(3) { FfiConflictChoice.KEEP_PHONE }, pending.choices)

        viewModel.confirm()

        assertNull(viewModel.importChoices.pending)
        val ended = viewModel.importChoices.ended as ImportChoicesEnded.Imported
        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 3u), ended.report)
        // What the first call found is still there for the result: the bad line.
        assertEquals(ImportExtras.PlainOtpauthList(first.badLines), ended.extras)
        assertEquals(1, first.badLines.size)
        assertEquals(listOf(6u, 6u, 6u, 6u), listOf("alice", "bob", "carol", "dave").map { viewModel.entry(it).digits })
    }

    @Test
    fun theChoicesAreSentInTheQuestionsOrder_oneOfEachKind() {
        val viewModel = threeQuestions()
        val ids = viewModel.entries().associate { it.account to it.id }
        viewModel.importList(listWithThreeQuestions)

        onMain {
            viewModel.importChoices.choose(1, FfiConflictChoice.USE_FILE) // bob
            viewModel.importChoices.choose(2, FfiConflictChoice.KEEP_BOTH) // carol
        }
        assertEquals(
            listOf(FfiConflictChoice.KEEP_PHONE, FfiConflictChoice.USE_FILE, FfiConflictChoice.KEEP_BOTH),
            viewModel.importChoices.pending!!.choices,
        )
        viewModel.confirm()

        val ended = viewModel.importChoices.ended as ImportChoicesEnded.Imported
        // dave and carol's second entry are added; bob is edited; alice's is left out.
        assertEquals(FfiMergeReport(added = 2u, updated = 1u, skipped = 1u), ended.report)

        val after = viewModel.entries()
        assertEquals(6u, after.single { it.account == "alice" }.digits)
        // "The file": the phone's own entry, edited — same id, the file's digits.
        val bob = after.single { it.account == "bob" }
        assertEquals(ids["bob"], bob.id)
        assertEquals(8u, bob.digits)
        // "Keep both": the phone's as it was, and the file's beside it.
        assertEquals(setOf(6u, 8u), after.filter { it.account == "carol" }.map { it.digits }.toSet())
        assertEquals(ids["carol"], after.single { it.account == "carol" && it.digits == 6u }.id)
        assertEquals(5, after.size)
    }

    @Test
    fun setAll_putsEveryCardOnTheSameChoice_andASingleCardCanStillBeChangedAfterwards() {
        val viewModel = threeQuestions()
        viewModel.importList(listWithThreeQuestions)

        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        assertEquals(List(3) { FfiConflictChoice.USE_FILE }, viewModel.importChoices.pending!!.choices)
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.KEEP_BOTH) }
        assertEquals(List(3) { FfiConflictChoice.KEEP_BOTH }, viewModel.importChoices.pending!!.choices)
        onMain {
            viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE)
            viewModel.importChoices.choose(0, FfiConflictChoice.KEEP_PHONE)
            viewModel.importChoices.choose(99, FfiConflictChoice.KEEP_BOTH) // no such card: nothing
        }
        assertEquals(
            listOf(FfiConflictChoice.KEEP_PHONE, FfiConflictChoice.USE_FILE, FfiConflictChoice.USE_FILE),
            viewModel.importChoices.pending!!.choices,
        )

        viewModel.confirm()
        assertEquals(
            FfiMergeReport(added = 1u, updated = 2u, skipped = 1u),
            (viewModel.importChoices.ended as ImportChoicesEnded.Imported).report,
        )
        assertEquals(listOf(6u, 8u, 8u), listOf("alice", "bob", "carol").map { viewModel.entry(it).digits })
    }

    // ---- What the real core names as different ---------------------------------------------------------

    @Test
    fun aFileCounterThatIsBehind_isNeitherAskedAboutNorShown_andOneThatIsAheadIs() {
        val viewModel = unlocked { vault ->
            vault.addEntry(typed("erin", keyA, type = FfiOtpType.HOTP, counter = 5uL))
            vault.addEntry(typed("fred", keyB, type = FfiOtpType.HOTP, counter = 5uL))
            vault.addEntry(typed("gina", keyC, type = FfiOtpType.HOTP, counter = 5uL))
        }
        val (result, _) = viewModel.importList(
            listOf(
                hotpLine("erin", keyA, counter = 2), // behind, nothing else: not a question at all
                hotpLine("fred", keyB, counter = 2, extra = "&digits=8"), // behind, but eight digits
                hotpLine("gina", keyC, counter = 9), // ahead
            ).joinToString("\n"),
        )

        val asked = result.outcome.asked
        assertEquals(listOf("fred", "gina"), asked.conflicts.map { it.account })
        // The core hands over the file's counter as it is — 2, not the phone's 5 — and does not
        // name it. The screen shows what is named.
        val fred = asked.conflicts[0]
        assertEquals(5uL, fred.onPhone.counter)
        assertEquals(2uL, fred.inFile.counter)
        assertEquals(listOf(FfiConflictField.DIGITS), fred.differs)

        val cards = viewModel.importChoices.pending!!.cards
        assertEquals(listOf(ConflictRow("Digits", "6", "8")), cards[0].rows)
        assertEquals(listOf(ConflictRow("Counter", "5", "9")), cards[1].rows)
        // erin's entry in the file offers nothing: it will be skipped, without a question.
        assertEquals(FfiImportForecast(toAdd = 0u, toSkip = 1u), asked.rest)
        assertEquals("1 other account in this file will be skipped.", ImportChoicesCopy.forecast(asked.rest))

        // "The file" for fred takes the eight digits and does not wind the counter back.
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        viewModel.confirm()
        assertEquals(8u, viewModel.entry("fred").digits)
        assertEquals(5uL, viewModel.entry("fred").counter)
        assertEquals(9uL, viewModel.entry("gina").counter)
        assertEquals(5uL, viewModel.entry("erin").counter)
    }

    @Test
    fun aChangeOfType_isAskedAsTypePeriodAndCounter_withADashForTheSideThatHasNone() {
        val viewModel = unlocked { vault -> vault.addEntry(typed("henry", keyA)) }
        val (result, _) = viewModel.importList(hotpLine("henry", keyA, counter = 7))

        assertEquals(
            listOf(FfiConflictField.OTP_TYPE, FfiConflictField.PERIOD, FfiConflictField.COUNTER),
            result.outcome.asked.conflicts.single().differs,
        )
        assertEquals(
            listOf(
                ConflictRow("Type", "Time-based (TOTP)", "Counter-based (HOTP)"),
                ConflictRow("Period", "30 s", "—", fileHasNone = true),
                ConflictRow("Counter", "—", "7", phoneHasNone = true),
            ),
            viewModel.importChoices.pending!!.cards.single().rows,
        )
    }

    private fun aegis(account: String, key: String, note: String) = """
        { "version": 1, "header": { "slots": null, "params": null },
          "db": { "version": 3, "entries": [
            { "type": "totp", "name": "$account", "issuer": "Example", "note": "$note",
              "info": { "secret": "$key", "algo": "SHA1", "digits": 6, "period": 30 } }
          ] } }
    """.trimIndent()

    @Test
    fun aNoteTheFileHas_isShownAgainstThePhonesOwn_whichIsReadFromTheEntry_notTheQuestion() {
        val viewModel = unlocked { vault ->
            vault.addEntry(typed("ivy", keyA))
            val jack = vault.addEntry(typed("jack", keyB))
            vault.updateEntry(jack.id, jack.issuer, jack.account, "Home router")
        }
        fun askAbout(account: String, key: String): ConflictCard {
            val call = viewModel.importFrom(
                ImportOrigin.OTHER_APPS,
                { it.outcome },
                { ImportExtras.ThirdParty(it.total, it.skipped, ThirdPartySource.AEGIS) },
            ) { it.importAegis(aegis(account, key, "Work VPN")) }
            val question = call.result.outcome.asked.conflicts.single()
            assertEquals(listOf(FfiConflictField.NOTE), question.differs)
            assertEquals("the file's note comes with the question", "Work VPN", question.fileNote)
            return viewModel.importChoices.pending!!.cards.single()
        }

        // No note on the phone: "None".
        assertEquals(
            listOf(ConflictRow("Note", "None", "Work VPN", phoneHasNone = true, freeText = true)),
            askAbout("ivy", keyA).rows,
        )
        viewModel.back()
        // A note on the phone: the phone's own, from the list.
        assertEquals(listOf(ConflictRow("Note", "Home router", "Work VPN", freeText = true)), askAbout("jack", keyB).rows)

        // "The file" puts the file's note in its place, and nothing else changes.
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        viewModel.confirm()
        assertEquals("Work VPN", viewModel.entry("jack").note)
        assertNull(viewModel.entry("ivy").note)
    }

    @Test
    fun aFileThatOffersNothingNew_importsWithoutAQuestion_asBefore() {
        val viewModel = threeQuestions()
        val (result, report) = viewModel.importList(listOf(totpLine("alice", keyA), totpLine("dave", keyD)).joinToString("\n"))

        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 1u), report)
        assertEquals(report, result.outcome.imported)
        assertNull(viewModel.importChoices.pending)
        assertNull(viewModel.importChoices.ended)
    }

    // ---- A few hundred questions -------------------------------------------------------------------------

    private val base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /** A different ten-byte setup key for every [index]. */
    private fun keyOf(index: Int) =
        "JBSWY3DPEHPK" + base32[(index shr 15) and 31] + base32[(index shr 10) and 31] + base32[(index shr 5) and 31] + base32[index and 31]

    @Test
    fun aFileThatAsksAboutThreeHundredAccounts_isHeldSetAndImported_inOrder_andPromptly() {
        // Importing an old backup onto the phone it was made on can ask about every account
        // that has changed since: hundreds of cards is an ordinary day, not an attack.
        val count = 300
        val viewModel = unlocked { vault ->
            val added = vault.importPlainOtpauthList((0 until count).joinToString("\n") { totpLine("user$it", keyOf(it)) })
            assertEquals(count.toUInt(), added.outcome.imported.added)
        }
        val asking = (0 until count).joinToString("\n") { totpLine("user$it", keyOf(it), "&digits=8") }

        val readAt = System.nanoTime()
        val (result, report) = viewModel.importList(asking)
        val heldAt = System.nanoTime()

        assertNull(report)
        assertEquals(count, result.outcome.asked.conflicts.size)
        val pending = viewModel.importChoices.pending!!
        assertEquals(count, pending.cards.size)
        assertEquals((0 until count).map { "user$it" }, pending.cards.map { it.account })
        assertEquals(List(count) { FfiConflictChoice.KEEP_PHONE }, pending.choices)

        // "Set all", then two cards put back by hand — at positions that only mean something
        // if the choices really are sent in the questions' order.
        val setAt = System.nanoTime()
        onMain {
            viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE)
            viewModel.importChoices.choose(7, FfiConflictChoice.KEEP_PHONE)
            viewModel.importChoices.choose(299, FfiConflictChoice.KEEP_BOTH)
        }
        val chosenAt = System.nanoTime()
        viewModel.confirm()
        val doneAt = System.nanoTime()

        assertEquals(
            FfiMergeReport(added = 1u, updated = 298u, skipped = 1u),
            (viewModel.importChoices.ended as ImportChoicesEnded.Imported).report,
        )
        val after = viewModel.entries()
        assertEquals(count + 1, after.size)
        assertEquals(6u, after.single { it.account == "user7" }.digits)
        assertEquals(setOf(6u, 8u), after.filter { it.account == "user299" }.map { it.digits }.toSet())
        assertTrue(after.filter { it.account != "user7" && it.account != "user299" }.all { it.digits == 8u })

        // Measured on the emulator: 0.07 s, 0.14 s and 0.02 s. The bounds are some thirty times
        // that — an emulator on a busy machine — and a save per choice, or a list rebuilt card
        // by card on every change, would still be far outside them.
        fun seconds(from: Long, to: Long) = (to - from) / 1_000_000_000.0
        assertTrue("reading the file and holding 300 questions took ${seconds(readAt, heldAt)} s", seconds(readAt, heldAt) < 3.0)
        assertTrue("Set all over 300 cards took ${seconds(setAt, chosenAt)} s", seconds(setAt, chosenAt) < 3.0)
        assertTrue("carrying out 300 answers took ${seconds(chosenAt, doneAt)} s", seconds(chosenAt, doneAt) < 3.0)
    }

    // ---- Two copies of one entry: a backup of this vault, imported onto it --------------------------------
    //
    // Until 2026-12-12 such a pair was settled without a word by "the more recently changed copy
    // replaces the other, whole". Now it is asked about like any other, and nothing of the
    // phone's entry changes except by an answer.

    private val backupPassphrase = "correct horse battery staple"

    private fun AppViewModel.handle() = vaultRepository.requireHandle()

    /** This vault as the Export screen writes it. */
    private fun AppViewModel.backup(): ByteArray = handle().exportToPassphrase(backupPassphrase)

    /** What the Import screen does with a `.ferrumvault` file. */
    private fun AppViewModel.importBackup(bytes: ByteArray): Pair<FfiFerrumVaultImportResult, FfiMergeReport?> {
        val call = importFrom(ImportOrigin.IMPORT_SCREEN, { it.outcome }, { ImportExtras.FerrumVault(it.total, it.skipped) }) { handle ->
            handle.importFerrumvault(bytes, backupPassphrase)
        }
        return call.result to call.report
    }

    private fun AppViewModel.reportOfTheAnswers(): FfiMergeReport = (importChoices.ended as ImportChoicesEnded.Imported).report

    @Test
    fun aBackupImportedAfterARename_asksAboutTheNames_thisPhoneChangesNothing_andTheFileRenames() {
        val viewModel = unlocked { vault ->
            vault.addEntry(typed("alice", keyA, issuer = "Old Co"))
            vault.addEntry(typed("bob", keyB))
        }
        val backup = viewModel.backup()
        val alice = viewModel.entry("alice")
        viewModel.handle().updateEntry(alice.id, "New Co", "alice@new.example", null)
        val renamed = viewModel.entries()

        val (result, report) = viewModel.importBackup(backup)

        // It asks — though the phone's copy is the newer, which used to mean "skipped".
        assertNull(report)
        val asked = result.outcome.asked
        val question = asked.conflicts.single()
        assertEquals(alice.id, question.entryId)
        assertEquals(listOf(FfiConflictField.ISSUER, FfiConflictField.ACCOUNT), question.differs)
        // The question's own names are the file's...
        assertEquals("Old Co", question.issuer)
        assertEquals("alice", question.account)
        // ...and the card is headed by what the account is called here, with both names in rows.
        val card = viewModel.importChoices.pending!!.cards.single()
        assertEquals("New Co", card.title)
        assertEquals("alice@new.example", card.account)
        assertEquals(
            listOf(
                ConflictRow("Issuer", "New Co", "Old Co", freeText = true),
                ConflictRow("Account", "alice@new.example", "alice", freeText = true),
            ),
            card.rows,
        )
        // bob is as the backup has him.
        assertEquals(FfiImportForecast(toAdd = 0u, toSkip = 1u), asked.rest)
        assertEquals("1 other account in this file will be skipped.", ImportChoicesCopy.forecast(asked.rest))

        // "This phone" — where every card starts: nothing at all changes.
        viewModel.confirm()
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 2u), viewModel.reportOfTheAnswers())
        assertEquals(renamed, viewModel.entries())

        // The same backup asks the same question again. "The file" gives the phone's account
        // the two names that were shown, and it is otherwise itself.
        viewModel.importBackup(backup)
        assertEquals(listOf(card.rows), viewModel.importChoices.pending!!.cards.map { it.rows })
        onMain { viewModel.importChoices.choose(0, FfiConflictChoice.USE_FILE) }
        viewModel.confirm()

        assertEquals(FfiMergeReport(added = 0u, updated = 1u, skipped = 1u), viewModel.reportOfTheAnswers())
        assertEquals(2, viewModel.entries().size)
        val after = viewModel.entries().single { it.id == alice.id }
        assertEquals("Old Co", after.issuer)
        assertEquals("alice", after.account)
        assertEquals(alice.sort, after.sort)
        assertEquals(alice.createdAt, after.createdAt)
    }

    @Test
    fun aBackupsNote_isAskedAboutWhereThePhonesWasRewrittenOrRemovedSince_andNotWhereOneWasAdded() {
        val viewModel = unlocked { vault ->
            val alice = vault.addEntry(typed("alice", keyA))
            vault.updateEntry(alice.id, alice.issuer, alice.account, "the backup's note")
            val bob = vault.addEntry(typed("bob", keyB))
            vault.updateEntry(bob.id, bob.issuer, bob.account, "bob's old note")
            vault.addEntry(typed("carol", keyC))
        }
        val backup = viewModel.backup()
        val handle = viewModel.handle()
        fun setNote(account: String, note: String?) = viewModel.entry(account).let { handle.updateEntry(it.id, it.issuer, it.account, note) }
        setNote("alice", "rewritten since")
        setNote("bob", null)
        setNote("carol", "added since")

        val (result, report) = viewModel.importBackup(backup)

        // The backup's old texts are something the phone's entries have not got: two questions,
        // in the file's order. carol's note is not one — the backup has none to offer.
        assertNull(report)
        val asked = result.outcome.asked
        assertEquals(listOf(listOf(FfiConflictField.NOTE), listOf(FfiConflictField.NOTE)), asked.conflicts.map { it.differs })
        assertEquals(FfiImportForecast(toAdd = 0u, toSkip = 1u), asked.rest)
        val cards = viewModel.importChoices.pending!!.cards
        assertEquals(listOf("alice", "bob"), cards.map { it.account })
        assertEquals(listOf(ConflictRow("Note", "rewritten since", "the backup's note", freeText = true)), cards[0].rows)
        assertEquals(listOf(ConflictRow("Note", "None", "bob's old note", phoneHasNone = true, freeText = true)), cards[1].rows)

        // The file's for alice, the phone's for bob.
        onMain { viewModel.importChoices.choose(0, FfiConflictChoice.USE_FILE) }
        viewModel.confirm()

        assertEquals(FfiMergeReport(added = 0u, updated = 1u, skipped = 2u), viewModel.reportOfTheAnswers())
        assertEquals("the backup's note", viewModel.entry("alice").note)
        assertNull(viewModel.entry("bob").note)
        assertEquals("added since", viewModel.entry("carol").note)
    }

    @Test
    fun aCounterBasedAccountUsedOnThePhoneSinceTheBackup_isNotAskedAbout_andKeepsItsCounter() {
        val viewModel = unlocked { vault ->
            vault.addEntry(typed("hank", keyA, type = FfiOtpType.HOTP, counter = 5uL))
            vault.addEntry(typed("bob", keyB))
        }
        val backup = viewModel.backup()
        val hank = viewModel.entry("hank")
        repeat(3) { viewModel.handle().generateHotpCode(hank.id) }
        val used = viewModel.entry("hank").counter!!
        assertTrue("the counter moved on with use: $used", used > 5uL)

        val (result, report) = viewModel.importBackup(backup)

        // The backup's counter is behind: nothing offers to wind one back, so nothing is asked —
        // and the import, which once put the older counter back if its copy was the "newer",
        // changes nothing.
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 2u), report)
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 2u), result.outcome.imported)
        assertNull(viewModel.importChoices.pending)
        assertEquals(used, viewModel.entry("hank").counter)
    }

    @Test
    fun keepBoth_onTwoCopiesOfOneEntry_leavesTwoSeparateAccounts_andTheSameFileAgainAsksNothing() {
        val viewModel = unlocked { vault ->
            vault.addEntry(typed("alice", keyA, issuer = "Old Co"))
            vault.addEntry(typed("bob", keyB))
        }
        val backup = viewModel.backup()
        val alice = viewModel.entry("alice")
        viewModel.handle().updateEntry(alice.id, "New Co", "alice@new.example", null)
        val phones = viewModel.entries().single { it.id == alice.id }

        viewModel.importBackup(backup)
        onMain { viewModel.importChoices.choose(0, FfiConflictChoice.KEEP_BOTH) }
        viewModel.confirm()

        // The phone's stays as it is, and the file's copy comes in beside it under an id of its
        // own: counted as added, not as updated.
        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 1u), viewModel.reportOfTheAnswers())
        val after = viewModel.entries()
        assertEquals(3, after.size)
        assertEquals(phones, after.single { it.id == alice.id })
        val copy = after.single { it.issuer == "Old Co" }
        assertEquals("alice", copy.account)
        assertFalse("the copy has an id of its own", copy.id == alice.id)

        // The same file again: the vault now has that version of the account, so nothing is
        // asked and nothing changes.
        val (again, report) = viewModel.importBackup(backup)
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 2u), report)
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 2u), again.outcome.imported)
        assertNull(viewModel.importChoices.pending)
        assertEquals(after, viewModel.entries())
    }

    @Test
    fun aBackupThatDiffersOnlyInAStarOrTheOrder_asksNothing_andBringsNeither() {
        val viewModel = unlocked { vault ->
            vault.addEntry(typed("alice", keyA))
            vault.addEntry(typed("bob", keyB))
            vault.addEntry(typed("carol", keyC))
        }
        val handle = viewModel.handle()
        val (alice, bob, carol) = listOf("alice", "bob", "carol").map { viewModel.entry(it).id }
        val plain = viewModel.backup()

        // Starred and rearranged on the phone since the backup: the backup takes neither away.
        handle.setFavorite(carol, true)
        handle.reorder(listOf(carol, alice, bob))
        val arranged = viewModel.entries()
        val (first, firstReport) = viewModel.importBackup(plain)
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 3u), firstReport)
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 3u), first.outcome.imported)
        assertNull(viewModel.importChoices.pending)
        assertEquals(arranged, viewModel.entries())

        // And the other way: a backup that has the star and that order, onto a phone that has
        // since dropped both — though the backup's copies are not the newer ones any more, a
        // star and a place in the list never come across to an account the phone has.
        val starred = viewModel.backup()
        handle.setFavorite(carol, false)
        handle.reorder(listOf(alice, bob, carol))
        val plainAgain = viewModel.entries()
        val (second, secondReport) = viewModel.importBackup(starred)
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 3u), secondReport)
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 3u), second.outcome.imported)
        assertEquals(plainAgain, viewModel.entries())
        assertFalse(viewModel.entry("carol").favorite)
    }

    // ---- A question is its position in the list, not the phone entry's id ---------------------------------

    @Test
    fun twoEntriesOfTheFileAgainstOneAccountOnThePhone_areTwoQuestions_toldApartByPosition() {
        val viewModel = unlocked { vault -> vault.addEntry(typed("alice", keyA)) }
        val phoneId = viewModel.entry("alice").id
        val (result, _) = viewModel.importList(
            listOf(totpLine("alice", keyA, "&digits=8"), totpLine("alice", keyA, "&digits=7")).joinToString("\n"),
        )

        val asked = result.outcome.asked
        assertEquals("both are about the one entry on the phone", listOf(phoneId, phoneId), asked.conflicts.map { it.entryId })
        val pending = viewModel.importChoices.pending!!
        assertEquals(
            listOf(listOf(ConflictRow("Digits", "6", "8")), listOf(ConflictRow("Digits", "6", "7"))),
            pending.cards.map { it.rows },
        )

        // Choosing for the second leaves the first where it was: they are not one row.
        onMain { viewModel.importChoices.choose(1, FfiConflictChoice.KEEP_BOTH) }
        assertEquals(listOf(FfiConflictChoice.KEEP_PHONE, FfiConflictChoice.KEEP_BOTH), pending.choices)
        viewModel.confirm()

        assertEquals(
            FfiMergeReport(added = 1u, updated = 0u, skipped = 1u),
            (viewModel.importChoices.ended as ImportChoicesEnded.Imported).report,
        )
        assertEquals(setOf(6u, 7u), viewModel.entries().map { it.digits }.toSet())
        assertEquals(6u, viewModel.entries().single { it.id == phoneId }.digits)
    }

    // ---- Nothing of it is printed, saved, or left for another process ---------------------------------------

    @Test
    fun whatTheScreenHolds_isTheUsersData_andNoneOfItIsPrintedByAnything() {
        val viewModel = unlocked { vault ->
            val jack = vault.addEntry(typed("jack-the-account", keyB, issuer = "Private Issuer"))
            vault.updateEntry(jack.id, jack.issuer, jack.account, "phone recovery code 1111")
        }
        val text = """
            { "version": 1, "header": { "slots": null, "params": null },
              "db": { "version": 3, "entries": [
                { "type": "totp", "name": "jack-the-account", "issuer": "Private Issuer", "note": "file recovery code 2222",
                  "info": { "secret": "$keyB", "algo": "SHA1", "digits": 6, "period": 30 } },
                { "type": "steam", "name": "left-out-account", "issuer": "Private Issuer", "note": "",
                  "info": { "secret": "$keyC", "algo": "SHA1", "digits": 5 } }
              ] } }
        """.trimIndent()
        val call = viewModel.importFrom(
            ImportOrigin.OTHER_APPS,
            { it.outcome },
            { ImportExtras.ThirdParty(it.total, it.skipped, ThirdPartySource.AEGIS) },
        ) { it.importAegis(text) }
        val result = call.result
        val extras = call.extras
        val pending = viewModel.importChoices.pending!!
        // The screen is given all of it...
        val card = pending.cards.single()
        assertEquals("Private Issuer", card.title)
        assertEquals(listOf(ConflictRow("Note", "phone recovery code 1111", "file recovery code 2222", freeText = true)), card.rows)
        assertEquals(1, result.skipped.size)

        viewModel.confirm()
        val ended = viewModel.importChoices.ended!!
        val outcome = (ended as ImportChoicesEnded.Imported).extras.outcome(ended.report)!!

        // ...and nothing that can be printed says any of it.
        val printed = listOf(pending, pending.cards, card, card.rows, card.rows.single(), extras, ended, outcome, viewModel.importChoices)
            .joinToString(" | ") { it.toString() }
        for (private in listOf("jack", "Private", "recovery", "1111", "2222", "left-out")) {
            assertFalse("\"$private\" is in: $printed", printed.contains(private))
        }
    }

    @Test
    fun afterProcessDeath_thereIsNoChoicesScreenToComeBackTo() {
        val viewModel = threeQuestions()
        val (result, _) = viewModel.importList(listWithThreeQuestions)
        val importId = result.outcome.asked.importId
        onMain { viewModel.importChoices.choose(2, FfiConflictChoice.KEEP_BOTH) }
        val pending = viewModel.importChoices.pending!!

        // Nothing the screen holds is of a kind that saved instance state can carry: a
        // `rememberSaveable` of any of it would not even be accepted. (The build refuses
        // `rememberSaveable` and `SavedStateHandle` in app code altogether — `checkSeedHandling`.)
        for (held in listOf<Any>(pending, pending.cards.first(), pending.cards.first().rows.first(), viewModel.importChoices)) {
            assertFalse(held.javaClass.simpleName, held is android.os.Parcelable)
            assertFalse(held.javaClass.simpleName, held is java.io.Serializable)
        }

        // A change of configuration — a rotation — keeps the view model: the question and the
        // choices made so far are still there for the screen that is built again...
        val savedByTheSession = com.ferrumsec.authenticator.ui.SessionSavedState.wrap(
            viewModel.uiSession.id,
            mapOf("back stack" to listOf<Any?>("import/plainList")),
        )
        assertNotNull(com.ferrumsec.authenticator.ui.SessionSavedState.valuesFor(savedByTheSession, viewModel.uiSession.id))
        assertSame(pending, viewModel.importChoices.pending)
        assertEquals(FfiConflictChoice.KEEP_BOTH, pending.choices[2])

        // ...and process death keeps nothing. What a new process gets: a new view model over
        // the same files.
        val next = scratch.newViewModel()
        assertNull(next.importChoices.pending)
        assertNull(next.importChoices.ended)
        assertTrue("it starts behind the Lock screen", next.isLocked)
        // What the old process saved — the back stack that had the import screen on top — is
        // not restored into the new one: the user is on the code list, as with no import at all.
        assertNull(com.ferrumsec.authenticator.ui.SessionSavedState.valuesFor(savedByTheSession, next.uiSession.id))
        onMain { next.openVault(scratch.vaultKey.copyOf()) }
        assertEquals(LockState.EntryScreen.CODE_LIST, next.entryScreen)
        assertNull(next.importChoices.pending)
        // Nothing was imported, and the old import's number names nothing here.
        assertEquals(3, next.entries().size)
        assertThrowsVault<FfiVaultException.NoImportWaiting> {
            next.vaultRepository.requireHandle().resolveImport(importId, List(3) { FfiConflictChoice.KEEP_PHONE })
        }
    }

    // ---- Back -----------------------------------------------------------------------------------------

    @Test
    fun back_importsNothing_dropsTheImportInTheCore_andSaysNothing() {
        val viewModel = threeQuestions()
        val fileBefore = scratch.vaultFile.readBytes()
        val (result, _) = viewModel.importList(listWithThreeQuestions)
        val importId = result.outcome.asked.importId
        onMain { viewModel.importChoices.choose(0, FfiConflictChoice.USE_FILE) }

        viewModel.back()

        assertNull(viewModel.importChoices.pending)
        assertEquals(ImportChoicesEnded.Cancelled(ImportOrigin.PLAIN_LIST), viewModel.importChoices.ended)
        assertArrayEquals(fileBefore, scratch.vaultFile.readBytes())
        assertEquals(3, viewModel.entries().size)
        // The core no longer holds it: an answer now is an answer to nothing.
        assertThrowsVault<FfiVaultException.NoImportWaiting> {
            viewModel.vaultRepository.requireHandle().resolveImport(importId, List(3) { FfiConflictChoice.USE_FILE })
        }

        // The screen that started it takes the news once, and only that screen.
        val taken = mutableListOf<ImportChoicesEnded?>()
        onMain {
            taken += viewModel.importChoices.takeEnded(ImportOrigin.OTHER_APPS)
            taken += viewModel.importChoices.takeEnded(ImportOrigin.PLAIN_LIST)
            taken += viewModel.importChoices.takeEnded(ImportOrigin.PLAIN_LIST)
        }
        assertEquals(listOf(null, ImportChoicesEnded.Cancelled(ImportOrigin.PLAIN_LIST), null), taken)
    }

    // ---- Each way the core can refuse the answer ---------------------------------------------------------

    @Test
    fun somethingElseChangesTheVaultWhileTheQuestionsAreUp_theAnswerIsRefused_andNothingIsImported() {
        // What saving an account from a link, or any other edit, does to a waiting import: the
        // core ends it, because the questions were about the vault as it was.
        val viewModel = threeQuestions()
        viewModel.importList(listWithThreeQuestions)
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }

        viewModel.vaultRepository.requireHandle().addEntry(typed("zed", keyD, issuer = "Elsewhere"))
        viewModel.confirm()

        assertNull(viewModel.importChoices.pending)
        assertEquals(
            ImportChoicesEnded.Failed(ImportOrigin.PLAIN_LIST, "This import was interrupted. Import the file again."),
            viewModel.importChoices.ended,
        )
        // The answers were applied to nothing: three accounts at six digits, and the new one.
        assertEquals(listOf(6u, 6u, 6u), listOf("alice", "bob", "carol").map { viewModel.entry(it).digits })
        assertEquals(setOf("alice", "bob", "carol", "zed"), viewModel.entries().map { it.account }.toSet())
    }

    @Test
    fun evenAChangeTheCoreRefuses_endsTheWaitingImport_soTheAnswerIsRefusedToo() {
        // A delete of an account that is not there changes nothing — and still ends the import:
        // the core does not wait to see whether a change succeeds. So "no import is waiting"
        // is an ordinary answer to Import, not something that cannot happen.
        val viewModel = threeQuestions()
        viewModel.importList(listWithThreeQuestions)
        assertThrowsVault<FfiVaultException.EntryNotFound> {
            viewModel.vaultRepository.requireHandle().deleteEntry("00000000-0000-4000-8000-000000000000")
        }

        viewModel.confirm()

        assertEquals(
            ImportChoicesEnded.Failed(ImportOrigin.PLAIN_LIST, "This import was interrupted. Import the file again."),
            viewModel.importChoices.ended,
        )
        assertEquals(setOf("alice", "bob", "carol"), viewModel.entries().map { it.account }.toSet())
    }

    /**
     * A vault whose import calls can be held, replaced, or made to fail as the binding itself
     * fails — the rest, and everything a test does not replace, is the real core.
     */
    private class StagedVault(path: String, key: ByteArray) : VaultHandle(path, key) {
        var beforeResolve: () -> Unit = {}
        var afterResolve: () -> Unit = {}
        var resolveWith: ((ULong, List<FfiConflictChoice>) -> FfiMergeReport)? = null

        /** In place of the core's `importPlainOtpauthList`. */
        var importWith: ((String) -> FfiPlainListImportResult)? = null

        /** On the core's thread, when the import call has its answer and has not handed it back yet. */
        var afterImport: () -> Unit = {}

        /** What the last import call answered. */
        @Volatile var lastImport: FfiPlainListImportResult? = null

        var beforeCancel: () -> Unit = {}
        var cancelWith: ((ULong) -> Unit)? = null

        /** Every import the shell asked the core to end, in order. */
        val cancelled = java.util.concurrent.CopyOnWriteArrayList<ULong>()

        /** How many of those calls have come back, one way or the other. */
        val cancelsFinished = java.util.concurrent.atomic.AtomicInteger()

        var listWith: (() -> List<FfiEntry>)? = null

        override fun importPlainOtpauthList(text: String): FfiPlainListImportResult {
            val result = importWith?.invoke(text) ?: coreImport(text)
            lastImport = result
            afterImport()
            return result
        }

        override fun resolveImport(importId: ULong, choices: List<FfiConflictChoice>): FfiMergeReport {
            beforeResolve()
            val report = resolveWith?.invoke(importId, choices) ?: coreResolve(importId, choices)
            afterResolve()
            return report
        }

        override fun cancelImport(importId: ULong) {
            beforeCancel()
            cancelled += importId
            try {
                cancelWith?.invoke(importId) ?: super.cancelImport(importId)
            } finally {
                cancelsFinished.incrementAndGet()
            }
        }

        override fun listEntries(): List<FfiEntry> = listWith?.invoke() ?: super.listEntries()

        fun coreImport(text: String): FfiPlainListImportResult = super.importPlainOtpauthList(text)

        /** The core's own `resolveImport`, whatever this test has put in its way. */
        fun coreResolve(importId: ULong, choices: List<FfiConflictChoice>): FfiMergeReport =
            super.resolveImport(importId, choices)
    }

    private val staged = mutableListOf<StagedVault>()
    private val gates = mutableListOf<CountDownLatch>()

    private fun stagedRepository() = VaultRepository(
        scratch.vaultFile,
        openHandle = { path, key -> StagedVault(path, key).also { staged += it } },
    )

    @Test
    fun theWrongNumberOfAnswers_leavesTheScreenWithTheSameSentence_andDoesNotLeaveTheImportWaiting() {
        val viewModel = threeQuestions(stagedRepository())
        val (result, _) = viewModel.importList(listWithThreeQuestions)
        val importId = result.outcome.asked.importId
        val vault = staged.last()
        // The screen cannot send the wrong number; this hands the core two answers for three
        // questions on its behalf.
        vault.resolveWith = { id, choices -> vault.coreResolve(id, choices.dropLast(1)) }

        viewModel.confirm()

        assertEquals(
            ImportChoicesEnded.Failed(ImportOrigin.PLAIN_LIST, "This import was interrupted. Import the file again."),
            viewModel.importChoices.ended,
        )
        assertNull(viewModel.importChoices.pending)
        // That refusal leaves the import waiting in the core; the screen has gone, so it was
        // cancelled: the right number of answers finds nothing to answer.
        assertThrowsVault<FfiVaultException.NoImportWaiting> {
            vault.coreResolve(importId, List(3) { FfiConflictChoice.KEEP_PHONE })
        }
        assertEquals(3, viewModel.entries().size)
    }

    @Test
    fun aSaveThatFails_saysWhy_andThatNothingWasImported() {
        val viewModel = threeQuestions()
        viewModel.importList(listWithThreeQuestions)
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        val fileBefore = scratch.vaultFile.readBytes()

        // The disk refuses the write: the vault's directory cannot be written to.
        scratch.vaultDir.setWritable(false)
        try {
            viewModel.confirm()
        } finally {
            scratch.vaultDir.setWritable(true)
        }

        // Said as what it is — the vault that could not be saved — and not as a file that could
        // not be read: the file was read long ago, and is fine.
        val ended = viewModel.importChoices.ended as ImportChoicesEnded.Failed
        assertEquals("Ferrum couldn't save your vault. Nothing was imported.", ended.message)
        assertNull(viewModel.importChoices.pending)
        // All of it or none of it: the file and the vault in memory are as they were.
        assertArrayEquals(fileBefore, scratch.vaultFile.readBytes())
        assertEquals(listOf(6u, 6u, 6u), listOf("alice", "bob", "carol").map { viewModel.entry(it).digits })
        assertEquals(3, viewModel.entries().size)
    }

    @Test
    fun aReadBackThatFails_isSaidTheSameWay() {
        val viewModel = threeQuestions(stagedRepository())
        viewModel.importList(listWithThreeQuestions)
        staged.last().resolveWith = { _, _ -> throw FfiVaultException.Malformed("what was sealed did not read back") }

        viewModel.confirm()

        // From `resolveImport`, `Malformed` is the save failing too — not "this isn't a valid
        // Ferrum vault file", which is what it means of a file being opened.
        val ended = viewModel.importChoices.ended as ImportChoicesEnded.Failed
        assertEquals("Ferrum couldn't save your vault. Nothing was imported.", ended.message)
        // Fixed sentences only: nothing of the core's text is in it.
        assertFalse(ended.message.contains("sealed"))
    }

    @Test
    fun anImportThatCannotBeSaved_saysSo_whetherOrNotItAsked_andLeavesTheVaultAsItWas() {
        val viewModel = threeQuestions()
        val fileBefore = scratch.vaultFile.readBytes()
        // A list with nothing to ask about: the import is carried out by the first call — and
        // the disk refuses the write.
        val newOnly = totpLine("dave", keyD)
        scratch.vaultDir.setWritable(false)
        val call = try {
            viewModel.tryImportList(newOnly)
        } finally {
            scratch.vaultDir.setWritable(true)
        }

        // The real core's answer is `Io` — about the vault, since the core was handed text and
        // read no file — and this is what the screen is given to show for it.
        assertEquals("Ferrum couldn't save your vault. Nothing was imported.", (call as ImportCall.Failed).message)
        assertEquals(call.message, FfiErrorMessages.forImportError(FfiVaultException.Io("")))
        assertArrayEquals(fileBefore, scratch.vaultFile.readBytes())
        assertEquals(3, viewModel.entries().size)

        // Everything else an import call can answer keeps the sentence it had, and a lock still
        // says nothing.
        for (other in listOf(
            FfiVaultException.WrongPassphrase(), FfiVaultException.Tampered(), FfiVaultException.Malformed(""),
            FfiVaultException.AegisMalformed(""), FfiVaultException.MigrationMalformed(""),
        )) {
            assertEquals(FfiErrorMessages.forVaultError(other), FfiErrorMessages.forImportError(other))
        }
        assertNull(FfiErrorMessages.forImportError(FfiVaultException.Locked()))
    }

    // ---- The lock ------------------------------------------------------------------------------------------

    @Test
    fun aLockWhileTheQuestionsAreUp_takesTheScreenAndAllItHeld_andAnUnlockBringsNothingBack() {
        val viewModel = threeQuestions()
        val (result, _) = viewModel.importList(listWithThreeQuestions)
        val importId = result.outcome.asked.importId
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.KEEP_BOTH) }
        assertNotNull(viewModel.importChoices.pending)

        onMain { viewModel.lockVault() }

        assertTrue(viewModel.isLocked)
        assertNull("the questions, the answers and the first call's extras go with the lock", viewModel.importChoices.pending)
        assertNull(viewModel.importChoices.ended)

        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }

        assertNull("and do not come back after it", viewModel.importChoices.pending)
        assertNull(viewModel.importChoices.ended)
        // Nothing was imported, and the new session has no such import to answer.
        assertEquals(3, viewModel.entries().size)
        assertThrowsVault<FfiVaultException.NoImportWaiting> {
            viewModel.vaultRepository.requireHandle().resolveImport(importId, List(3) { FfiConflictChoice.KEEP_BOTH })
        }
        // Confirming and backing out of a screen that is no longer there do nothing.
        viewModel.confirm()
        viewModel.back()
        assertNull(viewModel.importChoices.ended)
    }

    @Test
    fun aLockThatLandsWhileTheImportIsBeingCarriedOut_showsNothing_andImportsNothing() {
        val viewModel = threeQuestions(stagedRepository())
        viewModel.importList(listWithThreeQuestions)
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        val reached = CountDownLatch(1)
        val release = CountDownLatch(1).also { gates += it }
        staged.last().beforeResolve = {
            reached.countDown()
            release.await()
        }

        val confirming = viewModel.importChoices.confirm()
        assertTrue(reached.await(10, TimeUnit.SECONDS))
        assertTrue("Import, Back and the choices are off while it runs", viewModel.importChoices.pending!!.busy)
        // Back does nothing while it runs.
        viewModel.back()
        assertNotNull(viewModel.importChoices.pending)

        onMain { viewModel.lockVault() }
        assertNull(viewModel.importChoices.pending)
        release.countDown() // the call now reaches a handle that has been locked
        runBlocking { withTimeout(20_000) { confirming.join() } }

        assertNull("the answer came back to a locked vault: it is shown to nobody", viewModel.importChoices.ended)
        assertNull(viewModel.importChoices.pending)
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        assertEquals(listOf(6u, 6u, 6u), listOf("alice", "bob", "carol").map { viewModel.entry(it).digits })
        assertEquals(3, viewModel.entries().size)
    }

    @Test
    fun anAnswerThatComesBackIntoALaterSession_isShownToNobody_evenWithAnotherImportWaitingThere() {
        val viewModel = threeQuestions(stagedRepository())
        viewModel.importList(listWithThreeQuestions)
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        val saved = CountDownLatch(1)
        val release = CountDownLatch(1).also { gates += it }
        // The core carries the import out and saves it — and the result is held on its way
        // back, as a slow device would hold it, until the vault has been locked and unlocked.
        staged.last().afterResolve = {
            saved.countDown()
            release.await()
        }

        val confirming = viewModel.importChoices.confirm()
        assertTrue(saved.await(10, TimeUnit.SECONDS))
        onMain { viewModel.lockVault() }
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        // A later session, with a question of its own on screen.
        val (later, _) = viewModel.importList(totpLine("alice", keyA, "&digits=7"), origin = ImportOrigin.PLAIN_LIST)
        val laterQuestion = viewModel.importChoices.pending!!
        assertTrue(later.outcome is FfiImportOutcome.NeedsChoices)

        release.countDown()
        runBlocking { withTimeout(20_000) { confirming.join() } }

        assertNull("nothing is said about an import from a session that is over", viewModel.importChoices.ended)
        assertSame("and the later session's question is untouched", laterQuestion, viewModel.importChoices.pending)
        assertFalse(laterQuestion.busy)
        // (The import itself was saved before the lock, and is in the vault the new session opened.)
        assertEquals(8u, viewModel.entry("bob").digits)
    }

    // ---- A link from another app ---------------------------------------------------------------------------

    @Test
    fun aLinkFromAnotherApp_waitsForTheQuestions_andForTheirResultToBeLeft_thenOpensOnce() {
        val viewModel = threeQuestions()
        viewModel.importList(listWithThreeQuestions)
        val link = totpLine("zed", keyD)

        onMain { viewModel.handleDeepLinkUri(link) }

        assertFalse("the link does not open over a question that is still open", viewModel.canOpenDeepLink)
        var opened = true
        onMain { opened = viewModel.openPendingDeepLink() }
        assertFalse(opened)
        assertNull(viewModel.pendingDraft)
        assertEquals("it is held, not dropped", link, viewModel.pendingDeepLinkUri)
        assertNotNull("and the questions are still there", viewModel.importChoices.pending)

        onMain { viewModel.importChoices.choose(1, FfiConflictChoice.USE_FILE) }
        viewModel.confirm()

        // The import went through as answered — the link changed nothing under it...
        assertEquals(
            FfiMergeReport(added = 1u, updated = 1u, skipped = 2u),
            (viewModel.importChoices.ended as ImportChoicesEnded.Imported).report,
        )
        // ...and the link still waits: Confirm entry over the import screen would drop a
        // result the user has not seen. (The screen takes the result; that changes nothing.)
        assertFalse("the link does not open over a result nobody has seen", viewModel.canOpenDeepLink)
        var taken: ImportChoicesEnded? = null
        onMain {
            taken = viewModel.importChoices.takeEnded(ImportOrigin.PLAIN_LIST)
            opened = viewModel.openPendingDeepLink()
        }
        assertNotNull(taken)
        assertFalse(opened)
        assertEquals(link, viewModel.pendingDeepLinkUri)
        // The same screen coming to the top again (a rotation) is not leaving it.
        onMain { ScreenScopedSecrets.onDestinationShown(Routes.IMPORT_PLAIN_LIST, viewModel) }
        assertFalse(viewModel.canOpenDeepLink)

        // The user leaves the result — "Done" goes back to the Import screen — and now the
        // link is handed over, once.
        onMain { ScreenScopedSecrets.onDestinationShown(Routes.IMPORT, viewModel) }
        assertTrue(viewModel.canOpenDeepLink)
        var openedAgain = true
        onMain {
            opened = viewModel.openPendingDeepLink()
            openedAgain = viewModel.openPendingDeepLink()
        }
        assertTrue(opened)
        assertNotNull(viewModel.pendingDraft)
        assertFalse("once", openedAgain)
        assertNull(viewModel.pendingDeepLinkUri)
    }

    @Test
    fun aLinkAlsoOpens_onceTheQuestionsAreBackedOutOf() {
        val viewModel = threeQuestions()
        viewModel.importList(listWithThreeQuestions)
        onMain { viewModel.handleDeepLinkUri(totpLine("zed", keyD)) }
        assertFalse(viewModel.canOpenDeepLink)

        viewModel.back()

        // Nothing was imported, so there is no result to wait for.
        assertTrue(viewModel.canOpenDeepLink)
        var opened = false
        onMain { opened = viewModel.openPendingDeepLink() }
        assertTrue(opened)
    }

    @Test
    fun aLinkWaits_whileTheReasonAnImportFailedIsOnTheScreen_andALockEndsEveryWait() {
        val viewModel = threeQuestions()
        viewModel.importList(listWithThreeQuestions)
        onMain { viewModel.handleDeepLinkUri(totpLine("zed", keyD)) }
        // Something else changes the vault: the import is over before it is answered.
        viewModel.vaultRepository.requireHandle().setFavorite(viewModel.entry("alice").id, true)

        viewModel.confirm()

        assertEquals(
            ImportChoicesCopy.INTERRUPTED,
            (viewModel.importChoices.ended as ImportChoicesEnded.Failed).message,
        )
        assertFalse("the link does not cover the reason the import failed", viewModel.canOpenDeepLink)

        // A lock drops the wait with everything else; the link itself is kept for the unlock.
        onMain { viewModel.lockVault() }
        assertFalse(viewModel.importChoices.holdsLinks)
        assertNotNull(viewModel.pendingDeepLinkUri)
    }

    // ---- A screen that is not the one that asked -----------------------------------------------------------

    @Test
    fun aQuestionWhoseScreenIsNoLongerOnTop_isBackedOutOf_notLeftWaiting() {
        val viewModel = threeQuestions()
        val (result, _) = viewModel.importList(listWithThreeQuestions)
        val importId = result.outcome.asked.importId

        // The import's own screen on top: nothing happens.
        var backingOut: kotlinx.coroutines.Job? = null
        onMain { backingOut = viewModel.importChoices.onScreenShown(ImportOrigin.PLAIN_LIST) }
        assertNull(backingOut)
        assertNotNull(viewModel.importChoices.pending)

        // Any other screen: the question cannot be answered from there. It is gone at once,
        // and the import is ended in the core by the back-out this started.
        onMain { backingOut = viewModel.importChoices.onScreenShown(null) }
        assertNull(viewModel.importChoices.pending)
        runBlocking { withTimeout(20_000) { backingOut!!.join() } }
        assertNull("and its news is not kept for a screen that is not there", viewModel.importChoices.ended)
        assertThrowsVault<FfiVaultException.NoImportWaiting> {
            viewModel.vaultRepository.requireHandle().resolveImport(importId, List(3) { FfiConflictChoice.KEEP_PHONE })
        }
    }

    // ---- The screen is left while its import is still being read (F1) --------------------------------------
    //
    // A screen that has been left stays composed, its coroutines alive, for the whole of its exit
    // animation — and the navigation has said it is no longer on top from the instant Back was
    // pressed. These tests hold the core's answer back, change what the navigation says, and
    // only then let the answer through: nothing in them depends on how long anything takes.

    /** The plain-list screen's own import call, started and left running; the core's answer is held at [gate]. */
    private inner class ImportHeldInTheCore(repository: VaultRepository = stagedRepository()) {
        val viewModel = threeQuestions(repository)
        val vault = staged.last()
        private val reached = CountDownLatch(1)
        private val gate = CountDownLatch(1).also { gates += it }

        /** Stands for the screen's `rememberCoroutineScope()`. */
        val screen = kotlinx.coroutines.CoroutineScope(Dispatchers.Main + kotlinx.coroutines.SupervisorJob())
        val call: kotlinx.coroutines.Deferred<ImportCall<FfiPlainListImportResult>?>

        init {
            vault.afterImport = {
                reached.countDown()
                gate.await(30, TimeUnit.SECONDS)
            }
            viewModel.onTop(ImportOrigin.PLAIN_LIST)
            call = screen.async {
                viewModel.importChoices.importing(
                    ImportOrigin.PLAIN_LIST,
                    { it.outcome },
                    { ImportExtras.PlainOtpauthList(it.badLines) },
                ) { handle -> handle.importPlainOtpauthList(listWithThreeQuestions) }
            }
            assertTrue("the core never got the call", reached.await(30, TimeUnit.SECONDS))
        }

        /** The import that is waiting in the core — its answer has been made and not yet handed back. */
        val importId: ULong get() = vault.lastImport!!.outcome.asked.importId

        fun letTheCoreAnswer() = gate.countDown()

        fun answer(): ImportCall<FfiPlainListImportResult>? = runBlocking { withTimeout(30_000) { call.await() } }

        fun nothingIsWaitingInTheCore() = assertThrowsVault<FfiVaultException.NoImportWaiting> {
            vault.coreResolve(importId, List(3) { FfiConflictChoice.KEEP_PHONE })
        }
    }

    private fun leaveWhileTheFileIsBeingRead(nowOnTop: String) {
        val held = ImportHeldInTheCore()
        val viewModel = held.viewModel
        // While the call is under way the screen says so, and a link from another app waits.
        var inFlight: ImportOrigin? = null
        onMain {
            inFlight = viewModel.importChoices.inFlight
            viewModel.handleDeepLinkUri(totpLine("zed", keyD))
        }
        assertEquals(ImportOrigin.PLAIN_LIST, inFlight)
        assertFalse("a link does not open over an import that is being read", viewModel.canOpenDeepLink)

        // The screen is left: the navigation says so at once. Its coroutine is still alive.
        onMain { ScreenScopedSecrets.onDestinationShown(nowOnTop, viewModel) }
        assertTrue(held.call.isActive)
        held.letTheCoreAnswer()
        val answer = held.answer() as ImportCall.Answered

        // The file asks — and nobody is asked: no questions are held for a screen that is not
        // the one on top, and the import is ended in the core.
        assertNull(answer.report)
        assertEquals(3, answer.result.outcome.asked.conflicts.size)
        eventually("the import call is over") { viewModel.importChoices.inFlight == null && held.vault.cancelsFinished.get() == 1 }
        assertNull(viewModel.importChoices.pending)
        assertNull(viewModel.importChoices.ended)
        assertEquals(listOf(held.importId), held.vault.cancelled.toList())
        held.nothingIsWaitingInTheCore()
        assertFalse(viewModel.importChoices.holdsLinks)

        // Coming back to the screen finds nothing of the abandoned file, and a new import
        // from it starts as any other.
        onMain { ScreenScopedSecrets.onDestinationShown(Routes.IMPORT_PLAIN_LIST, viewModel) }
        assertNull(viewModel.importChoices.pending)
        held.vault.afterImport = {}
        assertEquals(3, viewModel.importList(listWithThreeQuestions).first.outcome.asked.conflicts.size)
        assertEquals(3, viewModel.importChoices.pending!!.cards.size)
        assertEquals(3, viewModel.entries().size)
        held.screen.cancel()
    }

    @Test
    fun backWhileTheFileIsBeingRead_parksNoQuestionsBehindTheScreen_andEndsTheImportInTheCore() =
        leaveWhileTheFileIsBeingRead(nowOnTop = Routes.IMPORT)

    @Test
    fun goingOnToAnotherImportScreenWhileTheFileIsBeingRead_isTheSame() =
        leaveWhileTheFileIsBeingRead(nowOnTop = Routes.IMPORT_OTHER_APPS)

    @Test
    fun theScreensCoroutineEndingBeforeTheCoreAnswers_losesNoImport() {
        // A rotation: the screen's scope is cancelled and the screen is built again, on top as
        // before. The answer used to be thrown away with the scope — and the import left waiting
        // in the core, or cancelled, depending on a race. Now the questions are simply there.
        val rotated = ImportHeldInTheCore()
        rotated.screen.cancel()
        rotated.letTheCoreAnswer()
        eventually("the questions are up") { rotated.viewModel.importChoices.pending != null }
        assertEquals(3, rotated.viewModel.importChoices.pending!!.cards.size)
        assertTrue("nothing was cancelled", rotated.vault.cancelled.isEmpty())
        assertTrue("the screen that asked did not get the answer", rotated.call.isCancelled)
        rotated.viewModel.back()
        rotated.nothingIsWaitingInTheCore()
    }

    @Test
    fun theScreensCoroutineEndingAndTheScreenLeft_endsTheImportInTheCore() {
        val left = ImportHeldInTheCore()
        left.screen.cancel()
        onMain { ScreenScopedSecrets.onDestinationShown(Routes.SETTINGS, left.viewModel) }
        left.letTheCoreAnswer()
        eventually("the import is ended") { left.vault.cancelsFinished.get() == 1 && left.viewModel.importChoices.inFlight == null }
        assertNull(left.viewModel.importChoices.pending)
        assertEquals(listOf(left.importId), left.vault.cancelled.toList())
        left.nothingIsWaitingInTheCore()
    }

    @Test
    fun aLockWhileTheFileIsBeingRead_leavesNothing_andALaterSessionStartsClean() {
        val held = ImportHeldInTheCore()
        val viewModel = held.viewModel
        onMain { viewModel.lockVault() }
        assertNull(viewModel.importChoices.inFlight)
        held.letTheCoreAnswer()
        // The screen is told the call failed and given nothing to say: the vault locked, and
        // the Lock screen is what the user is looking at.
        assertNull((held.answer() as ImportCall.Failed).message)
        assertNull(viewModel.importChoices.pending)
        assertFalse(viewModel.importChoices.holdsLinks)

        // The same view model, unlocked again: the import of before is not there to answer.
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        assertNull(viewModel.importChoices.pending)
        assertEquals(3, viewModel.entries().size)
        assertThrowsVault<FfiVaultException.NoImportWaiting> {
            viewModel.vaultRepository.requireHandle().resolveImport(held.importId, List(3) { FfiConflictChoice.KEEP_PHONE })
        }
        held.screen.cancel()
    }

    @Test
    fun anImportIsNotStarted_forAScreenThatIsNotOnTop_norWhileQuestionsAreUp() {
        val viewModel = threeQuestions()
        var called = false
        fun tryFrom(origin: ImportOrigin): ImportCall<FfiPlainListImportResult>? = runBlocking(Dispatchers.Main) {
            viewModel.importChoices.importing(origin, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
                called = true
                handle.importPlainOtpauthList(listWithThreeQuestions)
            }
        }

        // Nothing has said an import screen is on top; then another one is.
        assertNull(tryFrom(ImportOrigin.PLAIN_LIST))
        viewModel.onTop(ImportOrigin.IMPORT_SCREEN)
        assertNull(tryFrom(ImportOrigin.PLAIN_LIST))
        assertFalse("the core was not called", called)

        // With questions up, a second import does not start — and so does not end the first.
        val (first, _) = viewModel.importList(listWithThreeQuestions)
        assertNull(tryFrom(ImportOrigin.PLAIN_LIST))
        assertFalse(called)
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        viewModel.confirm()
        assertEquals(
            FfiMergeReport(added = 1u, updated = 3u, skipped = 0u),
            (viewModel.importChoices.ended as ImportChoicesEnded.Imported).report,
        )
        assertEquals(3, first.outcome.asked.conflicts.size)
    }

    // ---- The core breaks a call off (F2) ------------------------------------------------------------------
    //
    // A panic in the core reaches the shell as the binding's own `InternalException`, which is
    // not an `FfiVaultException`. The real core cannot be made to panic, so the handle double
    // throws the binding's exception where the core would. Its text stands for whatever the
    // core might put there: nothing may show it, keep it or pass it on.

    private val panicText = "panicked at core/vault/src/lib.rs: alice JBSWY3DPEHPK3PXP"

    private fun theCoreBreaksOff(): Nothing = throw uniffi.ferrum_ffi.InternalException(panicText)

    @Test
    fun theCoreBreakingOffAnAnswer_readsAsAnInterruptedImport_andLeavesNothingBehind() {
        val viewModel = threeQuestions(stagedRepository())
        val (result, _) = viewModel.importList(listWithThreeQuestions)
        val importId = result.outcome.asked.importId
        val vault = staged.last()
        vault.resolveWith = { _, _ -> theCoreBreaksOff() }
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }

        viewModel.confirm()

        assertEquals(
            ImportChoicesEnded.Failed(ImportOrigin.PLAIN_LIST, "This import was interrupted. Import the file again."),
            viewModel.importChoices.ended,
        )
        assertNull(viewModel.importChoices.pending)
        // The import is ended in the core as well, whatever the broken call left of it.
        assertEquals(listOf(importId), vault.cancelled.toList())
        assertThrowsVault<FfiVaultException.NoImportWaiting> { vault.coreResolve(importId, List(3) { FfiConflictChoice.KEEP_PHONE }) }
        // The app is still running, with the vault as it was.
        assertEquals(listOf(6u, 6u, 6u), listOf("alice", "bob", "carol").map { viewModel.entry(it).digits })
    }

    @Test
    fun theCoreBreakingOffACancel_endsQuietly_whicheverWayTheImportWasBeingDropped() {
        // Back from the questions.
        val viewModel = threeQuestions(stagedRepository())
        viewModel.importList(listWithThreeQuestions)
        val vault = staged.last()
        vault.cancelWith = { theCoreBreaksOff() }

        viewModel.back()

        assertNull(viewModel.importChoices.pending)
        assertEquals(ImportChoicesEnded.Cancelled(ImportOrigin.PLAIN_LIST), viewModel.importChoices.ended)
        assertEquals(1, vault.cancelled.size)
        assertEquals(3, viewModel.entries().size)

        // The wrong number of answers, whose cancel breaks off too.
        onMain { viewModel.importChoices.takeEnded(ImportOrigin.PLAIN_LIST) }
        vault.cancelWith = null
        viewModel.importList(listWithThreeQuestions)
        vault.resolveWith = { id, choices -> vault.coreResolve(id, choices.dropLast(1)) }
        vault.cancelWith = { theCoreBreaksOff() }
        viewModel.confirm()
        assertNull(viewModel.importChoices.pending)
        assertEquals(
            ImportChoicesEnded.Failed(ImportOrigin.PLAIN_LIST, "This import was interrupted. Import the file again."),
            viewModel.importChoices.ended,
        )
    }

    @Test
    fun theCoreBreakingOffTheFirstCall_comesToEachOfTheFourScreens_asTheSameSentence_andLeavesNothing() {
        // Each import screen shows what the controller hands it and has no `catch` of its own
        // for the core, so what the controller hands each of the four is what each of them
        // says. (That a screen then puts `message` on the screen is its one line of drawing.)
        val viewModel = threeQuestions(stagedRepository())
        val vault = staged.last()
        for (origin in ImportOrigin.values()) {
            vault.importWith = { theCoreBreaksOff() }

            val call = viewModel.tryImportList(listWithThreeQuestions, origin)

            assertEquals(
                "$origin",
                "Ferrum couldn't finish this import. Nothing was imported.",
                (call as ImportCall.Failed).message,
            )
            // No call under way and no questions; the sentence is on the screen, so a link
            // from another app waits until that screen is left — and then nothing is held.
            assertNull(viewModel.importChoices.inFlight)
            assertNull(viewModel.importChoices.pending)
            assertTrue(viewModel.importChoices.holdsLinks)
            viewModel.onTop(null)
            assertFalse(viewModel.importChoices.holdsLinks)
            assertEquals(3, viewModel.entries().size)
            // And the next import from that screen goes through.
            vault.importWith = null
            assertEquals(3, viewModel.importList(listWithThreeQuestions, origin).first.outcome.asked.conflicts.size)
            assertEquals(origin, viewModel.importChoices.pending!!.origin)
            viewModel.back()
        }
    }

    @Test
    fun theCoreBreakingOffTheReadOfTheList_whenTheQuestionsAreBeingPutUp_endsTheImportThatAsked() {
        val viewModel = threeQuestions(stagedRepository())
        val vault = staged.last()
        // The import call answers — it asks — and then the read the cards are made from fails.
        vault.afterImport = { vault.listWith = { theCoreBreaksOff() } }

        val call = viewModel.tryImportList(listWithThreeQuestions)
        vault.listWith = null

        assertEquals("Ferrum couldn't finish this import. Nothing was imported.", (call as ImportCall.Failed).message)
        assertNull("no questions are held", viewModel.importChoices.pending)
        assertNull(viewModel.importChoices.inFlight)
        // The import that asked is not left waiting with nobody to answer it.
        val importId = vault.lastImport!!.outcome.asked.importId
        eventually("the import is ended in the core") { vault.cancelsFinished.get() == 1 }
        assertEquals(listOf(importId), vault.cancelled.toList())
        assertThrowsVault<FfiVaultException.NoImportWaiting> { vault.coreResolve(importId, List(3) { FfiConflictChoice.KEEP_PHONE }) }
        assertEquals(3, viewModel.entries().size)
    }

    @Test
    fun noneOfIt_keepsOrShowsWhatTheCoreSaidWhenItBrokeOff() {
        val viewModel = threeQuestions(stagedRepository())
        val vault = staged.last()
        // A first call that breaks off...
        vault.importWith = { theCoreBreaksOff() }
        val firstCall = viewModel.tryImportList(listWithThreeQuestions) as ImportCall.Failed
        // ...and an answer that does.
        vault.importWith = null
        viewModel.importList(listWithThreeQuestions)
        vault.resolveWith = { _, _ -> theCoreBreaksOff() }
        viewModel.confirm()

        val ended = viewModel.importChoices.ended as ImportChoicesEnded.Failed
        val shown = listOf(firstCall.message, firstCall.toString(), ended.message, ended.toString(), viewModel.importChoices.toString())
            .joinToString(" | ")
        for (private in listOf("panicked", "core/vault", "alice", "JBSWY3DPEHPK3PXP")) {
            assertFalse("\"$private\" is in: $shown", shown.contains(private))
        }
    }

    // ---- What a link from another app waits for, and what it does not (round 2d) ---------------------------

    @Test
    fun aLinkWaits_whileTheResultOfAnImportThatWentStraightIn_isOnItsScreen() {
        val viewModel = threeQuestions()
        val link = totpLine("zed", keyD)
        onMain { viewModel.handleDeepLinkUri(link) }

        // Nothing to ask about: the import is done by the first call, and its result is about
        // to be shown — where a link that opened now would cover it, and it would be dropped
        // unseen (an import's result goes when another screen covers the import screens).
        val (_, report) = viewModel.importList(totpLine("dave", keyD))
        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), report)
        assertNull(viewModel.importChoices.inFlight)
        assertFalse("the link does not open over a result nobody has seen", viewModel.canOpenDeepLink)
        var opened = true
        onMain { opened = viewModel.openPendingDeepLink() }
        assertFalse(opened)
        assertEquals(link, viewModel.pendingDeepLinkUri)

        // A second import from the same screen, also straight in: still held.
        viewModel.importList(totpLine("erin", keyD))
        assertFalse(viewModel.canOpenDeepLink)

        // The result is left ("Done"): the link is handed over.
        onMain { ScreenScopedSecrets.onDestinationShown(Routes.IMPORT, viewModel) }
        assertTrue(viewModel.canOpenDeepLink)
        onMain { opened = viewModel.openPendingDeepLink() }
        assertTrue(opened)
    }

    @Test
    fun aLinkWaits_whileTheReasonAFirstCallFailed_isOnItsScreen_butNotForALock() {
        val viewModel = threeQuestions()
        onMain { viewModel.handleDeepLinkUri(totpLine("zed", keyD)) }
        scratch.vaultDir.setWritable(false)
        val call = try {
            viewModel.tryImportList(totpLine("dave", keyD))
        } finally {
            scratch.vaultDir.setWritable(true)
        }
        assertNotNull((call as ImportCall.Failed).message)
        assertFalse("the link does not cover the reason the import failed", viewModel.canOpenDeepLink)
        onMain { ScreenScopedSecrets.onDestinationShown(Routes.IMPORT, viewModel) }
        assertTrue(viewModel.canOpenDeepLink)

        // A call that met the lock has nothing to show, and holds nothing.
        onMain { viewModel.lockVault() }
        val held = ImportHeldInTheCore()
        onMain { held.viewModel.lockVault() }
        held.letTheCoreAnswer()
        assertNull((held.answer() as ImportCall.Failed).message)
        assertFalse(held.viewModel.importChoices.holdsLinks)
        held.screen.cancel()
    }

    @Test
    fun aLinkDoesNotWaitForAFileThatIsStillBeingRead_andThatReadThenImportsNothing() {
        // The screen is reading the picked file — its own work, before anything is handed to
        // the core; the controller knows nothing of it, and holds nothing for it. A read can
        // stall for as long as another app's document provider likes, so nothing waits on one.
        val viewModel = threeQuestions(stagedRepository())
        viewModel.onTop(ImportOrigin.OTHER_APPS)
        onMain { viewModel.handleDeepLinkUri(totpLine("zed", keyD)) }
        assertTrue("a link opens while a file is only being read", viewModel.canOpenDeepLink)
        var opened = false
        onMain {
            opened = viewModel.openPendingDeepLink()
            // Confirm entry is now on top, as the navigation would say.
            ScreenScopedSecrets.onDestinationShown(Routes.CONFIRM_ENTRY, viewModel)
        }
        assertTrue(opened)

        // The read finishes after all, and the screen — covered, still composed — asks for its
        // import. Nothing is started for a screen that is not on top: the core is not called.
        var called = false
        val late = runBlocking(Dispatchers.Main) {
            viewModel.importChoices.importing(ImportOrigin.OTHER_APPS, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
                called = true
                handle.importPlainOtpauthList(listWithThreeQuestions)
            }
        }
        assertNull(late)
        assertFalse("the core was not called", called)
        assertNull(staged.last().lastImport)
        assertNull(viewModel.importChoices.pending)
        assertEquals(3, viewModel.entries().size)
        assertEquals(listOf(6u, 6u, 6u), listOf("alice", "bob", "carol").map { viewModel.entry(it).digits })
    }

    // ---- The wrong number of answers, and what happens while it is being cleared up (F4) ------------------

    @Test
    fun whileARefusedAnswerIsBeingClearedUp_theQuestionStaysUp_andALockThenStillLeavesNothing() {
        val viewModel = threeQuestions(stagedRepository())
        val (result, _) = viewModel.importList(listWithThreeQuestions)
        val importId = result.outcome.asked.importId
        val vault = staged.last()
        vault.resolveWith = { id, choices -> vault.coreResolve(id, choices.dropLast(1)) }
        onMain { viewModel.handleDeepLinkUri(totpLine("zed", keyD)) }

        // The refusal leaves the import waiting, so it is cancelled — and while that cancel is
        // on its way: the question is still up and busy, a link is still held... and the vault
        // locks.
        var upDuringTheCancel = false
        var busyDuringTheCancel = false
        var linkHeldDuringTheCancel = false
        vault.beforeCancel = {
            onMain {
                upDuringTheCancel = viewModel.importChoices.pending != null
                busyDuringTheCancel = viewModel.importChoices.pending?.busy == true
                linkHeldDuringTheCancel = !viewModel.canOpenDeepLink
                viewModel.lockVault()
            }
        }

        viewModel.confirm()

        assertTrue(upDuringTheCancel)
        assertTrue(busyDuringTheCancel)
        assertTrue("the link is held for as long as the question is being dealt with", linkHeldDuringTheCancel)
        // After the lock nothing is written: no message for a screen that is gone, nothing that
        // holds a link back once the vault is open again.
        assertNull(viewModel.importChoices.ended)
        assertNull(viewModel.importChoices.pending)
        assertFalse(viewModel.importChoices.holdsLinks)
        assertEquals(listOf(importId), vault.cancelled.toList())
    }

    // ---- A Google Authenticator code that asks --------------------------------------------------------------

    private fun varint(value: Long): ByteArray {
        val out = ByteArrayOutputStream()
        var rest = value
        while (rest and 0x7F.inv().toLong() != 0L) {
            out.write(((rest and 0x7F) or 0x80).toInt())
            rest = rest ushr 7
        }
        out.write(rest.toInt())
        return out.toByteArray()
    }

    private fun number(field: Int, value: Long) = varint((field shl 3).toLong()) + varint(value)

    private fun bytes(field: Int, value: ByteArray) = varint(((field shl 3) or 2).toLong()) + varint(value.size.toLong()) + value

    /** One `OtpParameters` record of a migration payload: a TOTP account with SHA1. */
    private fun migrationAccount(secret: ByteArray, name: String, issuer: String, eightDigits: Boolean) =
        bytes(1, secret) + bytes(2, name.toByteArray()) + bytes(3, issuer.toByteArray()) +
            number(4, 1) + number(5, if (eightDigits) 2 else 1) + number(6, 2)

    private fun migrationCode(vararg accounts: ByteArray, batchSize: Int, batchIndex: Int): String {
        val payload = accounts.fold(ByteArray(0)) { all, account -> all + bytes(1, account) } +
            number(2, 1) + number(3, batchSize.toLong()) + number(4, batchIndex.toLong())
        return "otpauth-migration://offline?data=" + URLEncoder.encode(Base64.encodeToString(payload, Base64.NO_WRAP), "UTF-8")
    }

    @Test
    fun aGoogleCodeThatAsks_waitsForItsAnswer_keepsWhatTheResultNeeds_andTheNextCodeEndsIt() {
        // "JBSWY3DPEHPK3PXP" is these ten bytes.
        val secretA = byteArrayOf(0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte())
        val viewModel = unlocked { vault -> vault.addEntry(typed("alice", keyA)) }
        val first = migrationCode(
            migrationAccount(secretA, "alice", "Example", eightDigits = true),
            migrationAccount("another secret".toByteArray(), "new@example.com", "Example", eightDigits = false),
            // An account with no secret: one of those the code holds and nothing can use.
            migrationAccount(ByteArray(0), "broken", "Example", eightDigits = false),
            batchSize = 2,
            batchIndex = 0,
        )

        val call = viewModel.importFrom(
            ImportOrigin.GOOGLE_AUTHENTICATOR,
            { it.outcome },
            { ImportExtras.GoogleBatch(it.unsupported, it.batchIndex, it.batchSize) },
        ) { it.importGoogleMigration(first) }
        val result: FfiGoogleMigrationImportResult = call.result
        val batch = call.extras as ImportExtras.GoogleBatch
        val report = call.report

        // It asks — so nothing of the code is in the vault yet, not even the new account.
        assertNull(report)
        assertEquals(1, viewModel.entries().size)
        assertEquals(3u, result.total)
        assertEquals(1u, result.unsupported)
        assertEquals("1 account could not be imported.", ImportResultFormatting.unsupportedCalloutOrNull(result.unsupported))
        val pending = viewModel.importChoices.pending!!
        assertEquals(ImportOrigin.GOOGLE_AUTHENTICATOR, pending.origin)
        assertEquals(listOf(ConflictRow("Digits", "6", "8")), pending.cards.single().rows)
        assertEquals(FfiImportForecast(toAdd = 1u, toSkip = 0u), pending.rest)

        onMain { viewModel.importChoices.choose(0, FfiConflictChoice.KEEP_BOTH) }
        viewModel.confirm()

        // The scanner gets the code's report with what the first call said about the batch.
        val ended = viewModel.importChoices.ended as ImportChoicesEnded.Imported
        assertEquals(FfiMergeReport(added = 2u, updated = 0u, skipped = 0u), ended.report)
        assertEquals(ImportExtras.GoogleBatch(unsupported = 1u, batchIndex = 0u, batchSize = 2u), ended.extras)
        assertEquals("Code 1 of 2", ImportResultFormatting.batchProgressLabel(batch.batchIndex, batch.batchSize))
        assertEquals(3, viewModel.entries().size)

        // A code that asks has to be answered or backed out of before the next: scanning the
        // next one ends it in the core. (The screen cannot do this — the camera is not there
        // while the questions are — so it is done to the core directly.)
        val next = migrationCode(
            migrationAccount("a third secret".toByteArray(), "third@example.com", "Example", eightDigits = false),
            batchSize = 2,
            batchIndex = 1,
        )
        val handle = viewModel.vaultRepository.requireHandle()
        val asking = handle.importPlainOtpauthList(totpLine("alice", keyA, "&digits=7")).outcome.asked
        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), handle.importGoogleMigration(next).outcome.imported)
        assertThrowsVault<FfiVaultException.NoImportWaiting> { handle.resolveImport(asking.importId, listOf(FfiConflictChoice.USE_FILE)) }
    }

    // ---- An import that changed the vault is recorded, for the backup reminder ----------------------------
    //
    // Owner's decision of 2026-12-13 ("apps remember the import"): beside "last export at" the
    // app records "an import changed the vault at T", because an account that an import adds
    // from a Ferrum backup keeps the file's dates and the core's `hasChangedSince` does not
    // count it. Every import comes through the controller, so the controller records it — when
    // the report says at least one account was added or updated, and not otherwise.

    private fun AppViewModel.importRecordedAt(): Long? = settingsRepository.lastImportChangeTimestamp

    private fun nowSeconds() = System.currentTimeMillis() / 1000L

    @Test
    fun anImportThatAddsAnAccount_isRecorded_andOneThatOnlySkips_isNot() {
        val viewModel = unlocked { vault -> vault.addEntry(typed("alice", keyA)) }
        assertNull(viewModel.importRecordedAt())

        // The same account again: nothing to add, nothing to ask. It changed nothing.
        val (_, skipped) = viewModel.importList(totpLine("alice", keyA))
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 1u), skipped)
        assertNull("an import that only skipped records nothing", viewModel.importRecordedAt())
        // ...and neither does one the core refuses, or one that holds nothing it can use.
        viewModel.importList("this is not a link")
        assertNull(viewModel.importRecordedAt())

        val before = nowSeconds()
        val (_, added) = viewModel.importList(totpLine("bob", keyB))
        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), added)

        val recorded = viewModel.importRecordedAt()
        assertNotNull("an import that added an account is recorded", recorded)
        assertTrue("at the time it finished", recorded!! in before..nowSeconds())
        // Where "last export at" is kept, so that it is there after a restart.
        assertEquals(recorded, scratch.settings().lastImportChangeTimestamp)
        assertNull("it is not an export", scratch.settings().lastExportTimestamp)
    }

    @Test
    fun anImportThatAsks_isRecordedWhenItsAnswerChangesTheVault_andNotBeforeOrOtherwise() {
        val viewModel = threeQuestions()

        // Asking has changed nothing.
        viewModel.importList(listWithThreeQuestions)
        assertNotNull(viewModel.importChoices.pending)
        assertNull("nothing is recorded while the questions are up", viewModel.importRecordedAt())

        // Backed out of: nothing was imported.
        viewModel.back()
        assertNull(viewModel.importRecordedAt())

        // Answered "this phone" for all three, from a list with nothing new in it: the import
        // is carried out and changes nothing.
        onMain { viewModel.importChoices.takeEnded(ImportOrigin.PLAIN_LIST) }
        viewModel.importList(listOf(totpLine("alice", keyA, "&digits=8"), totpLine("bob", keyB, "&digits=8")).joinToString("\n"))
        viewModel.confirm()
        assertEquals(FfiMergeReport(added = 0u, updated = 0u, skipped = 2u), viewModel.reportOfTheAnswers())
        assertNull("an answer that kept everything as it was records nothing", viewModel.importRecordedAt())

        // Answered "the file" for one: an account was updated.
        onMain { viewModel.importChoices.takeEnded(ImportOrigin.PLAIN_LIST) }
        viewModel.importList(totpLine("alice", keyA, "&digits=8"))
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        val before = nowSeconds()
        viewModel.confirm()
        assertEquals(FfiMergeReport(added = 0u, updated = 1u, skipped = 0u), viewModel.reportOfTheAnswers())
        assertTrue(viewModel.importRecordedAt()!! in before..nowSeconds())
    }

    @Test
    fun everyKindOfImport_isRecordedTheSameWay_aBackupAnotherAppsFileAndAGoogleCode() {
        // The pasted list is above. The other three screens call the same controller with their
        // own call; each is recorded by its report, whichever call made it.
        val source = unlocked { vault -> vault.addEntry(typed("dave", keyD)) }
        val backup = source.backup()
        onMain { source.lockVault() }
        scratch.vaultFile.delete()

        val viewModel = unlocked { vault -> vault.addEntry(typed("alice", keyA)) }
        fun recordedBy(import: () -> Unit): Boolean {
            onMain { viewModel.settingsRepository.clearBackupHistory() }
            import()
            return viewModel.importRecordedAt() != null
        }

        assertTrue("a Ferrum backup", recordedBy { viewModel.importBackup(backup) })
        assertFalse("the same backup again: all skipped", recordedBy { viewModel.importBackup(backup) })
        assertTrue("another app's file", recordedBy {
            viewModel.importFrom(
                ImportOrigin.OTHER_APPS,
                { it.outcome },
                { ImportExtras.ThirdParty(it.total, it.skipped, ThirdPartySource.AEGIS) },
            ) { handle -> handle.importAegis(aegis("erin", keyC, "from Aegis")) }
        })
        assertTrue("a Google Authenticator code", recordedBy {
            val code = migrationCode(
                migrationAccount("a google secret".toByteArray(), "frank@example.com", "Example", eightDigits = false),
                batchSize = 1,
                batchIndex = 0,
            )
            viewModel.importFrom(
                ImportOrigin.GOOGLE_AUTHENTICATOR,
                { it.outcome },
                { ImportExtras.GoogleBatch(it.unsupported, it.batchIndex, it.batchSize) },
            ) { handle -> handle.importGoogleMigration(code) }
        })
        assertEquals(4, viewModel.entries().size)
    }

    @Test
    fun accountsRestoredFromAnOldBackup_makeTheReminderSpeak_thoughTheCoreSeesNoChange_andAnExportQuietsIt() {
        // The backup: carol, dated now.
        val source = unlocked { vault -> vault.addEntry(typed("carol", keyC)) }
        val backup = source.backup()
        onMain { source.lockVault() }
        scratch.vaultFile.delete()
        val viewModel = unlocked { vault -> vault.addEntry(typed("alice", keyA)) }

        // Time passes, and the phone's vault is exported: everything in it, and in the backup,
        // is dated before that export.
        Thread.sleep(2_100)
        val exportedAt = nowSeconds() - 1
        onMain { viewModel.settingsRepository.setLastExportTimestamp(exportedAt) }
        fun reminderSpeaks(): Boolean = BackupBannerPolicy.changedSinceLastExport(
            coreSaysChanged = viewModel.handle().hasChangedSince(viewModel.settingsRepository.lastExportTimestamp ?: 0L),
            lastImportChangeAt = viewModel.settingsRepository.lastImportChangeTimestamp,
            lastExportAt = viewModel.settingsRepository.lastExportTimestamp,
        )
        assertFalse("just exported: nothing to remind of", reminderSpeaks())

        // The old backup is imported. Carol arrives with the file's dates.
        val (_, report) = viewModel.importBackup(backup)
        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), report)
        assertEquals(2, viewModel.entries().size)
        assertFalse(
            "the core does not count an account that kept the file's dates — which is why the app records the import",
            viewModel.handle().hasChangedSince(exportedAt),
        )
        assertTrue("the reminder speaks all the same: the vault holds an account no export of this phone has", reminderSpeaks())

        // A later export quiets it by being later. Nothing is cleared.
        onMain { viewModel.settingsRepository.setLastExportTimestamp(nowSeconds()) }
        assertFalse(reminderSpeaks())
        assertNotNull(viewModel.importRecordedAt())
    }

    @Test
    fun anAccountAddedFromALinkAScanOrByHand_makesTheReminderSpeakThroughTheCoresOwnDates_andIsNotRecordedAsAnImport() {
        val viewModel = unlocked { vault -> vault.addEntry(typed("alice", keyA)) }
        Thread.sleep(2_100)
        val exportedAt = nowSeconds() - 1
        assertFalse(viewModel.handle().hasChangedSince(exportedAt))

        // What Confirm entry's Save does, whichever of the three ways the draft came.
        viewModel.handle().addEntry(typed("bob", keyB))

        assertTrue("the core dates a new account at its adding, and says so", viewModel.handle().hasChangedSince(exportedAt))
        assertNull("so nothing is recorded for it: one path, counted once", viewModel.importRecordedAt())
        assertTrue(BackupBannerPolicy.changedSinceLastExport(true, viewModel.importRecordedAt(), exportedAt))
    }

    @Test
    fun anImportThatSavedAndThenBrokeOff_isRecorded_thoughItsNumbersNeverCame() {
        val viewModel = unlocked(stagedRepository()) { vault -> vault.addEntry(typed("alice", keyA)) }
        val vault = staged.last()
        // The core saves the import and breaks off before it answers.
        vault.importWith = { text ->
            vault.coreImport(text)
            theCoreBreaksOff()
        }

        val call = viewModel.tryImportList(totpLine("bob", keyB))

        assertEquals("Ferrum couldn't finish this import. Nothing was imported.", (call as ImportCall.Failed).message)
        assertEquals("the account is in the vault all the same", 2, viewModel.entries().size)
        // The sentence could not know. The reminder must: an unneeded one is the safe mistake.
        assertNotNull(viewModel.importRecordedAt())
    }

    @Test
    fun anImportOrAnAnswerThatBrokeOff_isRecordedAsOneThatMayHaveChangedTheVault_andARefusedOneIsNot() {
        val viewModel = threeQuestions(stagedRepository())
        val vault = staged.last()

        // Refused by the core (too many accounts, a save that failed...): it said nothing changed.
        vault.importWith = { throw FfiVaultException.Io("disk") }
        viewModel.tryImportList(listWithThreeQuestions)
        assertNull("a refusal is an answer: nothing changed", viewModel.importRecordedAt())

        // Broken off before anything is known.
        vault.importWith = { theCoreBreaksOff() }
        viewModel.tryImportList(listWithThreeQuestions)
        assertNotNull("a call that broke off may have saved", viewModel.importRecordedAt())

        // The same for an answer to the questions that breaks off after its save.
        onMain { viewModel.settingsRepository.clearBackupHistory() }
        vault.importWith = null
        viewModel.importList(listWithThreeQuestions)
        assertNull(viewModel.importRecordedAt())
        vault.resolveWith = { id, choices ->
            vault.coreResolve(id, choices)
            theCoreBreaksOff()
        }
        onMain { viewModel.importChoices.chooseAll(FfiConflictChoice.USE_FILE) }
        viewModel.confirm()
        assertEquals(
            ImportChoicesEnded.Failed(ImportOrigin.PLAIN_LIST, "This import was interrupted. Import the file again."),
            viewModel.importChoices.ended,
        )
        assertEquals("it was carried out", 8u, viewModel.entry("alice").digits)
        assertNotNull(viewModel.importRecordedAt())

        // A cancel that breaks off records nothing: cancelling changes nothing.
        onMain {
            viewModel.settingsRepository.clearBackupHistory()
            viewModel.importChoices.takeEnded(ImportOrigin.PLAIN_LIST)
        }
        vault.resolveWith = null
        viewModel.importList(totpLine("alice", keyA, "&digits=7"))
        vault.cancelWith = { theCoreBreaksOff() }
        viewModel.back()
        assertNull(viewModel.importRecordedAt())
    }

    @Test
    fun anImportWhoseSaveLandsAsTheAppLocks_isRecorded_thoughItsResultIsShownToNobody() {
        val viewModel = unlocked(stagedRepository()) { vault -> vault.addEntry(typed("alice", keyA)) }
        val vault = staged.last()
        // The core has saved the import and is about to hand its answer back; the app locks.
        vault.afterImport = { onMain { viewModel.lockVault() } }

        val call = viewModel.tryImportList(totpLine("bob", keyB))

        assertEquals("the lock takes over: no result, no sentence", null, (call as ImportCall.Failed).message)
        assertTrue(viewModel.isLocked)
        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), vault.lastImport!!.outcome.imported)
        // The vault changed, on disk, whoever saw it. After the next unlock the reminder has to know.
        assertNotNull("the import that landed under the lock is recorded", scratch.settings().lastImportChangeTimestamp)
    }

    // ---- A pasted list is held no longer than the core call needs it -------------------------------------
    //
    // Owner's decision of 2026-12-13 ("empty it at the start"). The screen empties its field
    // as the import starts and hands the list on in a [PastedList]; these hold the other half:
    // that once the core has answered, nothing — not the controller, not its closure, not the
    // questions it is holding — still refers to the text.

    /** A list that nothing refers to but the [PastedList] it is in, and a way to see whether it is still held. */
    private fun aListNothingElseHolds(lines: String): Pair<PastedList, java.lang.ref.WeakReference<String>> {
        val text = StringBuilder(lines).append('\n').toString()
        return PastedList(text) to java.lang.ref.WeakReference(text)
    }

    private fun collected(reference: java.lang.ref.WeakReference<String>): Boolean {
        repeat(40) {
            Runtime.getRuntime().gc()
            System.runFinalization()
            if (reference.get() == null) return true
            Thread.sleep(50)
        }
        return false
    }

    @Test
    fun aPastedList_isReferredToByNothing_onceTheCoreHasAnswered_whileItsQuestionsStayUp() {
        val viewModel = threeQuestions()
        val (list, text) = aListNothingElseHolds(listWithThreeQuestions)
        // While the import has not started the list is held, and the collector leaves it alone.
        assertFalse("held until the core is called", collected(text))

        val call = viewModel.tryImportFrom(ImportOrigin.PLAIN_LIST, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
            handle.importPlainOtpauthList(list.takeForTheCore())
        }

        assertTrue(call is ImportCall.Answered)
        val pending = viewModel.importChoices.pending
        assertNotNull("the list asked its questions, and they are up", pending)
        assertEquals(3, pending!!.cards.size)
        assertTrue("nothing in the app refers to the pasted text while the questions wait", collected(text))
        assertNotNull(viewModel.importChoices.pending)
        assertNull("and the screen has nothing to put back in its field", list.takeBackUnused())

        // Back from the questions: still nothing, and nothing imported.
        viewModel.back()
        assertEquals(ImportChoicesEnded.Cancelled(ImportOrigin.PLAIN_LIST), viewModel.importChoices.ended)
        assertEquals(listOf(6u, 6u, 6u), listOf("alice", "bob", "carol").map { viewModel.entry(it).digits })
    }

    @Test
    fun aPastedList_whoseImportWasNeverStarted_goesBackToItsField_andOneThatWasStartedDoesNot() {
        val viewModel = threeQuestions()
        val lines = totpLine("dave", keyD)

        // Not started: this screen is not the one on top.
        val unsent = PastedList(lines)
        viewModel.onTop(ImportOrigin.OTHER_APPS)
        val notStarted = runBlocking(Dispatchers.Main) {
            viewModel.importChoices.importing(ImportOrigin.PLAIN_LIST, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
                handle.importPlainOtpauthList(unsent.takeForTheCore())
            }
        }
        assertNull("the import was not started", notStarted)
        assertEquals("so the list is still the user's to import", lines, unsent.takeBackUnused())
        assertNull("once", unsent.takeBackUnused())
        assertEquals(3, viewModel.entries().size)

        // Started, and it failed: the save could not be written. The list is gone all the same.
        val sent = PastedList(lines)
        scratch.vaultDir.setWritable(false)
        val failed = try {
            viewModel.tryImportFrom(ImportOrigin.PLAIN_LIST, { it.outcome }, { ImportExtras.PlainOtpauthList(it.badLines) }) { handle ->
                handle.importPlainOtpauthList(sent.takeForTheCore())
            }
        } finally {
            scratch.vaultDir.setWritable(true)
        }
        assertEquals("Ferrum couldn't save your vault. Nothing was imported.", (failed as ImportCall.Failed).message)
        assertNull("an import that was started has taken the list, however it ended", sent.takeBackUnused())
        assertEquals(3, viewModel.entries().size)

        // And a list that is let go of holds nothing.
        val dropped = PastedList(lines).also { it.drop() }
        assertNull(dropped.takeBackUnused())
        assertEquals("", dropped.takeForTheCore())
        assertFalse("never the text", PastedList(lines).toString().contains("otpauth"))
    }

    // ---- Support ---------------------------------------------------------------------------------------------

    private inline fun <reified E : FfiVaultException> assertThrowsVault(call: () -> Any?) {
        try {
            call()
        } catch (e: FfiVaultException) {
            assertTrue("expected ${E::class.java.simpleName}, got ${e.javaClass.simpleName}", e is E)
            return
        }
        throw AssertionError("expected ${E::class.java.simpleName}, but the call went through")
    }
}
