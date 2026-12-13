package com.ferrumsec.authenticator

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.runtime.toMutableStateList
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiBadLine
import uniffi.ferrum_ffi.FfiConflictChoice
import uniffi.ferrum_ffi.FfiConflictField
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiImportConflict
import uniffi.ferrum_ffi.FfiImportForecast
import uniffi.ferrum_ffi.FfiImportOutcome
import uniffi.ferrum_ffi.FfiImportWarning
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * An import that asks which one to keep (`FORMAT.md` §6 rules 1 and 2; the owner's decisions of
 * 2026-12-12; the design's `s10`, "10 Import choices").
 *
 * Every `import_*` call of the core ends one of two ways: the import is done, or the file holds
 * accounts the vault already has, with something the vault's entries have not got — and then
 * **nothing has been imported**, and the import waits in the vault handle for one answer per
 * account ([uniffi.ferrum_ffi.VaultHandleInterface.resolveImport]) or to be dropped
 * ([uniffi.ferrum_ffi.VaultHandleInterface.cancelImport]).
 *
 * The vault "has" an account of the file in one of two ways, and a question looks the same for
 * both: it is the same entry (a backup of this vault — then the names can differ too, and a row
 * says so), or the same account under another id (any other file). An import changes an entry
 * the phone already has in no other way than by an answer.
 *
 * This file is everything about that wait that is not drawing: what the screen holds
 * ([PendingImportChoices]), what it says ([ImportChoicesCopy]), and what happens when the user
 * confirms, backs out, or the vault locks under it ([ImportChoicesController]).
 *
 * No seed is in any of it: a question names an account by what the code list already shows.
 * **But an issuer, an account name and a note are the user's own data** — a note is where people
 * keep recovery codes — so none of it may reach a log, an exception message, or anything that
 * outlives the process:
 *
 * - every type here that holds such text has a `toString()` that does not print it (the
 *   generated one of a data class would);
 * - none of it is `Parcelable` or `Serializable`, nothing of the choices screen is kept in
 *   saved instance state, and the import's number is never written anywhere — it means something
 *   only inside the process that was given it. After process death there is no choices screen
 *   to come back to: the user is where they would be with no import in progress.
 *
 * Several questions of one import may be about the same account on the phone (the file holds it
 * twice), so a question is identified by its **position** in the list, never by the entry's id.
 */

/** Which screen started the import, and so shows its questions and gets its result. */
enum class ImportOrigin { IMPORT_SCREEN, GOOGLE_AUTHENTICATOR, PLAIN_LIST, OTHER_APPS }

/**
 * What the first `import_*` call returned besides its outcome. It is the same whether the
 * import went straight through or had to ask, and the result shown after the questions needs
 * it — so it is kept with them.
 */
sealed class ImportExtras {
    data class FerrumVault(val total: UInt, val skipped: List<FfiImportWarning>) : ImportExtras()

    /** One scanned Google Authenticator code. */
    data class GoogleBatch(val unsupported: UInt, val batchIndex: UInt?, val batchSize: UInt?) : ImportExtras()

    data class PlainOtpauthList(val badLines: List<FfiBadLine>) : ImportExtras()

    data class Ente(val badLines: List<FfiBadLine>) : ImportExtras()

    data class ThirdParty(val total: UInt, val skipped: List<FfiImportWarning>, val source: ThirdPartySource) : ImportExtras()

    /**
     * The finished import as the result card shows it. `null` for one Google code: the scanner
     * adds each code to its running totals and reports them together.
     */
    fun outcome(report: FfiMergeReport): ImportOutcome? = when (this) {
        is FerrumVault -> ImportOutcome.FerrumVault(report, total, skipped)
        is PlainOtpauthList -> ImportOutcome.PlainOtpauthList(report, badLines)
        is Ente -> ImportOutcome.Ente(report, badLines)
        is ThirdParty -> ImportOutcome.ThirdParty(report, total, skipped, source)
        is GoogleBatch -> null
    }

    /** What kind, and nothing of what it holds: skipped rows and bad lines name the file's accounts. */
    final override fun toString(): String = "ImportExtras.${javaClass.simpleName}"
}

/** One row of a question: a setting the file's entry offers, on both sides. */
data class ConflictRow(
    val label: String,
    val onPhone: String,
    val inFile: String,
    /** The phone's side is "None" or "—": drawn muted, as nothing to keep. */
    val phoneHasNone: Boolean = false,
    /** The file's side is "None" or "—": drawn muted, as nothing to take. */
    val fileHasNone: Boolean = false,
    /** Free text the user wrote: up to three lines, then cut. The other values are a word or a number. */
    val freeText: Boolean = false,
) {
    /** The label is one of a few fixed words. The values may be a name or a note, and are not printed. */
    override fun toString(): String = "ConflictRow($label)"
}

/** One account the import asks about, ready to draw. */
data class ConflictCard(
    /** The first line, as the code list's row has it: the issuer, or the account name without one. */
    val title: String,
    /** The second line: the account name. */
    val account: String,
    /** What the avatar's colour and letter are taken from, as on the code list. */
    val avatarLabel: String,
    val rows: List<ConflictRow>,
    /** The card as one sentence for a screen reader. */
    val spoken: String,
) {
    /** How many rows, and nothing else: the rest is the user's account names and notes. */
    override fun toString(): String = "ConflictCard(${rows.size} rows)"
}

/** Every word on the choices screen, and how its rows are built. Plain functions, so tests pin them. */
object ImportChoicesCopy {
    const val TITLE = "Choose which to keep"
    const val SET_ALL = "Set all"
    const val THIS_PHONE = "This phone"
    const val THE_FILE = "The file"
    const val KEEP_BOTH = "Keep both"
    const val IMPORT = "Import"
    const val NOTHING_CHANGES = "Nothing changes until you import."

    /** A side with no issuer, or no note. */
    const val NONE = "None"

    /** The side that has no period, or no counter. */
    const val NO_VALUE = "—"

    /** The import was ended by something else before it could be carried out. */
    const val INTERRUPTED = "This import was interrupted. Import the file again."

    /** Appended to a reason the import could not be carried out, where that reason does not say so itself. */
    const val NOTHING_IMPORTED = "Nothing was imported."

    fun subtitle(conflicts: Int): String =
        if (conflicts == 1) {
            "1 account in this file is already on this phone, with different settings."
        } else {
            "$conflicts accounts in this file are already on this phone, with different settings."
        }

    /**
     * What the import will do with every other entry of the file, whatever is chosen — or
     * `null` when there is no other entry. [NOTHING_CHANGES] follows it on a line of its own.
     */
    fun forecast(rest: FfiImportForecast): String? {
        // Everything the core forecasts, in the order it is said. (Nothing is "updated" in
        // it: an entry the phone already has changes only by an answer.) One thing only: a
        // sentence of its own. Both: a list, whose first part carries "will be".
        val parts = listOf(rest.toAdd to "added", rest.toSkip to "skipped")
            .filter { (count, _) -> count != 0u }
        return when (parts.size) {
            0 -> null
            1 -> {
                val (count, word) = parts.single()
                if (count == 1u) "1 other account in this file will be $word." else "$count other accounts in this file will be $word."
            }
            else -> "Other accounts in this file: " +
                parts.mapIndexed { index, (count, word) -> if (index == 0) "$count will be $word" else "$count $word" }
                    .joinToString(", ") + "."
        }
    }

    fun choiceLabel(choice: FfiConflictChoice): String = when (choice) {
        FfiConflictChoice.KEEP_PHONE -> THIS_PHONE
        FfiConflictChoice.USE_FILE -> THE_FILE
        FfiConflictChoice.KEEP_BOTH -> KEEP_BOTH
    }

    /** As the manual-entry screen names the two types. */
    fun typeName(type: FfiOtpType): String = when (type) {
        FfiOtpType.TOTP -> "Time-based (TOTP)"
        FfiOtpType.HOTP -> "Counter-based (HOTP)"
    }

    /**
     * The rows of one question: **the ones [FfiImportConflict.differs] names, in that order, and
     * no others.** The two sides are never compared here — the core's comparison is not
     * "different" (a counter in the file that is behind the phone's is not on offer; neither is
     * a note the file has not got), and a row made from a comparison of our own would show
     * something no answer does anything about.
     *
     * [phone] is the phone's entry of that account — the one the list holds under the
     * conflict's `entryId` — for what the conflict does not repeat: its names, which are not
     * the file's where the two are copies of one entry that has been renamed, and its note.
     * `null` if the list no longer has it.
     */
    fun rows(conflict: FfiImportConflict, phone: FfiEntry?): List<ConflictRow> =
        conflict.differs.map { field -> row(field, conflict, phone) }

    /**
     * One row. **A single `when` over every field the core can name, with no `else`**: a field
     * the core gains does not compile until it has a label and both of its values here.
     */
    private fun row(field: FfiConflictField, conflict: FfiImportConflict, phone: FfiEntry?): ConflictRow {
        val onPhone = conflict.onPhone
        val inFile = conflict.inFile
        return when (field) {
            // The names, labelled as the Edit account form labels them. The question carries
            // the file's; the phone's are on the phone's entry.
            FfiConflictField.ISSUER -> text("Issuer", phone?.issuer, conflict.issuer)
            FfiConflictField.ACCOUNT -> text("Account", phone?.account, conflict.account)
            FfiConflictField.OTP_TYPE -> setting("Type", typeName(onPhone.otpType), typeName(inFile.otpType))
            FfiConflictField.ALGORITHM -> setting("Algorithm", onPhone.algorithm.displayName, inFile.algorithm.displayName)
            FfiConflictField.DIGITS -> setting("Digits", onPhone.digits.toString(), inFile.digits.toString())
            // One side of a change of type has no period, and the other no counter.
            FfiConflictField.PERIOD -> setting("Period", period(onPhone.periodSecs), period(inFile.periodSecs))
            FfiConflictField.COUNTER -> setting("Counter", counter(onPhone.counter), counter(inFile.counter))
            // The phone's note is on the phone's entry; the file's comes with the question.
            FfiConflictField.NOTE -> text("Note", phone?.note, conflict.fileNote)
        }
    }

    private fun period(seconds: ULong?): String = seconds?.let { "$it s" } ?: NO_VALUE

    private fun counter(value: ULong?): String = value?.toString() ?: NO_VALUE

    /** A row of two settings: a word or a number each, or [NO_VALUE] for a side that has none. */
    private fun setting(label: String, onPhone: String, inFile: String) =
        ConflictRow(label, onPhone, inFile, phoneHasNone = onPhone == NO_VALUE, fileHasNone = inFile == NO_VALUE)

    /** A row of two texts the user wrote, where one that is absent or empty reads [NONE]. */
    private fun text(label: String, onPhone: String?, inFile: String?): ConflictRow {
        val phoneText = onPhone?.takeIf { it.isNotEmpty() }
        val fileText = inFile?.takeIf { it.isNotEmpty() }
        return ConflictRow(
            label = label,
            onPhone = phoneText ?: NONE,
            inFile = fileText ?: NONE,
            phoneHasNone = phoneText == null,
            fileHasNone = fileText == null,
            freeText = true,
        )
    }

    /**
     * One account, as the choices screen draws it.
     *
     * **The header — avatar, issuer, account name — is the phone's entry** ([phone], looked up
     * by the conflict's `entryId`; this is the one place it is done), named as the code list
     * names it. The names the conflict itself carries are the file's — not the phone's where
     * the account has been renamed on one side — and are used only if the list no longer has
     * that entry.
     */
    fun card(conflict: FfiImportConflict, phone: FfiEntry?): ConflictCard {
        val issuer = if (phone != null) phone.issuer else conflict.issuer
        val account = phone?.account ?: conflict.account
        val rows = rows(conflict, phone)
        val title = issuer ?: account
        return ConflictCard(
            title = title,
            account = account,
            avatarLabel = issuer?.takeIf { it.isNotEmpty() } ?: account,
            rows = rows,
            spoken = spoken(title, account, rows),
        )
    }

    /** "Demo Cloud, alex-dev. Digits: this phone 6, the file 8. Note: this phone None, the file Work VPN." */
    fun spoken(title: String, account: String, rows: List<ConflictRow>): String {
        val name = if (title == account) title else "$title, $account"
        val settings = rows.joinToString(" ") { row ->
            "${row.label}: this phone ${spokenValue(row.onPhone)}, the file ${spokenValue(row.inFile)}."
        }
        return "$name. $settings"
    }

    private fun spokenValue(value: String): String = if (value == NO_VALUE) "none" else value
}

/**
 * An import that is waiting for the user: what the choices screen draws and what it has been
 * told so far. Held by [ImportChoicesController] and by nothing else, so that dropping it there
 * drops all of it.
 */
class PendingImportChoices internal constructor(
    /** Names the import to the core. No two imports of one run of the app share one. */
    internal val importId: ULong,
    val origin: ImportOrigin,
    val cards: List<ConflictCard>,
    val rest: FfiImportForecast,
    internal val extras: ImportExtras,
) {
    // One choice per question, by position: two questions may be about the same phone entry.
    private val chosen: SnapshotStateList<FfiConflictChoice> =
        List(cards.size) { FfiConflictChoice.KEEP_PHONE }.toMutableStateList()

    /** How many questions; none of their text. */
    override fun toString(): String = "PendingImportChoices(${cards.size} questions)"

    /** One choice per card, in the cards' order — which is the order the core asked in. */
    val choices: List<FfiConflictChoice> get() = chosen

    /** `true` while the import is being carried out: the choices, Back and Import are off. */
    var busy: Boolean by mutableStateOf(false)
        internal set

    internal fun choose(index: Int, choice: FfiConflictChoice) {
        if (index in chosen.indices) chosen[index] = choice
    }

    internal fun chooseAll(choice: FfiConflictChoice) {
        for (index in chosen.indices) chosen[index] = choice
    }
}

/** How a wait for choices ended, for the screen that started the import to show. */
sealed class ImportChoicesEnded {
    abstract val origin: ImportOrigin

    /** Carried out and saved: [report] is for the whole import. */
    data class Imported(override val origin: ImportOrigin, val report: FfiMergeReport, val extras: ImportExtras) :
        ImportChoicesEnded()

    /**
     * Not carried out — or not known to have been — and why: one of this app's fixed
     * sentences. A refusal (the import was no longer waiting, or was handed the wrong number of
     * answers) and a failed save changed nothing. An answer the core broke off may or may not
     * have: if it broke off after its save had gone through, the import is in the vault and only
     * its report was lost. The screen cannot tell which, and assumes neither; it shows the
     * vault as it next reads it.
     */
    data class Failed(override val origin: ImportOrigin, val message: String) : ImportChoicesEnded()

    /** The user backed out. Nothing was imported, and there is nothing to say. */
    data class Cancelled(override val origin: ImportOrigin) : ImportChoicesEnded()

    /** Which way it ended and for which screen; never what the import held. */
    final override fun toString(): String = "ImportChoicesEnded.${javaClass.simpleName}($origin)"
}

/**
 * How an `import_*` call that a screen made through [ImportChoicesController.importing] came
 * out. Every import screen gets one of these two and has no `catch` of its own for the core:
 * what a failed import says is decided in one place, for all four of them.
 *
 * (Plain classes: what [Answered] holds is the core's result, whose text form names the file's
 * accounts.)
 */
sealed class ImportCall<out R> {
    /** The core answered. */
    class Answered<R> internal constructor(
        /** What the core returned. */
        val result: R,
        /** What the import's result card needs besides the report. */
        val extras: ImportExtras,
        /**
         * The report of an import that went straight in, to be shown — or `null`: the import
         * asks which accounts to keep (and the screen that started it is now the choices
         * screen), or it asked and was dropped, because that screen was no longer on top.
         */
        val report: FfiMergeReport?,
    ) : ImportCall<R>()

    /**
     * The call did not answer with a result. [message] is what the screen says — one of this
     * app's fixed sentences — or `null` for nothing at all: the vault locked, and the Lock
     * screen is what the user is looking at.
     *
     * What became of the vault depends on how it ended. A refusal of the core's, and a save
     * that failed, changed nothing. A call the core broke off may or may not have: if it broke
     * off after its save had gone through, the import is in the vault and only its report was
     * lost. So may a call that was in the core when the vault locked: its save can land before
     * the lock does, and its report is then shown to nobody. The screen cannot tell which, and
     * assumes neither; the vault is shown as it next reads it. (For the backup reminder, a call
     * broken off is recorded as one that may have changed the vault, and one whose report came
     * back as the vault locked is recorded by that report — see [ImportChoicesController].)
     *
     * The core's refusals each have their sentence (`FfiErrorMessages.forImportError`). A call
     * the core broke off instead of answering — a panic there — reads
     * `FfiErrorMessages.IMPORT_NOT_FINISHED`. What arrives here for one is `CoreBoundary.kt`'s
     * own stand-in (`Core.brokeOff`); the panic's text was dropped there and never gets this
     * far.
     */
    class Failed internal constructor(val message: String?) : ImportCall<Nothing>()
}

/**
 * The one holder of an import that is waiting, the one caller of `resolveImport` and
 * `cancelImport`, and the one way an import screen calls an `import_*` method ([importing]).
 *
 * Owned by `AppViewModel`, not by a screen, for three reasons:
 * - **the lock.** `AppViewModel.lockVault()` calls [drop]: the questions, the answers so far,
 *   the import's number and the first call's extras go with the lock — the core has wiped the
 *   import itself by then — and nothing brings them back after an unlock;
 * - **an outcome is always dealt with.** Every call into the core here runs on [scope], not on
 *   a screen's. A screen's scope ends when the screen is left or re-created, and a result that
 *   comes back to an ended scope is thrown away — which, for an import that asks, would leave
 *   it waiting in the core with the file's seeds and nobody to answer or cancel it;
 * - a link from another app has to know that an import call is in the core, that a question
 *   is open, or that a result is on the screen ([holdsLinks]): it waits.
 *
 * **Questions are only ever held for the screen that is on top when they arrive**, and every
 * import that asks and is not taken up is ended in the core. "On top" is what the navigation
 * says ([onScreenShown], told synchronously as the destination changes — the instant Back is
 * pressed), not whether the screen's coroutines are still alive: a screen that has been left
 * stays composed, its scope active, for the whole of its exit animation.
 *
 * **No answer is applied to an import other than the one that was shown.** Three things see to
 * that, the first two the core's: `resolveImport` is given the import's own number, and the
 * core ends a waiting import when anything else changes the vault (answering
 * `NoImportWaiting`); and here, every result awaited from the vault is checked against the
 * session it started in ([VaultRepository.inSession]) and against the question it was for
 * (`pending === mine`) before anything is shown.
 *
 * **The core breaking off a call** (a panic there; `CoreBoundary.kt` turns it into an error
 * this class already catches, `Core.brokeOff`) is not allowed to leave anything behind either:
 * an answer that meets one reads as an import that was interrupted, a first call as one that
 * could not be finished ([ImportCall.Failed]), a cancel ends quietly. Its text never reaches
 * this class.
 *
 * **An import that changed the vault is recorded** ([onVaultChanged]) — every import of every
 * kind comes through here, straight or by way of the questions, so this is the one place that
 * can say so for all of them. See `SettingsRepository.lastImportChangeTimestamp` for what the
 * record is for.
 */
class ImportChoicesController(
    private val vaultRepository: VaultRepository,
    private val scope: CoroutineScope,
    /**
     * Called when an import has added or updated at least one account — **or may have**: the
     * core broke the call off, and a call that breaks off after its save has changed the vault
     * without saying so. (The reminder this is for errs on the side of speaking.) Called on the
     * thread the core answered on and before anything else is done with the answer — so that an
     * import whose save landed as the app locked, and whose result is therefore shown to
     * nobody, is recorded all the same, and so that the record may be written to disk then and
     * there. Not called for an import that only skipped, or that the core refused: those
     * changed nothing.
     */
    private val onVaultChanged: () -> Unit = {},
) {
    /** The import that is waiting, or `null`. The origin screen draws the choices while it is set. */
    var pending: PendingImportChoices? by mutableStateOf(null)
        private set

    /** How the last wait ended, until the screen that started it has taken it ([takeEnded]). */
    var ended: ImportChoicesEnded? by mutableStateOf(null)
        private set

    // The screen that is showing what came of the last import — its result, or why it could not
    // be carried out; whether it went straight in or asked first — for as long as that screen
    // is the one on top.
    private var resultShownOn: ImportOrigin? by mutableStateOf(null)

    // The import screen on top, as the navigation last said; `null` when none of them is.
    private var onTop: ImportOrigin? = null

    // The `import_*` call that is running, if one is. (An object of its own, so that a call
    // from before a lock, still on its way out of the core, cannot be taken for a later one.)
    private class Flight(val origin: ImportOrigin)

    private var flight: Flight? by mutableStateOf(null)

    /**
     * The screen whose `import_*` call is in the core, or `null`. That screen does not let
     * itself be left, or anything else be started, until the call has answered: its result — a
     * report to show, or questions to ask — has no other screen to arrive on. (Only for that
     * long. While the screen is still reading the picked file — its own work, which another
     * app's document provider can stall — it can be left, and the read is abandoned.)
     */
    val inFlight: ImportOrigin? get() = flight?.origin

    /**
     * A link from another app waits while this is `true`: an import call is in the core,
     * questions are up, or what came of an import is on the screen that started it.
     *
     * Opening the link puts Confirm entry on top. Over a call that is in the core, its
     * questions would arrive for a screen that is no longer on top and be dropped, and a result
     * would be shown to nobody. Over the questions, that would leave them unanswered
     * underneath, and saving the new account would end the import. Over a result — of an
     * import that went straight in as much as of one that asked first, and a failure's reason
     * as much as a success — the user would never see it: it belongs to the import screens and
     * is dropped when another screen covers them (`ui.ScreenScopedSecrets`). So the link is
     * handed over when the questions are backed out of, or when the screen showing the result
     * is left — and by then it is the only thing waiting.
     *
     * **It does not wait for a file that is still being read** — the shell's own read of the
     * picked document, before anything has been handed to the core. That is deliberate: a read
     * can stall for as long as another app's document provider cares to, and nothing may be
     * held up by that. The link opens, the screen that was reading is covered, its read is
     * abandoned, and if the read finishes anyway [importing] does not start a call for a screen
     * that is not on top: nothing reaches the core, and nothing is imported.
     */
    val holdsLinks: Boolean get() = flight != null || pending != null || resultShownOn != null

    /**
     * Runs one `import_*` call for the screen [origin], off the main thread, in the open
     * session, and deals with its outcome before handing it back: an import that is done comes
     * back with its report; one that asks has its questions put up for [origin] — or, if
     * [origin] is no longer the screen on top, is ended in the core.
     *
     * Returns `null`, having called nothing, if [origin] is not the screen on top or another
     * import is under way: there would be nowhere for the outcome to go.
     *
     * A call the core refuses, or breaks off, comes back as [ImportCall.Failed] with what the
     * screen is to say. Either way no import is left waiting.
     *
     * The call and what follows it run on this controller's scope, so it makes no difference
     * to them whether the caller is still there when the core answers. A caller that has gone
     * (its screen left, or re-created by a rotation) simply does not get the answer.
     */
    suspend fun <R> importing(
        origin: ImportOrigin,
        outcomeOf: (R) -> FfiImportOutcome,
        extrasOf: (R) -> ImportExtras,
        call: (VaultHandleInterface) -> R,
    ): ImportCall<R>? {
        if (onTop != origin || flight != null || pending != null) return null
        val mine = Flight(origin)
        flight = mine
        // What an earlier import left on this screen is replaced by this one's.
        resultShownOn = null
        val answer = CompletableDeferred<ImportCall<R>>()
        scope.launch {
            // Set on the core's thread the moment it returns an import that asks, so that no way
            // out of this block — a lock, a cancelled scope, an exception — can lose sight of it.
            val asked = AtomicReference<FfiImportOutcome.NeedsChoices?>(null)
            var parked = false
            try {
                val result = vaultRepository.inSession { handle ->
                    withContext(Dispatchers.IO) {
                        notingACallBrokenOff { call(handle) }.also {
                            val outcome = outcomeOf(it)
                            asked.set(outcome as? FfiImportOutcome.NeedsChoices)
                            noteIfChanged((outcome as? FfiImportOutcome.Imported)?.report)
                        }
                    }
                }
                val extras = extrasOf(result)
                val report = when (val outcome = outcomeOf(result)) {
                    is FfiImportOutcome.Imported -> outcome.report
                    is FfiImportOutcome.NeedsChoices -> {
                        when (park(outcome, extras, origin)) {
                            Parked.YES -> parked = true
                            Parked.NO -> Unit
                            Parked.COULD_NOT_BE -> {
                                // The questions could not be made: the core broke off the read
                                // they are titled from. The import is ended below, and its
                                // screen is told what it is told for any call broken off.
                                answer.complete(failed(origin, FfiErrorMessages.IMPORT_NOT_FINISHED))
                                return@launch
                            }
                        }
                        null
                    }
                }
                // A result that is about to be shown is not covered by a link that was waiting.
                if (report != null && onTop == origin) resultShownOn = origin
                answer.complete(ImportCall.Answered(result, extras, report))
            } catch (e: FfiVaultException) {
                // A refusal of the core's — or the core having broken the call off, which
                // reads `IMPORT_NOT_FINISHED` there.
                answer.complete(failed(origin, FfiErrorMessages.forImportError(e)))
            } catch (e: CancellationException) {
                answer.cancel(e)
                throw e
            } catch (t: Throwable) {
                answer.completeExceptionally(t)
                throw t
            } finally {
                if (flight === mine) flight = null
                // Every import that asked and whose questions are not up is ended in the core.
                val waiting = asked.get()
                if (waiting != null && !parked) {
                    withContext(NonCancellable) { cancelInTheCore(waiting.importId) }
                }
            }
        }
        return answer.await()
    }

    /** A failed call, as its screen is told of it — and held on that screen like any other result. */
    private fun failed(origin: ImportOrigin, message: String?): ImportCall.Failed {
        if (message != null && onTop == origin) resultShownOn = origin
        return ImportCall.Failed(message)
    }

    /** Whether [park] put the questions up. In the two cases it did not, the caller ends the import. */
    private enum class Parked {
        YES,

        /** Their screen is not the one on top any more, or the vault has locked: nothing to say. */
        NO,

        /** The core broke off the read the cards are made from: the import could not be finished. */
        COULD_NOT_BE,
    }

    /**
     * Puts the questions of [asked] up for [origin] — if, and only if, [origin] is the screen
     * on top right now.
     */
    private fun park(asked: FfiImportOutcome.NeedsChoices, extras: ImportExtras, origin: ImportOrigin): Parked {
        if (onTop != origin || pending != null || !vaultRepository.isOpen()) return Parked.NO
        // The phone's own entries, for each card's header and for what a question does not
        // repeat (the phone's names and note). Reading the list does not end a waiting import.
        // Kept only long enough to build the cards.
        //
        // A read the core broke off is not "no entries": cards made without them could not say
        // whose accounts they ask about. No questions are put up for it.
        val onPhone: Map<String, FfiEntry> = try {
            vaultRepository.read<Map<String, FfiEntry>?>(emptyMap(), whenBrokenOff = { null }) { handle ->
                handle.listEntries().associateBy { it.id }
            }
        } catch (e: FfiVaultException) {
            emptyMap()
        } ?: return Parked.COULD_NOT_BE
        ended = null
        resultShownOn = null
        pending = PendingImportChoices(
            importId = asked.importId,
            origin = origin,
            cards = asked.conflicts.map { ImportChoicesCopy.card(it, onPhone[it.entryId]) },
            rest = asked.rest,
            extras = extras,
        )
        return Parked.YES
    }

    fun choose(index: Int, choice: FfiConflictChoice) {
        val mine = pending ?: return
        if (!mine.busy) mine.choose(index, choice)
    }

    /** "Set all": every card to [choice]. */
    fun chooseAll(choice: FfiConflictChoice) {
        val mine = pending ?: return
        if (!mine.busy) mine.chooseAll(choice)
    }

    /**
     * "Import": carries the waiting import out with the choices as they stand — one per
     * question, in the questions' order — off the main thread, and leaves the screen with the
     * result ([ended]).
     *
     * What the screen is told is worked out first and written last, in one place: after every
     * call that was waited for, and only if the question is still the one that was asked.
     * Until then the question stays up, busy — so nothing else can be started from it, and a
     * link from another app goes on waiting.
     */
    fun confirm(): Job = scope.launch {
        val mine = pending ?: return@launch
        if (mine.busy) return@launch
        mine.busy = true
        val choices = mine.choices.toList()
        val interrupted = ImportChoicesEnded.Failed(mine.origin, ImportChoicesCopy.INTERRUPTED)
        var concluded = false
        try {
            val conclusion: ImportChoicesEnded? = try {
                val report = vaultRepository.inSession { handle ->
                    withContext(Dispatchers.IO) {
                        notingACallBrokenOff { handle.resolveImport(mine.importId, choices) }.also(::noteIfChanged)
                    }
                }
                ImportChoicesEnded.Imported(mine.origin, report, mine.extras)
            } catch (e: FfiVaultException) {
                when {
                    // The lock path takes over, as everywhere: nothing to say.
                    e is FfiVaultException.Locked -> null
                    // The core broke the call off. It says the import is used up even then; it
                    // is cancelled all the same, and the screen is told what it is told when
                    // the import was not there to be answered. (Before the branch for a failed
                    // save: what stands for a call broken off is a `Malformed` too.)
                    Core.brokeOff(e) -> {
                        cancelInTheCore(mine.importId)
                        interrupted
                    }
                    e is FfiVaultException.NoImportWaiting -> interrupted
                    e is FfiVaultException.WrongNumberOfChoices -> {
                        // The one refusal that leaves the import waiting in the core. The
                        // screen is being left, so it is not left there.
                        cancelInTheCore(mine.importId)
                        interrupted
                    }
                    // The save failed — the disk, or the read-back of what was sealed. The
                    // import is gone, and nothing was imported.
                    e is FfiVaultException.Io || e is FfiVaultException.Malformed ->
                        ImportChoicesEnded.Failed(mine.origin, FfiErrorMessages.IMPORT_NOT_SAVED)
                    // Nothing else is an answer `resolveImport` gives. If one ever is: what it
                    // says, and that nothing was imported.
                    else -> ImportChoicesEnded.Failed(
                        mine.origin,
                        listOfNotNull(FfiErrorMessages.forVaultError(e), ImportChoicesCopy.NOTHING_IMPORTED).joinToString(" "),
                    )
                }
            }
            concluded = true
            // A lock drops the question; an answer that comes back after one, or into a later
            // session, is shown to nobody.
            if (pending !== mine) return@launch
            pending = null
            ended = conclusion
            if (conclusion != null) resultShownOn = mine.origin
        } finally {
            mine.busy = false
            if (!concluded) {
                // Cut short by something that is none of the above. Whatever it was, the
                // question is not left up and the import is not left waiting.
                if (pending === mine) pending = null
                withContext(NonCancellable) { cancelInTheCore(mine.importId) }
            }
        }
    }

    /**
     * Back — the control or the system's: the screen goes at once and the import is dropped in
     * the core. Nothing was imported; no dialog, no result. Does nothing while the import is
     * being carried out.
     */
    fun back(): Job = scope.launch {
        val mine = pending ?: return@launch
        if (mine.busy) return@launch
        pending = null
        ended = ImportChoicesEnded.Cancelled(mine.origin)
        cancelInTheCore(mine.importId)
    }

    /**
     * Ends an import in the core, quietly: there is nothing to tell anyone if it cannot be —
     * the vault locked (the lock wiped the import), the import was already gone, or the core
     * broke the call off.
     */
    private suspend fun cancelInTheCore(importId: ULong) {
        try {
            vaultRepository.inSession { handle -> withContext(Dispatchers.IO) { handle.cancelImport(importId) } }
        } catch (e: FfiVaultException) {
            // Locked, no such import waiting, or the core broke the call off.
        }
    }

    /** Records an import that changed the vault — see [onVaultChanged]. Called on the core's thread. */
    private fun noteIfChanged(report: FfiMergeReport?) {
        if (report != null && (report.added > 0u || report.updated > 0u)) onVaultChanged()
    }

    /**
     * [call] — an `import_*` call or `resolveImport`, on the core's thread — recorded as an
     * import that may have changed the vault if the core breaks it off: its numbers never
     * arrive, and it may have broken off after saving. What it threw is passed on untouched.
     */
    private inline fun <T> notingACallBrokenOff(call: () -> T): T =
        try {
            call()
        } catch (e: FfiVaultException) {
            if (Core.brokeOff(e)) onVaultChanged()
            throw e
        }

    /** How the wait [origin] started ended, once: the caller shows it, and it is forgotten. */
    fun takeEnded(origin: ImportOrigin): ImportChoicesEnded? {
        val outcome = ended?.takeIf { it.origin == origin } ?: return null
        ended = null
        return outcome
    }

    /**
     * The screen on top is now [shown] (`null`: not an import screen). Called by the
     * navigation's destination listener, synchronously, as the destination changes.
     *
     * From this moment questions are held for [shown] and for no other screen: an import
     * another screen started, still being read, will find on its return that its screen is not
     * on top, and be ended instead of asked about. Questions that are already up for another
     * screen are backed out of — nobody can answer them there. (The screens do not let
     * themselves be left while either is so; this is what holds if one is left all the same.)
     *
     * Returns the back-out it started, if it started one.
     */
    fun onScreenShown(shown: ImportOrigin?): Job? {
        onTop = shown
        val mine = pending
        val backingOut = if (mine != null && mine.origin != shown) back() else null
        if (ended != null && ended?.origin != shown) ended = null
        if (resultShownOn != shown) resultShownOn = null
        return backingOut
    }

    /**
     * The vault has locked: everything goes. The core wiped the import with the lock; this is
     * the shell's copy of what it asked — account names, notes, the import's number, the first
     * call's extras — and whatever result was waiting to be shown. (The unlocked screens go
     * with the lock too; the navigation says which one is on top when they are back.)
     */
    fun drop() {
        pending = null
        ended = null
        resultShownOn = null
        flight = null
        onTop = null
    }
}
