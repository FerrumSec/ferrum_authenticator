package com.ferrumsec.authenticator

import java.lang.IllegalStateException
import java.nio.charset.CharacterCodingException
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiCode
import uniffi.ferrum_ffi.FfiCodeParams
import uniffi.ferrum_ffi.FfiConflictChoice
import uniffi.ferrum_ffi.FfiCxfExportResult
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiExportBlocker
import uniffi.ferrum_ffi.FfiFerrumVaultImportResult
import uniffi.ferrum_ffi.FfiGoogleMigrationImportResult
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpException
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.FfiPassphraseStrength
import uniffi.ferrum_ffi.FfiPlainListImportResult
import uniffi.ferrum_ffi.FfiThirdPartyImportResult
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.InternalException
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * The one place the app calls into the core — and so the one place that deals with the two
 * things a call can do that are not an answer of the core's own.
 *
 * **A string the core cannot be handed.** A Kotlin `String` is UTF-16 and may hold half of a
 * surrogate pair (half an emoji). The generated binding encodes every string argument as UTF-8
 * first and refuses such a string with a `CharacterCodingException` — not one of the core's own
 * errors, so no screen's `catch` for those sees it, and before this file existed it took the app
 * down. Some of those strings come from outside the app: any installed app can send an
 * `otpauth://` link, a QR code holds whatever its maker put in it, a picked file is what it is,
 * and text can be pasted into a field.
 *
 * **A call the core broke off.** A panic inside the core does not come back as one of its
 * errors either: the binding raises its own `InternalException`, a plain `Exception` that no
 * screen catches, carrying the panic's text. Until 2026-12-13 that closed the app from every
 * call but unlock and the imports. The owner's decision of that day: say so, and stay open — one
 * fixed sentence ([Core.BROKE_OFF_MESSAGE]) at the place it happened; the screen stays where it
 * is, the vault stays unlocked, and the next call is made as usual (the core recovers its own
 * lock after a panic). See [Core.answering] for the rule and for what becomes of the panic's
 * text, which is: nothing, ever.
 *
 * Two things here, and between them every call:
 *
 * - [Core], for the core's free functions (a link, a typed entry, a passphrase's strength, a
 *   preview code);
 * - [GuardedVault], which is what the rest of the app is given in place of the vault handle
 *   (`VaultRepository` hands out nothing else).
 *
 * Each turns both into the error the call's own flow already has — a link that is not a link, a
 * file that is not an export, an entry that does not exist; and for a call broken off, that
 * flow's error type carrying [Core.BROKE_OFF] — so that every existing `catch` applies, every
 * sentence comes from `FfiErrorMessages`, and nothing new can crash. The build enforces the "one
 * place" as far as a scan of source text can: `checkSeedHandling` (app/build.gradle.kts) fails
 * if any other file refers to anything of the generated package except the interface's records,
 * enums and errors, or — outside `VaultRepository.kt` — so much as names `VaultHandle`; and it
 * fails if any file but this one names the binding's `InternalException`, or if this one does
 * anything with one it has caught; and it refuses reflection in the app's code altogether, since
 * a name put together at run time is what a scan of source text cannot see. And [GuardedVault]
 * implements the handle's whole interface without delegation, so a method added to the core does
 * not compile until it has been given its answer here.
 *
 * Two calls into the core are made in `VaultRepository.kt`, which holds the real handle, and
 * each has its own answer for a call broken off. Opening the vault goes through the same rule
 * ([Core.opening]) and ends as a [CoreBrokeOffException] — not one of the core's errors, on
 * purpose: an unlock reads those for evidence that a vault can never be opened, and a call that
 * was broken off is evidence of nothing. The Lock screen and onboarding say their own "try
 * again" for it, as they did. The wipe on lock (`VaultSession`) catches everything, reads
 * nothing, and always completes; if it had to close the handle because the core's `lock()`
 * broke off, [GuardedVault] answers every later call as locked — on the session's say-so,
 * which only that wipe can give.
 *
 * **One path into the core is not under the rule, and cannot be put under it from here:** the
 * native handle is freed by the garbage collector's cleaner, some time after the last reference
 * to it is gone, on a thread of the runtime's. If the core's destructor panicked there, the
 * binding's exception would be raised on that thread, outside everything in this file. On
 * Android 13 and later the platform's cleaner swallows it; on Android 11 and 12 (API 30–32)
 * the binding falls back to JNA's cleaner, which logs what such a call throws — the one place
 * a panic's text could reach the log. Nothing in the app reads or shows it.
 *
 * What a *field* says about text that cannot be used ("…has a character that can't be saved")
 * is the field's own business, decided before anything is sent — `FieldLimits`, [UsableText].
 * This file is what holds if a field forgets.
 */
object Core {

    /**
     * What an error raised here carries where the core's would carry its reason. The app's own
     * text, compared with in `FfiErrorMessages` and never shown.
     */
    const val UNUSABLE_TEXT = "the text holds half of a surrogate pair and cannot be passed to the core"

    /**
     * What the user is told when the core broke a call off, wherever there is a place to say
     * it. The whole of it: nothing is added, and nothing of what the core said is in it.
     *
     * It promises nothing about what became of the call — the core did not say — and the app
     * keeps no belief of its own about it: every screen shows the vault as it next reads it.
     *
     * What that reading can be relied on for is the core's guarantee, not this file's: a
     * change is made to a copy that takes the vault's place only once the file has been
     * replaced. So after a change that was broken off, the vault in memory is either as it was
     * before the call or holds the change the file holds too — never a change the file does
     * not. What the screens show afterwards is never more than the file holds: no account is
     * listed that would be gone at the next unlock. "Try again" may find the change already
     * made (an account added again is then offered as a duplicate).
     */
    const val BROKE_OFF_MESSAGE = "Something went wrong. Try again."

    /**
     * What an error raised here carries for a call the core broke off — see [answering]. Like
     * [UNUSABLE_TEXT]: the app's own text, compared with ([brokeOff]) and never shown. It is
     * not, and holds nothing of, the panic's text.
     */
    const val BROKE_OFF = "the core broke this call off without an answer"

    /** Whether [error] stands for a call the core broke off. */
    fun brokeOff(error: FfiVaultException): Boolean = error is FfiVaultException.Malformed && error.v1 == BROKE_OFF

    /** Whether [error] stands for a call the core broke off. */
    fun brokeOff(error: FfiParseException): Boolean = error is FfiParseException.Malformed && error.v1 == BROKE_OFF

    /**
     * **The one rule for every call into the core:** a call the core breaks off — the binding's
     * `InternalException`, which is how a panic arrives — ends as [whenBrokenOff]'s value
     * instead: for every call that can fail, the error type its callers already catch, carrying
     * [BROKE_OFF].
     *
     * The exception that is caught here is dropped here. Its message is the panic's text, which
     * can be anything the core had in hand when it gave up — so it is not read, not passed on
     * as a cause, not logged and not rethrown: what leaves this function was made from nothing
     * but this file's own constants. That is why the parameter is named `unread`, and
     * `checkSeedHandling` fails the build if the name is used for anything but the `catch`.
     *
     * Every call in this file is made through this function ([GuardedVault] has no other way
     * to reach the handle; `CoreBrokenOffInstrumentedTest` calls every method of the handle's
     * interface, found by reflection, over a core that breaks every call off).
     */
    internal inline fun <T> answering(whenBrokenOff: () -> T, call: () -> T): T =
        try {
            call()
        } catch (unread: InternalException) {
            whenBrokenOff()
        }

    /**
     * Opening the vault, under the same rule: [open] is the one call that makes a handle
     * (`VaultRepository.open`). Broken off, it ends as a [CoreBrokeOffException].
     */
    internal inline fun <T> opening(open: () -> T): T = answering<T>({ throw CoreBrokeOffException() }, open)

    /**
     * The binding's free functions — reached from here and from nowhere else: this is private,
     * and so is [BindingFunctions], so no other file can call one of them past [answering] and
     * the guard for text that cannot be encoded, or put something else in their place. The
     * compiler holds that, not a scan of source text.
     *
     * It is a `var` for the tests' sake alone: the real core cannot be asked to break a call
     * off, so a test puts functions that do in its place — by reflection (`BrokenCore.kt`),
     * which is the only way in, and which `checkSeedHandling` refuses anywhere in the app's own
     * code.
     */
    @Volatile
    private var functions: CoreFunctions = BindingFunctions

    private fun brokenOffParse(): Nothing = throw FfiParseException.Malformed(BROKE_OFF)

    /** A scanned code or a link from another app, as a draft to confirm (FR-AC-1, FR-AC-7). */
    fun parseOtpauth(link: String): PendingDraft =
        answering(::brokenOffParse) {
            try {
                PendingDraft(functions.parseOtpauth(link))
            } catch (e: CharacterCodingException) {
                // Not a link the core can read: the answer a scan or a link already has for that.
                throw FfiParseException.Malformed(UNUSABLE_TEXT)
            }
        }

    /** The fields of Add-by-hand, as a draft to confirm (FR-AC-2). */
    @Suppress("LongParameterList")
    fun validateManualEntry(
        otpType: FfiOtpType,
        issuer: String?,
        account: String,
        setupKey: String,
        algorithm: FfiAlgorithm,
        digits: UInt,
        periodSecs: ULong?,
        counter: ULong?,
    ): PendingDraft =
        answering(::brokenOffParse) {
            try {
                PendingDraft(
                    functions.validateManualEntry(otpType, issuer, account, setupKey, algorithm, digits, periodSecs, counter),
                )
            } catch (e: CharacterCodingException) {
                // The screen's fields stop this first and say which one; this is the backstop.
                throw if (!UsableText.isWellFormed(setupKey)) {
                    FfiParseException.InvalidSecret(UNUSABLE_TEXT)
                } else {
                    FfiParseException.Malformed(UNUSABLE_TEXT)
                }
            }
        }

    /**
     * The strength shown under an export passphrase as it is typed (FR-EX-1) — or `null` when
     * the core broke the call off: then there is no strength to show, and the meter shows none.
     * (It runs on every keystroke and gates nothing: the export itself checks the passphrase.)
     */
    fun passphraseStrength(passphrase: String): FfiPassphraseStrength? =
        answering<FfiPassphraseStrength?>({ null }) {
            try {
                functions.passphraseStrength(passphrase)
            } catch (e: CharacterCodingException) {
                // A passphrase that cannot be used has no strength to show; the field says why.
                FfiPassphraseStrength.TOO_SHORT
            }
        }

    /**
     * The code a draft would show right now — Confirm entry's preview — or `null` if there is
     * none to show, which is also the answer when the core broke the call off. The failure
     * itself is never kept: its text is the core's, and the record holds the secret.
     */
    fun previewCode(draft: FfiEntryDraft, unixSeconds: ULong): String? =
        answering<String?>({ null }) {
            try {
                functions.generate(
                    FfiCodeParams(
                        otpType = draft.otpType,
                        secretBase32 = draft.secretBase32,
                        algorithm = draft.algorithm,
                        digits = draft.digits,
                        periodSecs = draft.periodSecs,
                        counter = draft.counter,
                    ),
                    unixSeconds,
                ).code
            } catch (e: FfiOtpException) {
                null
            } catch (e: CharacterCodingException) {
                null
            }
        }
}

/**
 * The core broke off the call that opens the vault ([Core.opening]). It carries this app's own
 * fixed text and no cause: nothing of what the core said.
 *
 * Deliberately not an `FfiVaultException`. Those are what an unlock examines for proof that a
 * vault can never be opened (`UnlockFailures`), and "can never be opened" offers to erase it.
 * This is "try again", and whoever catches it treats it as any other failure that says nothing
 * about the vault.
 */
class CoreBrokeOffException : Exception(Core.BROKE_OFF)

/**
 * The core's free functions, as [Core] calls them. Only a shape: holding one gives no way to
 * the binding and no way to put it in [Core]'s place of the real ones.
 */
internal interface CoreFunctions {
    fun parseOtpauth(link: String): FfiEntryDraft

    @Suppress("LongParameterList")
    fun validateManualEntry(
        otpType: FfiOtpType,
        issuer: String?,
        account: String,
        setupKey: String,
        algorithm: FfiAlgorithm,
        digits: UInt,
        periodSecs: ULong?,
        counter: ULong?,
    ): FfiEntryDraft

    fun passphraseStrength(passphrase: String): FfiPassphraseStrength

    fun generate(params: FfiCodeParams, unixSeconds: ULong): FfiCode
}

/** The generated binding's own. Private to this file: [Core] is the only caller there is. */
private object BindingFunctions : CoreFunctions {
    override fun parseOtpauth(link: String): FfiEntryDraft = uniffi.ferrum_ffi.parseOtpauth(link)

    override fun validateManualEntry(
        otpType: FfiOtpType,
        issuer: String?,
        account: String,
        setupKey: String,
        algorithm: FfiAlgorithm,
        digits: UInt,
        periodSecs: ULong?,
        counter: ULong?,
    ): FfiEntryDraft = uniffi.ferrum_ffi.validateManualEntry(otpType, issuer, account, setupKey, algorithm, digits, periodSecs, counter)

    override fun passphraseStrength(passphrase: String): FfiPassphraseStrength = uniffi.ferrum_ffi.passphraseStrength(passphrase)

    override fun generate(params: FfiCodeParams, unixSeconds: ULong): FfiCode = uniffi.ferrum_ffi.generate(params, unixSeconds)
}

/** Whether a text is one the core can be handed at all. */
object UsableText {

    /** What a passphrase field says while what is in it cannot be used. */
    const val PASSPHRASE_PROBLEM = "This passphrase has a character Ferrum can't use. Delete it and try again."

    /** What the pasted-list field says. */
    const val LIST_PROBLEM = "This list has a character that can't be saved. Delete it and try again."

    /**
     * Whether [text] is well-formed UTF-16 — no surrogate without its pair. Only such a text can
     * be encoded for the core.
     */
    fun isWellFormed(text: String): Boolean {
        var index = 0
        while (index < text.length) {
            val unit = text[index]
            when {
                Character.isHighSurrogate(unit) -> {
                    if (index + 1 >= text.length || !Character.isLowSurrogate(text[index + 1])) return false
                    index += 2
                }
                Character.isLowSurrogate(unit) -> return false
                else -> index += 1
            }
        }
        return true
    }

    /** [PASSPHRASE_PROBLEM] if [passphrase] cannot be used, else `null`. */
    fun passphraseProblem(passphrase: String): String? = if (isWellFormed(passphrase)) null else PASSPHRASE_PROBLEM

    /** [LIST_PROBLEM] if [pasted] cannot be used, else `null`. */
    fun listProblem(pasted: String): String? = if (isWellFormed(pasted)) null else LIST_PROBLEM
}

/**
 * The vault handle as the app sees it: every method of the core's handle, each answering the
 * two things that are not an answer of the core's own with an error that call's callers already
 * catch — a string it cannot be handed, with the error the call has for input it cannot use;
 * a call the core broke off, with [FfiVaultException.Malformed] carrying [Core.BROKE_OFF]. See
 * [Core] for why. `VaultRepository` wraps the real handle in this and hands out nothing else.
 *
 * Written out method by method, without `by` delegation, on purpose: a method the core gains is
 * a compile error here until someone has decided what it answers. And the real handle is
 * reached only through [calling], so that deciding cannot leave the rule of [Core.answering]
 * out.
 *
 * It names the seed-carrying draft record only to pass it through; nothing here formats one.
 */
internal class GuardedVault(
    inner: VaultHandleInterface,
    /**
     * Whether the session that made this has closed the native handle **in place of a lock that
     * broke off** (`VaultSession.wipe`). Asked before every call, and again if a call meets a
     * destroyed handle: once it says yes, every call answers [FfiVaultException.Locked], the one
     * thing a call on an ended session ever answers.
     *
     * Without it a straggler that still held this object met the binding's own
     * `IllegalStateException` for a destroyed handle, which nothing catches — a core that
     * broke off twice closed the app after all. (And until the last call already inside the
     * handle had left, a new one could still have gone in: this stops that as well.)
     *
     * It is a question this class asks, not a switch it has. The session keeps the answer in a
     * private field that only its wipe sets, so nothing that holds a guarded handle — which is
     * every screen — can make an open session's handle answer "locked": that would be a second
     * way for the vault to stop being open, with nothing wiped and no Lock screen.
     */
    closedInPlaceOfALock: () -> Boolean = { false },
) : VaultHandleInterface {

    /**
     * The real handle, which nothing in this class can name but [calling]: a method written
     * without it does not compile.
     */
    private val reach = Reach(inner, closedInPlaceOfALock)

    private class Reach(private val inner: VaultHandleInterface, private val closed: () -> Boolean) {
        /** [call] on the real handle, under the one rule for every call into the core. */
        inline fun <T> under(call: (VaultHandleInterface) -> T): T =
            Core.answering<T>({ throw FfiVaultException.Malformed(Core.BROKE_OFF) }) {
                if (closed()) throw FfiVaultException.Locked()
                try {
                    call(inner)
                } catch (e: IllegalStateException) {
                    // What the binding raises for a handle that was destroyed under the call.
                    // Only then is it an answer; anything else of that type is not ours to read.
                    if (closed()) throw FfiVaultException.Locked() else throw e
                }
            }
    }

    /** A call that is handed no text: nothing but the core breaking it off needs an answer. */
    private inline fun <T> calling(call: (VaultHandleInterface) -> T): T = reach.under(call)

    private inline fun <T> calling(unusable: () -> FfiVaultException, call: (VaultHandleInterface) -> T): T =
        reach.under { inner ->
            try {
                call(inner)
            } catch (e: CharacterCodingException) {
                throw unusable()
            }
        }

    /** An id that cannot be passed is no entry's id. */
    private inline fun <T> byId(call: (VaultHandleInterface) -> T): T = calling({ FfiVaultException.EntryNotFound() }, call)

    /** Text typed into the app: the fields stop it first; this is what holds if one forgets. */
    private inline fun <T> typed(call: (VaultHandleInterface) -> T): T =
        calling({ FfiVaultException.Malformed(Core.UNUSABLE_TEXT) }, call)

    // ---- Entries ---------------------------------------------------------------------------------

    override fun addEntry(draft: FfiEntryDraft): FfiEntry = typed { it.addEntry(draft) }

    override fun findDuplicate(draft: FfiEntryDraft): FfiEntry? = typed { it.findDuplicate(draft) }

    override fun updateEntry(id: String, issuer: String?, account: String, note: String?): FfiEntry =
        typed { it.updateEntry(id, issuer, account, note) }

    override fun listEntries(): List<FfiEntry> = calling { it.listEntries() }

    override fun deleteEntry(id: String) = byId { it.deleteEntry(id) }

    override fun setFavorite(id: String, favorite: Boolean): FfiEntry = byId { it.setFavorite(id, favorite) }

    override fun reorder(orderedIds: List<String>) = byId { it.reorder(orderedIds) }

    override fun entryOtpauthUri(id: String): String = byId { it.entryOtpauthUri(id) }

    // ---- Codes -----------------------------------------------------------------------------------

    override fun currentCode(entryId: String): FfiCode = byId { it.currentCode(entryId) }

    override fun nextCode(entryId: String): FfiCode = byId { it.nextCode(entryId) }

    override fun generateHotpCode(entryId: String): FfiCode = byId { it.generateHotpCode(entryId) }

    // ---- Export ----------------------------------------------------------------------------------

    override fun exportToPassphrase(passphrase: String): ByteArray = typed { it.exportToPassphrase(passphrase) }

    override fun entriesBlockingExport(): List<FfiExportBlocker> = calling { it.entriesBlockingExport() }

    override fun exportOtpauthList(): String = calling { it.exportOtpauthList() }

    override fun exportCxf(): FfiCxfExportResult = calling { it.exportCxf() }

    override fun hasChangedSince(unixTime: Long): Boolean = calling { it.hasChangedSince(unixTime) }

    // ---- Import: each answers as it does for a file, a code or a list it cannot read --------------

    /** A passphrase that cannot be passed is not the one the file was sealed with. */
    override fun importFerrumvault(bytes: ByteArray, passphrase: String): FfiFerrumVaultImportResult =
        calling({ FfiVaultException.WrongPassphrase() }) { it.importFerrumvault(bytes, passphrase) }

    override fun importGoogleMigration(migrationUri: String): FfiGoogleMigrationImportResult =
        calling({ FfiVaultException.MigrationMalformed(Core.UNUSABLE_TEXT) }) { it.importGoogleMigration(migrationUri) }

    override fun importPlainOtpauthList(text: String): FfiPlainListImportResult =
        typed { it.importPlainOtpauthList(text) }

    override fun importEnte(text: String): FfiPlainListImportResult = typed { it.importEnte(text) }

    override fun importCxf(text: String): FfiThirdPartyImportResult =
        calling({ FfiVaultException.CxfMalformed(Core.UNUSABLE_TEXT) }) { it.importCxf(text) }

    override fun importAegis(text: String): FfiThirdPartyImportResult =
        calling({ FfiVaultException.AegisMalformed(Core.UNUSABLE_TEXT) }) { it.importAegis(text) }

    override fun importTwofas(text: String): FfiThirdPartyImportResult =
        calling({ FfiVaultException.TwoFasMalformed(Core.UNUSABLE_TEXT) }) { it.importTwofas(text) }

    override fun importProton(text: String): FfiThirdPartyImportResult =
        calling({ FfiVaultException.ProtonMalformed(Core.UNUSABLE_TEXT) }) { it.importProton(text) }

    override fun resolveImport(importId: ULong, choices: List<FfiConflictChoice>): FfiMergeReport =
        calling { it.resolveImport(importId, choices) }

    override fun cancelImport(importId: ULong) = calling { it.cancelImport(importId) }

    // ---- Not the app's to call ---------------------------------------------------------------------

    /**
     * Locking is `AppViewModel.lockVault()` and nothing else: it ends the session, which calls
     * the real handle's `lock()`. A screen that locked the handle under an open session would
     * leave the app believing the vault open over a handle that answers nothing.
     */
    override fun lock(): Unit = throw UnsupportedOperationException("the vault is locked through AppViewModel.lockVault()")
}
