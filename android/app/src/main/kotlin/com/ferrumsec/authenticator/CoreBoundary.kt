package com.ferrumsec.authenticator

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
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * The one place the app calls into the core — and so the one place that deals with a string the
 * core cannot be handed.
 *
 * A Kotlin `String` is UTF-16 and may hold half of a surrogate pair (half an emoji). The
 * generated binding encodes every string argument as UTF-8 first and refuses such a string with
 * a `CharacterCodingException` — not one of the core's own errors, so no screen's `catch` for
 * those sees it, and before this file existed it took the app down. Some of those strings come
 * from outside the app: any installed app can send an `otpauth://` link, a QR code holds
 * whatever its maker put in it, a picked file is what it is, and text can be pasted into a
 * field.
 *
 * Two things here, and between them every call:
 *
 * - [Core], for the core's free functions (a link, a typed entry, a passphrase's strength, a
 *   preview code);
 * - [GuardedVault], which is what the rest of the app is given in place of the vault handle
 *   (`VaultRepository` hands out nothing else).
 *
 * Each turns that refusal into the error the call's own flow already has for input it cannot
 * read — a link that is not a link, a file that is not an export, an entry that does not exist
 * — so that every existing `catch` and every existing sentence applies, and nothing new can
 * crash. The build enforces the "one place" as far as a scan of source text can:
 * `checkSeedHandling` (app/build.gradle.kts) fails if any other file refers to anything of the
 * generated package except the interface's records, enums and errors, or — outside
 * `VaultRepository.kt` — so much as names `VaultHandle`. (It cannot see a name put together at
 * run time for reflection.) And
 * [GuardedVault] implements the handle's whole interface without delegation, so a method added
 * to the core does not compile until it has been given its answer here.
 *
 * What a *field* says about such text ("…has a character that can't be saved") is the field's
 * own business, decided before anything is sent — `FieldLimits`, [UsableText]. This file is what
 * holds if a field forgets.
 */
object Core {

    /**
     * What an error raised here carries where the core's would carry its reason. The app's own
     * text, compared with in `FfiErrorMessages` and never shown.
     */
    const val UNUSABLE_TEXT = "the text holds half of a surrogate pair and cannot be passed to the core"

    /** A scanned code or a link from another app, as a draft to confirm (FR-AC-1, FR-AC-7). */
    fun parseOtpauth(link: String): PendingDraft =
        try {
            PendingDraft(uniffi.ferrum_ffi.parseOtpauth(link))
        } catch (e: CharacterCodingException) {
            // Not a link the core can read: the answer a scan or a link already has for that.
            throw FfiParseException.Malformed(UNUSABLE_TEXT)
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
        try {
            PendingDraft(
                uniffi.ferrum_ffi.validateManualEntry(otpType, issuer, account, setupKey, algorithm, digits, periodSecs, counter),
            )
        } catch (e: CharacterCodingException) {
            // The screen's fields stop this first and say which one; this is the backstop.
            throw if (!UsableText.isWellFormed(setupKey)) {
                FfiParseException.InvalidSecret(UNUSABLE_TEXT)
            } else {
                FfiParseException.Malformed(UNUSABLE_TEXT)
            }
        }

    /** The strength shown under an export passphrase as it is typed (FR-EX-1). */
    fun passphraseStrength(passphrase: String): FfiPassphraseStrength =
        try {
            uniffi.ferrum_ffi.passphraseStrength(passphrase)
        } catch (e: CharacterCodingException) {
            // A passphrase that cannot be used has no strength to show; the field says why.
            FfiPassphraseStrength.TOO_SHORT
        }

    /**
     * The code a draft would show right now — Confirm entry's preview — or `null` if there is
     * none to show. The failure itself is never kept: its text is the core's, and the record
     * holds the secret.
     */
    fun previewCode(draft: FfiEntryDraft, unixSeconds: ULong): String? =
        try {
            uniffi.ferrum_ffi.generate(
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
 * The vault handle as the app sees it: every method of the core's handle, each answering a
 * string it cannot be handed with the error that call already has for input it cannot use —
 * see [Core] for why. `VaultRepository` wraps the real handle in this and hands out nothing
 * else.
 *
 * Written out method by method, without `by` delegation, on purpose: a method the core gains is
 * a compile error here until someone has decided what it answers.
 *
 * It names the seed-carrying draft record only to pass it through; nothing here formats one.
 */
internal class GuardedVault(private val inner: VaultHandleInterface) : VaultHandleInterface {

    private inline fun <T> guarded(unusable: () -> FfiVaultException, call: () -> T): T =
        try {
            call()
        } catch (e: CharacterCodingException) {
            throw unusable()
        }

    /** An id that cannot be passed is no entry's id. */
    private inline fun <T> byId(call: () -> T): T = guarded({ FfiVaultException.EntryNotFound() }, call)

    /** Text typed into the app: the fields stop it first; this is what holds if one forgets. */
    private inline fun <T> typed(call: () -> T): T = guarded({ FfiVaultException.Malformed(Core.UNUSABLE_TEXT) }, call)

    // ---- Entries ---------------------------------------------------------------------------------

    override fun addEntry(draft: FfiEntryDraft): FfiEntry = typed { inner.addEntry(draft) }

    override fun findDuplicate(draft: FfiEntryDraft): FfiEntry? = typed { inner.findDuplicate(draft) }

    override fun updateEntry(id: String, issuer: String?, account: String, note: String?): FfiEntry =
        typed { inner.updateEntry(id, issuer, account, note) }

    override fun listEntries(): List<FfiEntry> = inner.listEntries()

    override fun deleteEntry(id: String) = byId { inner.deleteEntry(id) }

    override fun setFavorite(id: String, favorite: Boolean): FfiEntry = byId { inner.setFavorite(id, favorite) }

    override fun reorder(orderedIds: List<String>) = byId { inner.reorder(orderedIds) }

    override fun entryOtpauthUri(id: String): String = byId { inner.entryOtpauthUri(id) }

    // ---- Codes -----------------------------------------------------------------------------------

    override fun currentCode(entryId: String): FfiCode = byId { inner.currentCode(entryId) }

    override fun nextCode(entryId: String): FfiCode = byId { inner.nextCode(entryId) }

    override fun generateHotpCode(entryId: String): FfiCode = byId { inner.generateHotpCode(entryId) }

    // ---- Export ----------------------------------------------------------------------------------

    override fun exportToPassphrase(passphrase: String): ByteArray = typed { inner.exportToPassphrase(passphrase) }

    override fun entriesBlockingExport(): List<FfiExportBlocker> = inner.entriesBlockingExport()

    override fun exportOtpauthList(): String = inner.exportOtpauthList()

    override fun exportCxf(): FfiCxfExportResult = inner.exportCxf()

    override fun hasChangedSince(unixTime: Long): Boolean = inner.hasChangedSince(unixTime)

    // ---- Import: each answers as it does for a file, a code or a list it cannot read --------------

    /** A passphrase that cannot be passed is not the one the file was sealed with. */
    override fun importFerrumvault(bytes: ByteArray, passphrase: String): FfiFerrumVaultImportResult =
        guarded({ FfiVaultException.WrongPassphrase() }) { inner.importFerrumvault(bytes, passphrase) }

    override fun importGoogleMigration(migrationUri: String): FfiGoogleMigrationImportResult =
        guarded({ FfiVaultException.MigrationMalformed(Core.UNUSABLE_TEXT) }) { inner.importGoogleMigration(migrationUri) }

    override fun importPlainOtpauthList(text: String): FfiPlainListImportResult =
        typed { inner.importPlainOtpauthList(text) }

    override fun importEnte(text: String): FfiPlainListImportResult = typed { inner.importEnte(text) }

    override fun importCxf(text: String): FfiThirdPartyImportResult =
        guarded({ FfiVaultException.CxfMalformed(Core.UNUSABLE_TEXT) }) { inner.importCxf(text) }

    override fun importAegis(text: String): FfiThirdPartyImportResult =
        guarded({ FfiVaultException.AegisMalformed(Core.UNUSABLE_TEXT) }) { inner.importAegis(text) }

    override fun importTwofas(text: String): FfiThirdPartyImportResult =
        guarded({ FfiVaultException.TwoFasMalformed(Core.UNUSABLE_TEXT) }) { inner.importTwofas(text) }

    override fun importProton(text: String): FfiThirdPartyImportResult =
        guarded({ FfiVaultException.ProtonMalformed(Core.UNUSABLE_TEXT) }) { inner.importProton(text) }

    override fun resolveImport(importId: ULong, choices: List<FfiConflictChoice>): FfiMergeReport =
        inner.resolveImport(importId, choices)

    override fun cancelImport(importId: ULong) = inner.cancelImport(importId)

    // ---- Not the app's to call ---------------------------------------------------------------------

    /**
     * Locking is `AppViewModel.lockVault()` and nothing else: it ends the session, which calls
     * the real handle's `lock()`. A screen that locked the handle under an open session would
     * leave the app believing the vault open over a handle that answers nothing.
     */
    override fun lock(): Unit = throw UnsupportedOperationException("the vault is locked through AppViewModel.lockVault()")
}
