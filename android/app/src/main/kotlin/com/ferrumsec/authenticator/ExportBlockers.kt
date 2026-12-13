package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiExportBlockReason
import uniffi.ferrum_ffi.FfiExportBlocker
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Why a `.ferrumvault` export was refused, said about the accounts that are in the way.
 *
 * The core will not write a backup that its own import would bring back an account short: one
 * with an issuer or a name over 255 characters, a note over 4,096, a setup key over 1,024, or
 * more data from a later version than it keeps. Nothing this version adds, edits or imports is
 * such an account — only a vault from before those limits, or one last saved by a later
 * version, holds any. The refusal itself is one fixed text for the whole vault, and arrives as
 * `Malformed`, which this app used to show as "This isn't a valid Ferrum vault file." — about a
 * vault that is perfectly valid, with no word on what to do.
 *
 * So when an export is refused that way the Export screen asks the core which accounts they
 * are (`entriesBlockingExport`), and says: which, why, and — where an edit puts it right — that
 * an edit puts it right. No text of the refusal is matched or shown: the question "is it an
 * account?" is put to the core, and an empty answer gets [GENERAL].
 */
object ExportBlockers {

    /** A refused export that no one account explains (too many accounts, too large a file, a failed read-back). */
    const val GENERAL = "Ferrum couldn't write this backup."

    /** For an id the list on this phone no longer has. */
    const val UNKNOWN_ACCOUNT = "An account"

    const val SHORTEN_HINT = "Shorten it in Edit account, then export again."

    /** At most this many accounts are named; the rest are counted. */
    const val MAX_NAMED = 5

    /** One account in the way: its name, to be drawn on one line and truncated, and why. */
    data class Line(val name: String, val reasons: String) {
        /** The reasons are fixed words; the name is the user's, and is not printed. */
        override fun toString(): String = "Line($reasons)"
    }

    /** The whole notice, in the order it is drawn. */
    data class Notice(
        val header: String,
        val lines: List<Line>,
        /** "and 3 more", or `null`. */
        val more: String?,
        /** [SHORTEN_HINT], or `null` when no listed account can be put right by an edit. */
        val hint: String?,
    ) {
        /** How many accounts; their names are in [asText], which is for the screen only. */
        override fun toString(): String = "Notice(${lines.size} accounts named)"

        /** The notice as one text — what a screen reader is given, and what tests compare. */
        val asText: String
            get() = buildList {
                add(header)
                lines.forEach { add("${it.name}: ${it.reasons}") }
                more?.let { add(it) }
                hint?.let { add(it) }
            }.joinToString("\n")
    }

    fun header(accounts: Int): String =
        if (accounts == 1) {
            "Ferrum can't export yet. 1 account holds something too long to export:"
        } else {
            "Ferrum can't export yet. $accounts accounts hold something too long to export:"
        }

    fun reason(reason: FfiExportBlockReason): String = when (reason) {
        FfiExportBlockReason.ISSUER_TOO_LONG -> "issuer over 255 characters"
        FfiExportBlockReason.ACCOUNT_TOO_LONG -> "account name over 255 characters"
        FfiExportBlockReason.NOTE_TOO_LONG -> "note over 4,096 characters"
        FfiExportBlockReason.SECRET_TOO_LONG -> "setup key too long"
        FfiExportBlockReason.TOO_MUCH_UNKNOWN_DATA -> "too much data from a newer version of Ferrum"
    }

    private val putRightByAnEdit = setOf(
        FfiExportBlockReason.ISSUER_TOO_LONG,
        FfiExportBlockReason.ACCOUNT_TOO_LONG,
        FfiExportBlockReason.NOTE_TOO_LONG,
    )

    /**
     * An account's name as the code list's row heads it — the issuer, or the account name where
     * there is no issuer. It can itself be longer than a screen is wide (that may be the very
     * thing in the way): whoever draws it gives it one line and truncates it.
     */
    fun displayName(entry: FfiEntry): String = entry.issuer?.takeIf { it.isNotEmpty() } ?: entry.account

    /**
     * The notice for [blockers], named from [entries] by id (the blockers come in the vault's
     * stored order, which is not the list's). `null` when there are none.
     */
    fun notice(blockers: List<FfiExportBlocker>, entries: List<FfiEntry>): Notice? {
        if (blockers.isEmpty()) return null
        val byId = entries.associateBy { it.id }
        val lines = blockers.take(MAX_NAMED).map { blocker ->
            Line(
                name = byId[blocker.entryId]?.let(::displayName) ?: UNKNOWN_ACCOUNT,
                reasons = blocker.reasons.joinToString(", ") { reason(it) },
            )
        }
        val unnamed = blockers.size - lines.size
        return Notice(
            header = header(blockers.size),
            lines = lines,
            more = if (unnamed > 0) "and $unnamed more" else null,
            hint = if (blockers.any { blocker -> blocker.reasons.any { it in putRightByAnEdit } }) SHORTEN_HINT else null,
        )
    }

    /** What the Export screen shows for a refused export. */
    sealed class Explanation {
        /** Accounts are in the way: [notice] names them. */
        data class Accounts(val notice: Notice) : Explanation()

        /** No account explains it, or the core could not be asked: [GENERAL]. */
        object General : Explanation()

        /**
         * No account is in the way and nothing is wrong with the vault: the passphrase could
         * not be handed to the core at all (half an emoji in it). The fields say so before
         * Export can be tapped; this is the answer if one ever reaches the export all the same —
         * `UsableText.PASSPHRASE_PROBLEM`, not "couldn't write this backup".
         */
        object UnusablePassphrase : Explanation()

        /** The vault locked meanwhile: nothing is shown; the Lock screen is. */
        object Locked : Explanation()

        /**
         * The core broke a call off — the export itself, or the question put to it here about
         * which accounts are in the way: `Core.BROKE_OFF_MESSAGE`, as everywhere, and nothing
         * about accounts or the backup, of which nothing is known.
         */
        object BrokenOff : Explanation()
    }

    /**
     * What to say about an export that was refused with [refusal]. The refusal's text is not
     * shown and not matched against anything of the core's: it is compared with the two texts
     * this app's own boundary puts there (`CoreBoundary.kt`) — for a call the core broke off,
     * and for a passphrase it could not pass on — and for every other refusal the core is
     * asked which accounts are in the way.
     */
    fun explain(refusal: FfiVaultException.Malformed, vaultRepository: VaultRepository): Explanation = when {
        // Not a refusal at all, and so nothing to ask the core about.
        Core.brokeOff(refusal) -> Explanation.BrokenOff
        refusal.v1 == Core.UNUSABLE_TEXT -> Explanation.UnusablePassphrase
        else -> explain(vaultRepository)
    }

    /**
     * Asks the open vault which accounts keep it from being exported. Reads only — the list of
     * blockers and the list of entries — so it is safe to call after any refused export.
     */
    fun explain(vaultRepository: VaultRepository): Explanation =
        try {
            val handle = vaultRepository.requireHandle()
            val notice = notice(handle.entriesBlockingExport(), handle.listEntries())
            if (notice == null) Explanation.General else Explanation.Accounts(notice)
        } catch (e: FfiVaultException.Locked) {
            Explanation.Locked
        } catch (e: FfiVaultException) {
            if (Core.brokeOff(e)) Explanation.BrokenOff else Explanation.General
        }
}
