package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Maps every [FfiParseException] variant to a distinct, specific, user-facing message (FR-AC-1:
 * "an unreadable or foreign QR shows a specific error and saves nothing" — not one generic
 * failure for every cause). Shared by the QR-scan path ([uniffi.ferrum_ffi.parseOtpauth]) and the
 * manual-entry path ([uniffi.ferrum_ffi.validateManualEntry]), since both throw this same type.
 *
 * Deliberately does **not** interpolate any exception's `v1` diagnostic payload into the returned
 * string, and this is a correctness requirement, not a style choice: surfacing a fragment of a
 * link or a secret in UI text (which Android can keep in view hierarchies, accessibility trees,
 * or crash/ANR snapshots) or logging it would risk invariant I2 ("seeds never leave via a path
 * other than add/import/export/show-QR"). Every message below is a fixed string per variant.
 *
 * Since 2026-12-11 the core no longer sends such fragments either: the payloads that used to
 * carry what a link had for a scheme, type, algorithm or number (`WrongScheme`,
 * `UnsupportedType`, `InvalidAlgorithm`, `Invalid…Value`, and of the vault errors
 * `UnsupportedFormat`, `UnsupportedCipher`, `MigrationWrongScheme`, `MigrationInvalidBase64`)
 * are always empty, and a number taken from input is reported as "100000 or more" beyond that.
 * Nothing here ever read them, so nothing here reads as `'' isn't supported`. The only numbers
 * shown are [FfiVaultException.PassphraseTooShort]'s: the fixed minimum, and a length that is
 * by definition below it.
 *
 * ## The one payload that is read: a length refusal
 *
 * Since the limits of `FORMAT.md` §3a (2026-12-11) the core refuses an issuer or account name
 * over 255 characters, a note over 4,096 and a secret over 1,024 at every way in, and it has no
 * variant of its own for that: the refusal arrives as `Malformed` — [FfiParseException.Malformed]
 * from `parseOtpauth` and `validateManualEntry`, [FfiVaultException.Malformed] from `addEntry`
 * and `updateEntry` — carrying one of four fixed texts. "This isn't a valid otpauth:// link"
 * would be untrue for a perfectly good link whose name is too long, so the payload of those two
 * variants is **compared**, by exact match, with the four texts ([FieldLimits.Field.coreRefusal])
 * and the user gets a sentence of this app's own that says which field it was. Any other
 * payload gets the same general sentence as before. The payload is still never shown, logged or
 * built into anything: a comparison is all that is done with it.
 *
 * The same is done, and only that, for the three limits every import is held to
 * ([ImportLimitRefusal]) — and for the two texts that are not the core's at all but this app's
 * own boundary's (`CoreBoundary.kt`): text it could not hand over, and **a call the core broke
 * off** ([Core.BROKE_OFF]). That last one is looked for first, in every mapper here, and gets
 * the one sentence it has everywhere: [Core.BROKE_OFF_MESSAGE].
 */
object FfiErrorMessages {

    fun forParseError(error: FfiParseException): String = when (error) {
        is FfiParseException.Malformed -> if (Core.brokeOff(error)) Core.BROKE_OFF_MESSAGE else when (FieldLimits.fieldRefusedByCore(error.v1)) {
            FieldLimits.Field.ISSUER -> "This code's issuer is too long for Ferrum (255 characters at most)."
            FieldLimits.Field.ACCOUNT -> "This code's account name is too long for Ferrum (255 characters at most)."
            FieldLimits.Field.NOTE -> "This code's note is too long for Ferrum (4,096 characters at most)."
            FieldLimits.Field.SECRET -> "This code's secret key is too long for Ferrum (1,024 characters at most)."
            null -> "This QR code isn't a valid otpauth:// link."
        }
        is FfiParseException.WrongScheme ->
            "This QR code uses a different link type Ferrum doesn't support."
        is FfiParseException.UnsupportedType ->
            "This account type isn't supported yet."
        is FfiParseException.MissingLabel ->
            "This code is missing an account name."
        is FfiParseException.MissingSecret ->
            "This code is missing its secret key."
        is FfiParseException.InvalidSecret ->
            "The secret key isn't valid Base32 text."
        is FfiParseException.EmptySecret ->
            "The secret key is empty."
        is FfiParseException.InvalidAlgorithm ->
            "This code uses an algorithm Ferrum doesn't support."
        is FfiParseException.InvalidDigitsValue ->
            "The number of digits isn't valid."
        is FfiParseException.DigitsOutOfRange ->
            "Codes must be 6 to 8 digits."
        is FfiParseException.InvalidPeriodValue ->
            "The time period isn't valid."
        is FfiParseException.PeriodOutOfRange ->
            "The time period is out of the supported range."
        is FfiParseException.MissingCounter ->
            "This HOTP code is missing its counter value."
        is FfiParseException.InvalidCounterValue ->
            "The counter value isn't valid."
    }

    /**
     * S5 addition: every [FfiVaultException] variant reachable from the Import screens (FR-IM-1's
     * `.ferrumvault` import, and FR-IM-2's Google-migration import) mapped to a distinct,
     * fixed-string, user-facing message — same non-interpolation discipline as
     * [forParseError]'s doc comment above (I2: never echo a `v1` diagnostic payload into UI, a
     * log, or anything else Android can retain). This is the specific requirement behind FR-IM-1's
     * "a wrong passphrase fails without changing the vault, [and looks like one, not corruption]":
     * [FfiVaultException.WrongPassphrase] gets its own distinct sentence rather than falling into
     * the same message as [FfiVaultException.Tampered]/[FfiVaultException.Malformed].
     *
     * **`null` means: say nothing.** That is the answer for [FfiVaultException.Locked], and only
     * for it. The vault was locked before or during the call; nothing was read, changed or
     * written; and the Lock screen is already what the user is looking at. It is not a failure
     * of what they asked for, so it must never appear as one — not as "couldn't import", not as
     * "unlock failed", not as an empty error row. The return type makes every caller decide
     * what "nothing" looks like where it stands, instead of trusting each to remember.
     */
    fun forVaultError(error: FfiVaultException): String? = when (error) {
        is FfiVaultException.Locked ->
            null
        is FfiVaultException.WrongPassphrase ->
            "That passphrase doesn't open this file. Check it and try again."
        is FfiVaultException.Tampered ->
            "This file has been modified or corrupted and can't be opened."
        is FfiVaultException.Malformed -> if (Core.brokeOff(error)) Core.BROKE_OFF_MESSAGE else when (FieldLimits.fieldRefusedByCore(error.v1)) {
            // `addEntry` and `updateEntry` refusing a text over its limit — see the class
            // comment. Said about the account, not about a file: no file is involved.
            FieldLimits.Field.ISSUER -> "The issuer is too long for Ferrum (255 characters at most)."
            FieldLimits.Field.ACCOUNT -> "The account name is too long for Ferrum (255 characters at most)."
            FieldLimits.Field.NOTE -> "The note is too long for Ferrum (4,096 characters at most)."
            FieldLimits.Field.SECRET -> "The secret key is too long for Ferrum (1,024 characters at most)."
            // Not the core's refusal at all: text the core could not even be handed (half an
            // emoji), stopped at the boundary (`CoreBoundary.kt`). The fields say this under
            // themselves before anything is sent; this is the sentence if one ever does not.
            null -> if (error.v1 == Core.UNUSABLE_TEXT) UNUSABLE_TEXT else "This isn't a valid Ferrum vault file."
        }
        is FfiVaultException.UnsupportedFormat ->
            "This isn't a Ferrum vault file."
        is FfiVaultException.UnsupportedVersion ->
            "This file was made by a newer version of Ferrum that this app doesn't understand yet."
        is FfiVaultException.UnsupportedCipher ->
            "This file uses an encryption method this app doesn't support."
        is FfiVaultException.NoPassphraseSlot ->
            "This file wasn't protected with a passphrase, so it can't be opened this way."
        is FfiVaultException.Kdf ->
            "This file's passphrase couldn't be processed."
        is FfiVaultException.InvalidKeyLength ->
            "This file's vault key is the wrong size."
        is FfiVaultException.Io ->
            VAULT_NOT_SAVED
        is FfiVaultException.EntryNotFound ->
            "That account couldn't be found."
        is FfiVaultException.CodeGeneration ->
            "A code couldn't be generated for that account."
        is FfiVaultException.NotApplicableForHotp ->
            // FR-CD-4 (nextCode): HOTP has no "next" code to preview, since it only advances on
            // demand. [NextCodePreview.shouldShowNextCode]'s TOTP-only gate means shell code
            // should never actually trigger this for a saved entry, but every FfiVaultException
            // variant gets a fixed, non-interpolated message here regardless (I2) rather than an
            // unhandled branch or a raw error string.
            "This account doesn't support previewing the next code."
        is FfiVaultException.NotApplicableForTotp ->
            // FR-AC-4 (generateHotpCode): a TOTP code is purely time-derived and has no counter
            // to advance, so this should only ever be thrown if shell code mistakenly calls
            // generateHotpCode on a TOTP entry. Fixed, non-interpolated message regardless (I2).
            "This account's code can't be regenerated this way."
        is FfiVaultException.PassphraseTooShort ->
            "Passphrase must be at least ${error.min} characters (currently ${error.got})."
        is FfiVaultException.MigrationMalformed ->
            "This QR code isn't a valid Google Authenticator export."
        is FfiVaultException.MigrationWrongScheme ->
            "This QR code isn't a Google Authenticator export."
        is FfiVaultException.MigrationMissingData ->
            "This QR code is missing its export data."
        is FfiVaultException.MigrationInvalidBase64 ->
            "This QR code's export data isn't valid."
        is FfiVaultException.MigrationInvalidProtobuf ->
            "This QR code's export data couldn't be read."

        // ---- S6: CXF/Aegis/2FAS/Proton import, same non-interpolation discipline ------------
        is FfiVaultException.CxfMalformed ->
            "This isn't a valid Credential Exchange (CXF) file."
        is FfiVaultException.AegisMalformed ->
            "This isn't a valid Aegis export file."
        is FfiVaultException.AegisEncrypted ->
            "This Aegis export is encrypted. In Aegis, export again using its \"export without encryption\" option."
        is FfiVaultException.TwoFasMalformed ->
            "This isn't a valid 2FAS backup file."
        is FfiVaultException.TwoFasEncrypted ->
            "This 2FAS backup is password-protected. In 2FAS, export again using its \"export without password\" option."
        is FfiVaultException.ProtonMalformed ->
            "This isn't a valid Proton Authenticator export file."
        is FfiVaultException.ProtonUnsupportedVersion ->
            "This Proton Authenticator export was made by a version this app doesn't understand yet."
        is FfiVaultException.ProtonPasswordProtected ->
            "This Proton Authenticator export is password-protected. Export again without a password."

        // ---- An import that asked which accounts to keep, and was not there to be answered ----
        // The core ended it before the answer came (something else changed the vault, or
        // another import was started), or was handed the wrong number of answers. Either way
        // nothing was imported, and the way on is the same.
        is FfiVaultException.NoImportWaiting, is FfiVaultException.WrongNumberOfChoices ->
            ImportChoicesCopy.INTERRUPTED
    }

    /** For typed text the core could not be handed, where no field said so first. */
    const val UNUSABLE_TEXT = "Something you entered has a character Ferrum can't use. Delete it and try again."

    /**
     * A change that could not be saved: adding an account, editing or deleting one, a
     * favourite, a new order, the next HOTP code.
     *
     * The core's `Io` is never about a file the user picked — the shell reads those itself and
     * hands the core bytes or text. It has exactly two sources: reading the vault file when it
     * is opened (which is the unlock's business and never comes through here) and **writing
     * it**. So wherever this mapper is reached, `Io` is a save that failed, and "This file
     * couldn't be read.", which it used to say, sent the user looking for a file.
     *
     * "Nothing was changed" is the core's own guarantee, not a hope: a call that changes the
     * vault and does not succeed leaves the vault in memory as it was before the call, and the
     * vault file is replaced whole or not at all, so it is the one from before. The account is
     * still there, the name is the old one, the HOTP counter has not moved.
     * `FailedSaveInstrumentedTest` holds each of the six to that, against the real core and a
     * save that really fails.
     */
    const val VAULT_NOT_SAVED = "Ferrum couldn't save your vault. Nothing was changed."

    /**
     * The core's one fixed text for a save whose read-back failed: what it had just sealed did
     * not open again as what it meant to write, so it wrote nothing (`vault_handle.rs`,
     * `SEAL_VERIFICATION_FAILED`). It arrives as plain `Malformed`, from any call that saves.
     * Compared with, by exact match, and never shown. No real save can be made to fail this
     * way — the check exists for a bug the core does not have — so no test can hold this text
     * to the core's; if the core rewords it, such a failure reads [CHANGE_NOT_MADE] in a
     * change and the importer's own "isn't a valid … file" in an import again.
     */
    internal const val SAVE_NOT_READ_BACK =
        "the newly sealed vault did not read back correctly; nothing was written and the existing vault file is unchanged"

    /** Whether [error] is the core saying its save failed its read-back ([SAVE_NOT_READ_BACK]). */
    private fun saveNotReadBack(error: FfiVaultException): Boolean =
        error is FfiVaultException.Malformed && error.v1 == SAVE_NOT_READ_BACK

    /**
     * A change the core refused for a reason this app has no sentence of its own for. It says
     * what is true whatever the reason was: by the core's guarantee, a call that changes the
     * vault and does not succeed — refused, or its save failed — leaves the vault as it was
     * before the call. It does not say *why* — it
     * does not know — and in particular does not say the vault could not be saved, which is
     * one possible reason among others (the core can also refuse a draft).
     */
    const val CHANGE_NOT_MADE = "Ferrum couldn't make that change. Nothing was changed."

    /**
     * What a failed change says: as [forVaultError], except for a `Malformed` — which
     * [forVaultError] reads as "This isn't a valid Ferrum vault file.", where no file is
     * involved:
     * - the core's read-back failure ([SAVE_NOT_READ_BACK]) is a save that failed, exactly as
     *   `Io` is: [VAULT_NOT_SAVED];
     * - a field over its length, text that could not be handed over and a call broken off keep
     *   their own sentences;
     * - anything else is [CHANGE_NOT_MADE].
     *
     * For the calls that change the vault and nothing else: `addEntry`, `updateEntry`,
     * `deleteEntry`, `setFavorite`, `reorder`, `generateHotpCode`.
     */
    fun forChangeError(error: FfiVaultException): String? = when {
        saveNotReadBack(error) -> VAULT_NOT_SAVED
        error is FfiVaultException.Malformed &&
            !Core.brokeOff(error) &&
            error.v1 != Core.UNUSABLE_TEXT &&
            FieldLimits.fieldRefusedByCore(error.v1) == null -> CHANGE_NOT_MADE
        else -> forVaultError(error)
    }

    /**
     * An import whose result could not be saved.
     *
     * In an import flow the core's `Io` is the vault that could not be saved, as everywhere
     * ([VAULT_NOT_SAVED]), and what did not happen is an import. From `resolveImport`,
     * `Malformed` is the save failing as well: what was sealed did not read back. Nothing was
     * imported either way.
     */
    const val IMPORT_NOT_SAVED = "Ferrum couldn't save your vault. Nothing was imported."

    /**
     * An import that the core broke off instead of answering: not about the picked file, and
     * not a refusal with a reason of its own. Every import screen says this for it (it comes to
     * them in `ImportCall.Failed`); nothing of the core's own error is read to say it. It is
     * [Core.BROKE_OFF_MESSAGE]'s place in an import, said the way an import's other failures
     * are. Its second half states an outcome the core did not report: it is true unless the
     * call broke off after its save had gone through, and the shell cannot tell which. Whether
     * it stays is the owner's open decision (`docs/FIXPLAN.md`); the screens show the vault as
     * it next reads it either way.
     */
    const val IMPORT_NOT_FINISHED = "Ferrum couldn't finish this import. Nothing was imported."

    /**
     * What a failed `import_*` call says: as [forVaultError], except that a call broken off is
     * [IMPORT_NOT_FINISHED], one of the limits every import is held to is that limit's own
     * sentence ([ImportLimitRefusal]) and not "This isn't a valid … file", and `Io` is the
     * save.
     */
    fun forImportError(error: FfiVaultException): String? = when {
        Core.brokeOff(error) -> IMPORT_NOT_FINISHED
        // A save that failed: for the disk, or for its read-back ([SAVE_NOT_READ_BACK]) — which
        // arrives as plain `Malformed` from every importer, also one that was reading a pasted
        // list or another app's file, and used to read "This isn't a valid Ferrum vault file."
        error is FfiVaultException.Io || saveNotReadBack(error) -> IMPORT_NOT_SAVED
        else -> ImportLimitRefusal.of(error)?.message ?: forVaultError(error)
    }
}

/**
 * The three limits every import is held to, as the core reports them — and what the user is
 * told for each.
 *
 * The core refuses an import of more than 8 MiB, one holding more than 5,000 accounts, and one
 * holding more than 5,000 lines or records it could not use (`import::ImportLimit`,
 * `vault::IMPORT_TOO_LARGE`, `vault::IMPORT_TOO_MANY_ENTRIES`). None has a variant of its own:
 * each arrives as the importer's "this is not one of my files" error — `Malformed` for a pasted
 * list, Ente's export and a `.ferrumvault` file; `AegisMalformed`, `TwoFasMalformed`,
 * `ProtonMalformed`, `CxfMalformed`; `MigrationMalformed` for a Google Authenticator code —
 * carrying one of three fixed texts. So a perfectly good Aegis export of 5,001 accounts was
 * answered with "This isn't a valid Aegis export file."
 *
 * As for a field over its length (`FieldLimits`): the payload of those variants is **compared**,
 * by exact match, with the three texts, and nothing else is done with it. A text that is not
 * one of them gets the variant's own sentence as before. `ImportLimitRefusalInstrumentedTest`
 * puts an import over each limit through the real core, importer by importer, so a core that
 * changes a text fails the suite instead of quietly bringing the old sentence back.
 */
enum class ImportLimitRefusal(internal val coreText: String, val message: String) {
    /** The shell stops these first ([ImportSizeLimit]); this is the same sentence if the core ever does. */
    TOO_LARGE("the import is larger than the 8 MiB limit", ImportSizeLimit.TOO_LARGE_MESSAGE),

    TOO_MANY_ACCOUNTS(
        "the import holds more than the limit of 5,000 accounts",
        "That is more than Ferrum will import at once (the limit is 5,000 accounts), so nothing was imported.",
    ),

    TOO_MANY_UNUSABLE(
        "the import holds more than 5,000 lines or records that could not be used",
        "That has more than 5,000 lines or records Ferrum can't use, so nothing was imported.",
    ),
    ;

    companion object {
        /** The limit [error] reports, or `null` if it is not one of the three. */
        fun of(error: FfiVaultException): ImportLimitRefusal? {
            val payload = when (error) {
                is FfiVaultException.Malformed -> error.v1
                is FfiVaultException.AegisMalformed -> error.v1
                is FfiVaultException.TwoFasMalformed -> error.v1
                is FfiVaultException.ProtonMalformed -> error.v1
                is FfiVaultException.CxfMalformed -> error.v1
                is FfiVaultException.MigrationMalformed -> error.v1
                else -> return null
            }
            return entries.firstOrNull { it.coreText == payload }
        }
    }
}
