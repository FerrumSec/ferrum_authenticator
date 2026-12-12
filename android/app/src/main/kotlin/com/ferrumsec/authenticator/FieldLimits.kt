package com.ferrumsec.authenticator

/**
 * How long an account's four text fields may be, counted exactly as the core counts them
 * (`FORMAT.md` §3a, the owner's decisions of 2026-12-11) — so that a field in this app never
 * refuses a text the core would take, and never offers to save one the core will refuse.
 *
 * | Field | At most |
 * | --- | --- |
 * | issuer | 255 characters |
 * | account name | 255 characters |
 * | note | 4,096 characters |
 * | secret (setup key) | 1,024 characters that are neither whitespace nor `=` |
 *
 * **A character is one Unicode scalar value**, which is what the core's `str::chars` counts. It
 * is not what `String.length` counts: that is UTF-16 units, and an emoji is two of them. A field
 * capped at 255 `length` would refuse a name of 200 emoji that the core takes.
 *
 * **Nothing here shortens anything.** A text over its limit is reported ([problem]) and the
 * screen keeps its Save or Continue button off until the user has shortened it themselves: a
 * setup key cut to fit gives wrong codes for ever, and a name cut to fit loses what was pasted.
 *
 * **No parsing and no copies.** A setup key is counted where it lies, one code point at a time;
 * no trimmed, filtered or upper-cased copy of it is made here (it is a seed — I2), and nothing
 * decodes it (I3). Whether it is valid Base32 is the core's to say, on Continue.
 *
 * The core applies the same limits again whatever a screen does, and says so with a fixed text
 * ([Field.coreRefusal]). `FfiErrorMessages` turns those into sentences for the ways in that are
 * not typed fields — a scanned code, a link from another app.
 */
object FieldLimits {

    /** One of the four fields, with its limit and everything that is ever said about it. */
    enum class Field(
        /** The most characters the core accepts — see [FieldLimits] for what is counted. */
        val max: Int,
        /**
         * The exact text the core refuses an over-long value of this field with, wherever it
         * does (`vault::TextField::too_long`). Compared with, never shown: it is the core's
         * wording, and `FieldLimitsInstrumentedTest` holds it to what the real core says.
         */
        internal val coreRefusal: String,
        /** Shown under the field while what is in it is over the limit. */
        val tooLong: String,
        /** Shown under the field while what is in it is not text the core can be handed. */
        val notText: String,
    ) {
        ISSUER(
            max = 255,
            coreRefusal = "the issuer is longer than 255 characters",
            tooLong = "Issuer can be at most 255 characters.",
            notText = "Issuer has a character that can't be saved. Delete it and try again.",
        ),
        ACCOUNT(
            max = 255,
            coreRefusal = "the account name is longer than 255 characters",
            tooLong = "Account name can be at most 255 characters.",
            notText = "Account name has a character that can't be saved. Delete it and try again.",
        ),
        NOTE(
            max = 4_096,
            coreRefusal = "the note is longer than 4,096 characters",
            tooLong = "Note can be at most 4,096 characters.",
            notText = "Note has a character that can't be saved. Delete it and try again.",
        ),
        SECRET(
            max = 1_024,
            coreRefusal = "the secret is longer than 1,024 Base32 characters (640 bytes)",
            tooLong = "This key is too long. A setup key has at most 1,024 characters.",
            notText = "This key has a character that can't be saved. Delete it and try again.",
        ),
    }

    /**
     * What is wrong with [text] as a new value of [field], as a sentence for the user — or
     * `null` when the core will not refuse it for its length.
     *
     * [text] must be **what will be passed to the core**, not what is in the text field: a
     * screen that sends a blank issuer as "no issuer" passes `null` here too, and `null` is
     * never too long.
     */
    fun problem(field: Field, text: String?): String? = when {
        text == null -> null
        !isWellFormed(text) -> field.notText
        isOverLimit(field, text) -> field.tooLong
        else -> null
    }

    /**
     * As [problem], for an edit of an account that is already saved.
     *
     * The limits are not applied to a vault that already holds a longer field — one written
     * before they existed, or by a later version with higher ones. The core therefore does not
     * look at a field an edit passes back **exactly as it is stored**, so that the account's
     * other fields can still be changed; an edit that changes the long field must bring it
     * within the limit. [edited] is what will be passed to the core and [stored] what the core
     * last reported for the entry; the comparison is the core's own.
     */
    fun problemWithEdit(field: Field, edited: String?, stored: String?): String? =
        if (edited == stored) null else problem(field, edited)

    /** Which field the core refused, if [coreText] is one of its four length refusals. */
    internal fun fieldRefusedByCore(coreText: String): Field? =
        Field.values().firstOrNull { it.coreRefusal == coreText }

    /**
     * How many characters of [text] count towards [field]'s limit: every scalar value of a
     * name or a note; for a setup key, those that are neither whitespace nor `=` (the core
     * stores a typed key without its spaces and padding, and `FORMAT.md` §3a gives this as the
     * test for a field in front of it).
     */
    fun counted(field: Field, text: String): Int {
        if (field != Field.SECRET) return text.codePointCount(0, text.length)
        var counted = 0
        var index = 0
        while (index < text.length) {
            val codePoint = text.codePointAt(index)
            index += Character.charCount(codePoint)
            if (countsInSecret(codePoint)) counted += 1
        }
        return counted
    }

    /** Whether [text] has more characters than [field] may — without counting further than it must. */
    fun isOverLimit(field: Field, text: String): Boolean {
        // A text never has more scalar values than UTF-16 units: most texts are settled here.
        if (text.length <= field.max) return false
        var counted = 0
        var index = 0
        while (index < text.length) {
            val codePoint = text.codePointAt(index)
            index += Character.charCount(codePoint)
            if (field != Field.SECRET || countsInSecret(codePoint)) {
                counted += 1
                if (counted > field.max) return true
            }
        }
        return false
    }

    /**
     * Whether [text] is well-formed UTF-16 — no surrogate without its pair. Only such a text
     * has scalar values to count, and only such a text can be handed to the core at all: the
     * generated binding refuses anything else with an exception of its own
     * (`CharacterCodingException`, from `FfiConverterString`) before the core is called. Half
     * of an emoji can arrive by paste; it must not reach a Save button.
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

    private fun countsInSecret(codePoint: Int): Boolean = codePoint != '='.code && !isCoreWhitespace(codePoint)

    /**
     * Whether the core treats [codePoint] as whitespace in a typed key — Rust's
     * `char::is_whitespace`, the Unicode `White_Space` property — and so drops it before the
     * key is decoded and counted.
     *
     * Deliberately not Kotlin's `Char.isWhitespace()`, which answers a different question: it
     * also says yes to U+001C–U+001F and no to U+0085, so a key holding U+0085 would be counted
     * one character longer here than in the core. The list is spelled out, and
     * `FieldLimitsInstrumentedTest` holds it to what the real core does with each character
     * that could be whitespace to anyone (and was run once over all 63,488 characters of the
     * Basic Multilingual Plane: no disagreement).
     */
    internal fun isCoreWhitespace(codePoint: Int): Boolean = when (codePoint) {
        in 0x0009..0x000D, 0x0020, 0x0085, 0x00A0, 0x1680, in 0x2000..0x200A,
        0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
        -> true
        else -> false
    }
}
