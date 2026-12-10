package com.ferrumsec.authenticator

/**
 * FR-AX-1's "codes are read digit by digit; time left is available as text, not colour or motion
 * alone" — the pure string-formatting half of that requirement, kept out of any `@Composable` so
 * it has a direct unit test (same "plain, directly testable function" pattern as
 * [CodeListSearch]/[EntryReorder]). Every screen that renders a generated code (the Code list's
 * `CodeRow`, the Confirm-entry preview, Entry detail's code card) calls [digitsContentDescription]
 * on its `Modifier.semantics { contentDescription = ... }` rather than re-deriving its own spacing
 * — a single place to get this right means a drift between screens (one spacing TalkBack reads
 * digit by digit, another that gets read as "one hundred twenty-three thousand...") can't happen
 * silently.
 *
 * I3: this never generates or validates a code — it only reformats a code *string* `core/ffi`
 * already produced (`FfiCode.code`) for how a screen reader announces it.
 */
object CodeAccessibility {

    /**
     * `"123456"` -> `"1 2 3 4 5 6"`. A single space between every character is the documented
     * trick (`android-platform-security`'s accessibility section) that makes TalkBack treat each
     * character as its own token and read it as a digit, rather than parsing the whole string as
     * one large number ("one hundred twenty-three thousand four fifty-six"). Works for any
     * character, not just digits, since a code's digits are already validated upstream (I3) and
     * this function's only job is spacing, not validation.
     */
    fun digitsContentDescription(code: String): String = code.toCharArray().joinToString(" ")

    /**
     * The exact text FR-AX-1 requires alongside the countdown ring: `"18 seconds remaining"` (never
     * `"18s"` or a bare number) so TalkBack has a full sentence to read, not a fragment that only
     * makes sense next to the visual ring. [secondsLeft] is clamped to zero so a code whose period
     * boundary has just passed (a brief race between this screen's tick and the next code becoming
     * current) never reads a negative duration.
     */
    fun secondsRemainingContentDescription(secondsLeft: Long): String {
        val clamped = secondsLeft.coerceAtLeast(0)
        return if (clamped == 1L) "1 second remaining" else "$clamped seconds remaining"
    }

    /** The counter-based (HOTP) equivalent — these never expire by time, so there's nothing to count down. */
    const val COUNTER_BASED_CONTENT_DESCRIPTION = "counter-based code, does not expire by time"

    /** What a hidden-until-tapped row (FR-CD-3) should read instead of a code, before it's revealed. */
    const val HIDDEN_CODE_CONTENT_DESCRIPTION = "hidden, double tap to reveal"
}
