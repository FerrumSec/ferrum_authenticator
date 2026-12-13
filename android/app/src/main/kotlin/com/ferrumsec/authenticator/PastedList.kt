package com.ferrumsec.authenticator

import java.util.concurrent.atomic.AtomicReference

/**
 * A pasted `otpauth://` list on its way from the paste field to the core — every line of it a
 * secret — held so that it is in the app **no longer than the one core call needs it** (owner's
 * decision of 2026-12-13: the field is emptied when the import starts).
 *
 * The screen makes one of these from the field's text at the moment Import is tapped and, in
 * the same breath, empties the field **and replaces it with a new one**. Both are needed:
 * Compose's text field keeps an undo history of the values it has held, which emptying its text
 * does not clear, and only the field going away takes that with it
 * (`ImportPlainListScreen.runImport`). From then on this is the only thing *the app's own code*
 * holds the text in, and it lets go of it the moment it is asked for: [takeForTheCore] is
 * called by the import's own lambda, on the thread that calls the core, as the argument of that
 * call. So while the core works the text is an argument on that thread's stack, and once the
 * core has answered — with a result, or with questions that may stay up for as long as the user
 * likes — nothing of the app's refers to it: not the field, not the lambda (which captured this
 * object, not the text), not the import controller, whose closure lives exactly as long as the
 * call.
 *
 * (What is not the app's to drop: the keyboard's own memory of what was typed — the field asks
 * for none to be kept, `SecretFieldKeyboard` — the clipboard the list was pasted from, and what
 * a `String` leaves in memory until the collector runs.)
 */
class PastedList(text: String) {

    private val held = AtomicReference<String?>(text)

    /**
     * The text, for the core call — once. An import is one call, so there is no second asking;
     * one that came anyway would get an empty list, which imports nothing.
     */
    fun takeForTheCore(): String = held.getAndSet(null) ?: ""

    /**
     * The text back, if the core was never handed it — the import was not started at all — or
     * `null` if it was. For the paste field: an import that did not start has taken nothing
     * from the user, and must not have taken their list either.
     */
    fun takeBackUnused(): String? = held.getAndSet(null)

    /** Lets go of the text, whatever became of the import. */
    fun drop() {
        held.set(null)
    }

    /** Never the text. */
    override fun toString(): String = "PastedList"
}
