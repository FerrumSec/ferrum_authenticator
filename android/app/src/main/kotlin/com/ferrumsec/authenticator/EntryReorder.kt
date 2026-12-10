package com.ferrumsec.authenticator

/**
 * FR-OR-2: the pure "move one id within a list" arithmetic behind the Code list's drag-to-reorder
 * gesture, kept out of any `@Composable` so it's directly unit-testable without a live drag
 * gesture — same "plain, directly testable function" pattern as [CodeListSearch]. A drop always
 * hands [uniffi.ferrum_ffi.VaultHandle.reorder] the resulting *full* visible order from this
 * function, never a value the shell re-derives some other way.
 */
object EntryReorder {

    /**
     * Moves the element at [from] to position [to], shifting the elements between them by one
     * (an ordinary single-item list move, not a swap). Returns [ids] unchanged — same list
     * instance — if [from] equals [to] or either index is out of bounds, so callers can always
     * check for a no-op with a reference/structural equality check against their own input.
     */
    fun moved(ids: List<String>, from: Int, to: Int): List<String> {
        if (from == to || from !in ids.indices || to !in ids.indices) return ids
        val mutable = ids.toMutableList()
        val item = mutable.removeAt(from)
        mutable.add(to, item)
        return mutable
    }

    /**
     * FR-AX-1/FR-OR-2: the TalkBack-accessible alternative to the long-press-and-drag gesture,
     * flagged as a gap by the S6 building agent and closed here (see this sprint's brief). Each
     * row in [ui.CodeListScreen] exposes a "Move up"/"Move down"
     * `androidx.compose.ui.semantics.CustomAccessibilityAction` that calls [moveUp]/[moveDown]
     * instead of requiring a drag a screen-reader user can't perform — both go through this exact
     * same [moved] arithmetic the drag gesture's `onDrag` callback uses, so there is only ever one
     * "move one id" implementation, not a parallel one for the accessible path.
     *
     * Returns `null` (rather than [ids] unchanged) when [id] is already at the top/bottom or isn't
     * found, so a caller can tell "nothing to do, don't bother calling `reorder`" apart from "moved
     * to the same list by coincidence" — [moved] itself can't distinguish those two cases on its
     * own since a no-op and a real move can both return structurally-equal lists.
     */
    fun moveUp(ids: List<String>, id: String): List<String>? {
        val index = ids.indexOf(id)
        if (index <= 0) return null
        return moved(ids, index, index - 1)
    }

    /** The downward counterpart to [moveUp] — see its doc comment. */
    fun moveDown(ids: List<String>, id: String): List<String>? {
        val index = ids.indexOf(id)
        if (index < 0 || index >= ids.lastIndex) return null
        return moved(ids, index, index + 1)
    }
}
