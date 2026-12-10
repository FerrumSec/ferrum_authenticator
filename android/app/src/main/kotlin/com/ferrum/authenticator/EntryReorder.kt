package com.ferrum.authenticator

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
}
