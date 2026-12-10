package com.ferrum.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [EntryReorder.moved]'s pure index arithmetic (FR-OR-2), kept out of any `@Composable` so it's
 * directly testable without a live drag gesture — same pattern as [CodeListSearch]'s own test.
 */
@RunWith(AndroidJUnit4::class)
class EntryReorderInstrumentedTest {

    private val ids = listOf("a", "b", "c", "d")

    @Test
    fun movingDown_shiftsTheItemsBetween() {
        assertEquals(listOf("b", "c", "a", "d"), EntryReorder.moved(ids, from = 0, to = 2))
    }

    @Test
    fun movingUp_shiftsTheItemsBetween() {
        assertEquals(listOf("a", "d", "b", "c"), EntryReorder.moved(ids, from = 3, to = 1))
    }

    @Test
    fun movingToItsOwnPosition_isANoOp() {
        assertSame(ids, EntryReorder.moved(ids, from = 2, to = 2))
    }

    @Test
    fun outOfBoundsIndices_areANoOp_notAnException() {
        assertSame(ids, EntryReorder.moved(ids, from = -1, to = 2))
        assertSame(ids, EntryReorder.moved(ids, from = 0, to = 99))
    }

    @Test
    fun movingTheFirstItemToTheLastPosition() {
        assertEquals(listOf("b", "c", "d", "a"), EntryReorder.moved(ids, from = 0, to = 3))
    }
}
