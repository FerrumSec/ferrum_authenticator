package com.ferrum.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [EntryDetailCoreGap]'s four messages (FR-OR-2 through FR-OR-5, each blocked on a missing
 * `VaultHandle` method — see that object's doc comment) must each name their own specific missing
 * capability, not collapse into one generic "not supported yet" shown for every action.
 */
@RunWith(AndroidJUnit4::class)
class EntryDetailCoreGapInstrumentedTest {

    @Test
    fun everyCoreGapMessage_isDistinct_andNonBlank() {
        val messages = listOf(
            EntryDetailCoreGap.EDIT,
            EntryDetailCoreGap.FAVORITE,
            EntryDetailCoreGap.DELETE,
            EntryDetailCoreGap.SHOW_QR,
        )
        messages.forEach { assertFalse(it.isBlank()) }
        assertNotEquals(messages.size, 0)
        org.junit.Assert.assertEquals(messages.size, messages.toSet().size)
    }

    @Test
    fun eachMessage_namesItsOwnMissingCapability() {
        assertFalse(EntryDetailCoreGap.EDIT.contains("favorite"))
        assertFalse(EntryDetailCoreGap.FAVORITE.contains("delete"))
        assertFalse(EntryDetailCoreGap.DELETE.contains("QR"))
        assertFalse(EntryDetailCoreGap.SHOW_QR.contains("issuer"))

        org.junit.Assert.assertTrue(EntryDetailCoreGap.EDIT.contains("issuer"))
        org.junit.Assert.assertTrue(EntryDetailCoreGap.FAVORITE.contains("favorite"))
        org.junit.Assert.assertTrue(EntryDetailCoreGap.DELETE.contains("delete"))
        org.junit.Assert.assertTrue(EntryDetailCoreGap.SHOW_QR.contains("QR code"))
    }
}
