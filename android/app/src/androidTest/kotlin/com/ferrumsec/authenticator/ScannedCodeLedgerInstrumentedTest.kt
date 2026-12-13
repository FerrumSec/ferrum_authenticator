package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [ScannedCodeLedger] — the Google Authenticator import screen's "each distinct QR code is
 * imported once" rule (FR-IM-2). The camera reports a code held in view many times a second; the
 * screen used to import it again every 1.5 s and count every repeat.
 */
@RunWith(AndroidJUnit4::class)
class ScannedCodeLedgerInstrumentedTest {

    private val codeOne = "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZSABKAEwAhABGAEgACjV4Zv%2B%2Bf%2F%2F%2F%2F8B"
    private val codeTwo = "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6Ym9iQGdvb2dsZS5jb20aB0V4YW1wbGUgASgBMAIQARgCIAEo1eGb%2Fvn%2F%2F%2F%2F%2FAQ%3D%3D"

    @Test
    fun aCodeHeldInView_isImportedOnce_howeverManyTimesItIsDecoded() {
        val ledger = ScannedCodeLedger()
        var imports = 0

        // 300 decodes of the same still-framed code over 30 seconds.
        for (frame in 0 until 300) {
            if (ledger.tryBegin(codeOne, nowMillis = frame * 100L)) {
                imports += 1
                ledger.finishImported()
            }
        }

        assertEquals("the same code must not be re-imported on later frames", 1, imports)
        assertEquals(1, ledger.importedCount)
    }

    @Test
    fun whileOneImportIsRunning_everyOtherDecodeIsIgnored() {
        val ledger = ScannedCodeLedger()

        assertTrue(ledger.tryBegin(codeOne, nowMillis = 0L))
        assertFalse("the same code again, mid-import", ledger.tryBegin(codeOne, nowMillis = 10L))
        assertFalse("a different code, mid-import, is not queued either", ledger.tryBegin(codeTwo, nowMillis = 20L))

        ledger.finishImported()
        assertTrue("once the import is done the next code can go", ledger.tryBegin(codeTwo, nowMillis = 30L))
    }

    @Test
    fun aSecondDistinctCode_isImported_andGoingBackToTheFirstIsNot() {
        val ledger = ScannedCodeLedger()

        assertTrue(ledger.tryBegin(codeOne, nowMillis = 0L))
        ledger.finishImported()
        assertTrue(ledger.tryBegin(codeTwo, nowMillis = 100L))
        ledger.finishImported()

        assertFalse("flipping back to code 1 must not import it a second time", ledger.tryBegin(codeOne, nowMillis = 200L))
        assertFalse(ledger.tryBegin(codeTwo, nowMillis = 300L))
        assertEquals("the screen's 'scanned' count is distinct codes, not decodes", 2, ledger.importedCount)
    }

    @Test
    fun aCodeTheUserBackedOutOf_isNotOfferedAgain_doesNotCountAsImported_andHoldsNothingElseUp() {
        val ledger = ScannedCodeLedger(retryCooldownMillis = 1_500L)

        // The code asked which accounts to keep, and the user backed out of the questions.
        assertTrue(ledger.tryBegin(codeOne, nowMillis = 0L))
        ledger.finishDeclined()

        assertEquals("nothing was imported", 0, ledger.importedCount)
        // The camera is very likely still on it: it is not offered again — not at once, and not
        // after the wait a failed code gets either. A code the user said no to is not a failure
        // to retry.
        for (later in listOf(1L, 1_499L, 1_500L, 60_000L)) {
            assertFalse("offered again after $later ms", ledger.tryBegin(codeOne, nowMillis = later))
        }
        // It took no cooldown with it: the next code can be scanned straight away...
        assertTrue(ledger.tryBegin(codeTwo, nowMillis = 2L))
        ledger.finishImported()
        assertEquals(1, ledger.importedCount)
        // ...and the declined one is still declined afterwards.
        assertFalse(ledger.tryBegin(codeOne, nowMillis = 3L))
    }

    @Test
    fun decliningWithNothingInFlight_declinesNothing() {
        val ledger = ScannedCodeLedger()

        ledger.finishDeclined()

        assertTrue(ledger.tryBegin(codeOne, nowMillis = 0L))
        ledger.finishFailed(nowMillis = 0L)
        // A failure, unlike a refusal, may be tried again once the cooldown is over.
        assertTrue(ledger.tryBegin(codeOne, nowMillis = 1_500L))
    }

    @Test
    fun aFailedImport_canBeRetried_butNotBeforeTheCooldown() {
        val ledger = ScannedCodeLedger(retryCooldownMillis = 1_500L)

        assertTrue(ledger.tryBegin(codeOne, nowMillis = 0L))
        ledger.finishFailed(nowMillis = 100L)

        assertFalse("not on the very next frame", ledger.tryBegin(codeOne, nowMillis = 200L))
        assertFalse("nor just before the cooldown ends", ledger.tryBegin(codeOne, nowMillis = 1_599L))
        assertTrue("but a failed code is not written off for good", ledger.tryBegin(codeOne, nowMillis = 1_600L))
        assertEquals("a failed import is not a scanned code", 0, ledger.importedCount)
    }

    @Test
    fun aFailedCode_doesNotCountAsImported_whenItLaterSucceeds_itCountsOnce() {
        val ledger = ScannedCodeLedger(retryCooldownMillis = 1_000L)

        assertTrue(ledger.tryBegin(codeOne, nowMillis = 0L))
        ledger.finishFailed(nowMillis = 0L)
        assertTrue(ledger.tryBegin(codeOne, nowMillis = 1_000L))
        ledger.finishImported()

        assertEquals(1, ledger.importedCount)
        assertFalse(ledger.tryBegin(codeOne, nowMillis = 5_000L))
    }

    @Test
    fun codesThatDifferByOneCharacter_areDifferentCodes() {
        val ledger = ScannedCodeLedger()
        val almostCodeOne = codeOne.dropLast(1) + "C"

        assertTrue(ledger.tryBegin(codeOne, nowMillis = 0L))
        ledger.finishImported()

        assertTrue(
            "a different payload of the same length must not be mistaken for one already imported",
            ledger.tryBegin(almostCodeOne, nowMillis = 100L),
        )
    }
}
