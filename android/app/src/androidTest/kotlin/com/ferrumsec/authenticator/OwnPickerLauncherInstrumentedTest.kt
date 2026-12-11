package com.ferrumsec.authenticator

import android.content.ActivityNotFoundException
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.ActivityOptionsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.OwnPickerLauncher
import com.ferrumsec.authenticator.ui.PickerLaunch
import com.ferrumsec.authenticator.ui.deliverOwnPickerResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [OwnPickerLauncher] is the single place the app opens a system document picker from, and the
 * single caller of the auto-lock exception for it. These tests pin both ends of the round trip
 * against a real [AutoLockPolicy], with a stand-in for the platform launcher:
 *
 * - the launch: "picker opening" is marked strictly before the picker opens, is never left
 *   dangling, and is not marked at all — nor is anything launched — when no picker can be about
 *   to appear (the app has left the foreground, or the vault has closed);
 * - the result: handed to the screen only while the vault is still open, dropped otherwise, with
 *   whatever the screen was holding for the picker wiped.
 */
@RunWith(AndroidJUnit4::class)
class OwnPickerLauncherInstrumentedTest {

    /** Stands in for the launcher `rememberLauncherForActivityResult` returns. */
    private class FakePlatformLauncher(private val onLaunch: (Array<String>) -> Unit) :
        ActivityResultLauncher<Array<String>>() {
        var launchCount = 0
            private set

        override val contract: ActivityResultContract<Array<String>, *> = ActivityResultContracts.OpenDocument()

        override fun launch(input: Array<String>, options: ActivityOptionsCompat?) {
            launchCount += 1
            onLaunch(input)
        }

        override fun unregister() = Unit
    }

    /** The app's side of auto-lock, over a real policy, with the vault's state under test control. */
    private class FakeAutoLock(val policy: AutoLockPolicy, var vaultOpen: Boolean = true) : OwnPickerAutoLock {
        var returnedCount = 0
            private set

        override val isVaultOpen: Boolean get() = vaultOpen
        override fun pickerLaunching() = policy.beginOwnPickerRoundTrip()
        override fun pickerReturned() {
            returnedCount += 1
            policy.endOwnPickerRoundTrip()
        }
    }

    // --- Launch ---------------------------------------------------------------------------------

    @Test
    fun launch_marksThePickerRoundTrip_beforeThePickerOpens() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        var pendingWhenThePickerOpened: Boolean? = null
        var launchedWith: Array<String>? = null
        val launcher = OwnPickerLauncher(
            FakePlatformLauncher { input ->
                pendingWhenThePickerOpened = autoLock.policy.isOwnPickerRoundTripPending
                launchedWith = input
            },
            autoLock,
            isHostResumed = { true },
        )

        assertEquals(PickerLaunch.LAUNCHED, launcher.launch(arrayOf("*/*")))

        assertEquals("the request itself is passed through untouched", listOf("*/*"), launchedWith?.toList())
        assertEquals(
            "auto-lock must already know by the time the picker can cover the app",
            true,
            pendingWhenThePickerOpened,
        )
        assertFalse(
            "so the app going to the background behind the picker does not lock",
            autoLock.policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun whenTheAppHasAlreadyLeftTheForeground_nothingIsMarkedOrLaunched_andTheBackgroundLocks() {
        // The export case: Home pressed during the key derivation, which then finishes — and
        // reaches launch() — inside the ~700 ms before the process is reported as stopped. The
        // system would silently drop a picker started from here, no result would ever clear the
        // mark, and the vault would stay open behind it for up to the five-minute grace.
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        val platform = FakePlatformLauncher { }
        val launcher = OwnPickerLauncher(platform, autoLock, isHostResumed = { false })

        assertEquals(PickerLaunch.INTERRUPTED, launcher.launch(arrayOf("*/*")))

        assertEquals("no picker may be started from an app that is not in front", 0, platform.launchCount)
        assertFalse("and auto-lock must not be suspended for one", autoLock.policy.isOwnPickerRoundTripPending)
        assertTrue(
            "the background event that follows must lock, exactly as if no export were running",
            autoLock.policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun whenTheVaultIsNoLongerOpen_nothingIsMarkedOrLaunched_andTheBackgroundLocks() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }), vaultOpen = false)
        val platform = FakePlatformLauncher { }
        val launcher = OwnPickerLauncher(platform, autoLock, isHostResumed = { true })

        assertEquals(PickerLaunch.INTERRUPTED, launcher.launch(arrayOf("*/*")))

        assertEquals(0, platform.launchCount)
        assertFalse(autoLock.policy.isOwnPickerRoundTripPending)
        assertTrue(autoLock.policy.onBackground(AutoLockTiming.IMMEDIATELY))
    }

    @Test
    fun aDeviceWithNoPicker_isReportedAsSuch_notThrown_andLeavesNothingSuspended() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        val launcher = OwnPickerLauncher(
            FakePlatformLauncher { throw ActivityNotFoundException("no document picker on this device") },
            autoLock,
            isHostResumed = { true },
        )

        assertEquals(
            "a missing picker must end in a message the screen can show, not an uncaught exception",
            PickerLaunch.NO_PICKER,
            launcher.launch(arrayOf("*/*")),
        )

        assertFalse(
            "no picker opened, so no result will ever clear the mark — it must not be left set",
            autoLock.policy.isOwnPickerRoundTripPending,
        )
        assertTrue(
            "the next time the user leaves the app, 'Immediately' means immediately",
            autoLock.policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun anyOtherFailureToLaunch_stillPropagates_andStillLeavesNothingSuspended() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        val failure = IllegalStateException("launcher was unregistered")
        val launcher = OwnPickerLauncher(FakePlatformLauncher { throw failure }, autoLock, isHostResumed = { true })

        val thrown = assertThrows(IllegalStateException::class.java) { launcher.launch(arrayOf("*/*")) }

        assertSame(failure, thrown)
        assertFalse(autoLock.policy.isOwnPickerRoundTripPending)
    }

    @Test
    fun everyOutcomeButLaunched_carriesAFixedMessageForTheScreen() {
        assertNull(PickerLaunch.LAUNCHED.failureMessage)
        // I2: fixed text, nothing interpolated.
        assertEquals(
            "That was interrupted before the file picker could open. Nothing was read or saved — try again.",
            PickerLaunch.INTERRUPTED.failureMessage,
        )
        assertEquals(
            "No app on this device can show the file picker, so files can't be opened or saved here.",
            PickerLaunch.NO_PICKER.failureMessage,
        )
    }

    @Test
    fun withoutALaunch_nothingIsSuspended() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        OwnPickerLauncher(FakePlatformLauncher { }, autoLock, isHostResumed = { true }) // constructed, never launched

        assertFalse(autoLock.policy.isOwnPickerRoundTripPending)
        assertTrue(autoLock.policy.onBackground(AutoLockTiming.IMMEDIATELY))
    }

    // --- Result ---------------------------------------------------------------------------------

    @Test
    fun aResult_withTheVaultStillOpen_reachesTheScreen_andEndsTheRoundTrip() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        autoLock.policy.beginOwnPickerRoundTrip()
        var delivered: String? = null
        var dropped = false

        deliverOwnPickerResult(autoLock, "content://picked", onResult = { delivered = it }, onDropped = { dropped = true })

        assertEquals("content://picked", delivered)
        assertFalse(dropped)
        assertFalse(autoLock.policy.isOwnPickerRoundTripPending)
    }

    @Test
    fun aResult_thatArrivesAfterTheVaultHasLocked_isDropped_notHandedToTheScreen() {
        // More than five minutes in the picker: coming back locks, and the platform delivers the
        // result straight after, while the screen that asked for it is still composed.
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }), vaultOpen = false)
        autoLock.policy.beginOwnPickerRoundTrip()
        var delivered: String? = null
        var dropped = false

        deliverOwnPickerResult(autoLock, "content://picked", onResult = { delivered = it }, onDropped = { dropped = true })

        assertNull("nothing may be imported into, or exported from, a vault that has locked", delivered)
        assertTrue("the screen is told, so it can wipe what it was holding", dropped)
        assertEquals("the round trip is over for auto-lock either way", 1, autoLock.returnedCount)
        assertFalse(autoLock.policy.isOwnPickerRoundTripPending)
    }

    @Test
    fun aCancelledPicker_isStillAResult_whenTheVaultIsOpen() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        var calls = 0
        var delivered: String? = "unset"

        deliverOwnPickerResult<String?>(autoLock, null, onResult = { calls += 1; delivered = it }, onDropped = { })

        assertEquals(1, calls)
        assertNull(delivered)
    }

    // --- What an export screen holds for the picker ---------------------------------------------------

    @Test
    fun exportBytes_heldForAPickerWhoseResultIsDropped_areOverwritten_notJustForgotten() {
        // The two real pieces an export screen wires together: its PendingExportBytes.wipe as
        // the launcher's onResultDropped.
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }), vaultOpen = false)
        val exported = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP".toByteArray()
        val pending = PendingExportBytes()
        pending.hold(exported)
        var written = false

        deliverOwnPickerResult(autoLock, "content://picked", onResult = { written = true }, onDropped = pending::wipe)

        assertFalse("an export must not be written after the lock", written)
        assertArrayEquals("the bytes themselves must be gone, not merely unreferenced", ByteArray(exported.size), exported)
        assertFalse(pending.isHolding)
        assertNull(pending.take())
    }

    @Test
    fun exportBytes_whosePickerNeverOpened_areOverwritten() {
        val autoLock = FakeAutoLock(AutoLockPolicy(now = { 0L }))
        val launcher = OwnPickerLauncher(FakePlatformLauncher { }, autoLock, isHostResumed = { false })
        val exported = byteArrayOf(1, 2, 3, 4)
        val pending = PendingExportBytes()
        pending.hold(exported)

        // What both export screens do with a refused launch.
        if (launcher.launch(arrayOf("*/*")) != PickerLaunch.LAUNCHED) pending.wipe()

        assertArrayEquals(ByteArray(4), exported)
        assertFalse(pending.isHolding)
    }

    @Test
    fun exportBytes_areHandedOverOnce_andANewExportWipesOneStillWaiting() {
        val pending = PendingExportBytes()
        val first = byteArrayOf(9, 9, 9)
        val second = byteArrayOf(7, 7)

        pending.hold(first)
        pending.hold(second)
        assertArrayEquals("an export that is replaced before it was written is wiped", ByteArray(3), first)

        val taken = pending.take()
        assertNotNull(taken)
        assertSame(second, taken)
        assertArrayEquals("taking hands the bytes over intact — the caller writes, then wipes", byteArrayOf(7, 7), taken)
        assertNull("and only once", pending.take())

        pending.wipe() // nothing held: must be harmless
        assertFalse(pending.isHolding)
    }
}
