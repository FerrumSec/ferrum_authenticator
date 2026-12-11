package com.ferrumsec.authenticator

import android.content.ActivityNotFoundException
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.ActivityOptionsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.OwnPickerLauncher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [OwnPickerLauncher] is the single place the app opens a system document picker from, and the
 * single caller of the auto-lock exception for it. These tests pin the bracket it puts around a
 * launch — "picker opening" strictly before the picker opens, and never left dangling — against
 * a real [AutoLockPolicy], with a stand-in for the platform launcher.
 */
@RunWith(AndroidJUnit4::class)
class OwnPickerLauncherInstrumentedTest {

    /** Stands in for the launcher `rememberLauncherForActivityResult` returns. */
    private class FakePlatformLauncher(private val onLaunch: (Array<String>) -> Unit) :
        ActivityResultLauncher<Array<String>>() {
        override val contract: ActivityResultContract<Array<String>, *> = ActivityResultContracts.OpenDocument()
        override fun launch(input: Array<String>, options: ActivityOptionsCompat?) = onLaunch(input)
        override fun unregister() = Unit
    }

    private fun autoLockOver(policy: AutoLockPolicy) = object : OwnPickerAutoLock {
        override fun pickerLaunching() = policy.beginOwnPickerRoundTrip()
        override fun pickerReturned() = policy.endOwnPickerRoundTrip()
    }

    @Test
    fun launch_marksThePickerRoundTrip_beforeThePickerOpens() {
        val policy = AutoLockPolicy(now = { 0L })
        var pendingWhenThePickerOpened: Boolean? = null
        var launchedWith: Array<String>? = null
        val launcher = OwnPickerLauncher(
            FakePlatformLauncher { input ->
                pendingWhenThePickerOpened = policy.isOwnPickerRoundTripPending
                launchedWith = input
            },
            autoLockOver(policy),
        )

        launcher.launch(arrayOf("*/*"))

        assertEquals("the request itself is passed through untouched", listOf("*/*"), launchedWith?.toList())
        assertEquals(
            "auto-lock must already know by the time the picker can cover the app",
            true,
            pendingWhenThePickerOpened,
        )
        assertFalse(
            "so the app going to the background behind the picker does not lock",
            policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun aLaunchThatFails_endsTheRoundTrip_soTheNextRealBackgroundStillLocks() {
        val policy = AutoLockPolicy(now = { 0L })
        val launcher = OwnPickerLauncher(
            FakePlatformLauncher { throw ActivityNotFoundException("no document picker on this device") },
            autoLockOver(policy),
        )

        assertThrows(ActivityNotFoundException::class.java) { launcher.launch(arrayOf("*/*")) }

        assertFalse(
            "no picker opened, so no result will ever clear the mark — it must not be left set",
            policy.isOwnPickerRoundTripPending,
        )
        assertTrue(
            "the next time the user leaves the app, 'Immediately' means immediately",
            policy.onBackground(AutoLockTiming.IMMEDIATELY),
        )
    }

    @Test
    fun withoutALaunch_nothingIsSuspended() {
        val policy = AutoLockPolicy(now = { 0L })
        OwnPickerLauncher(FakePlatformLauncher { }, autoLockOver(policy)) // constructed, never launched

        assertFalse(policy.isOwnPickerRoundTripPending)
        assertTrue(policy.onBackground(AutoLockTiming.IMMEDIATELY))
    }
}
