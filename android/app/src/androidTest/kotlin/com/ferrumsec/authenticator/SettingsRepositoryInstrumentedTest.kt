package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [SettingsRepository] backs FR-ST-1 ("each setting takes effect without a restart") and FR-CD-3
 * (hide codes until tapped). These tests prove: the defaults match what the Lock/Code-list/
 * Settings screens assume, each setter is visible on the very same instance immediately (the
 * actual Compose-recomposition plumbing is exercised by reading these as `mutableStateOf`
 * properties — these tests check the state transition itself, not recomposition, which needs a
 * Compose test rule this suite doesn't otherwise use), and every setting survives a fresh
 * [SettingsRepository] instance reading the same `SharedPreferences` file (persistence).
 */
@RunWith(AndroidJUnit4::class)
class SettingsRepositoryInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Before
    fun setUp() {
        clearPrefs()
    }

    @After
    fun tearDown() {
        clearPrefs()
    }

    private fun clearPrefs() {
        context.getSharedPreferences("ferrum_settings_prefs", Context.MODE_PRIVATE).edit().clear().apply()
    }

    @Test
    fun defaults_matchWhatTheScreensAssume() {
        val settings = SettingsRepository(context)

        assertEquals(
            "FR-LK-2's acceptance criterion: default is Immediately",
            AutoLockTiming.IMMEDIATELY,
            settings.autoLockTiming,
        )
        assertFalse(
            "FR-CD-3 default: codes are visible immediately (the design's toggle renders off)",
            settings.hideCodesUntilTapped,
        )
        assertEquals("the pre-S4 hardcoded clipboard timeout, kept as the default", 60, settings.clipboardClearSeconds)
        assertEquals(AppearanceMode.SYSTEM, settings.appearanceMode)
    }

    @Test
    fun everySetter_isVisibleImmediatelyOnTheSameInstance() {
        val settings = SettingsRepository(context)

        settings.setAutoLockTiming(AutoLockTiming.FIVE_MINUTES)
        assertEquals(AutoLockTiming.FIVE_MINUTES, settings.autoLockTiming)

        settings.setHideCodesUntilTapped(true)
        assertTrue(settings.hideCodesUntilTapped)

        settings.setClipboardClearSeconds(15)
        assertEquals(15, settings.clipboardClearSeconds)

        settings.setAppearanceMode(AppearanceMode.DARK)
        assertEquals(AppearanceMode.DARK, settings.appearanceMode)
    }

    @Test
    fun everySetting_survivesAFreshInstance_readingTheSamePrefsFile() {
        val first = SettingsRepository(context)
        first.setAutoLockTiming(AutoLockTiming.ONE_MINUTE)
        first.setHideCodesUntilTapped(true)
        first.setClipboardClearSeconds(120)
        first.setAppearanceMode(AppearanceMode.LIGHT)

        // A fresh instance (simulating a process restart, since nothing but SharedPreferences
        // carries this state across one) must read back exactly what was persisted.
        val second = SettingsRepository(context)
        assertEquals(AutoLockTiming.ONE_MINUTE, second.autoLockTiming)
        assertTrue(second.hideCodesUntilTapped)
        assertEquals(120, second.clipboardClearSeconds)
        assertEquals(AppearanceMode.LIGHT, second.appearanceMode)
    }
}
