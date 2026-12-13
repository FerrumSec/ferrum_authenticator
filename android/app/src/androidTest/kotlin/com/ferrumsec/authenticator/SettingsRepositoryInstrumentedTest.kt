package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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

    // ---- FR-EX-2: when an import last changed the vault (owner's decision of 2026-12-13) -------------

    @Test
    fun whenAnImportLastChangedTheVault_isUnsetAtFirst_isVisibleAtOnce_andSurvivesARestart() {
        val first = SettingsRepository(context)
        assertNull("nothing recorded until an import changes the vault", first.lastImportChangeTimestamp)
        assertFalse(first.hasBackupHistory)

        first.setLastImportChangeTimestamp(1_800_000_000L)
        assertEquals(1_800_000_000L, first.lastImportChangeTimestamp)
        assertTrue(first.hasBackupHistory)

        // Kept where "last export at" is kept: the same file, read back by a fresh instance.
        assertEquals(1_800_000_000L, SettingsRepository(context).lastImportChangeTimestamp)
        assertNull("and it is a record of its own, not the export's", SettingsRepository(context).lastExportTimestamp)
    }

    @Test
    fun theRecordOfAnImport_isInTheFileWhenTheCallReturns_notAMomentLater() {
        // Its neighbours are written with apply(), which reaches the disk about 100 ms later.
        // A process that dies in that time must not leave a changed vault and no record.
        val file = java.io.File(context.dataDir, "shared_prefs/ferrum_settings_prefs.xml")
        val settings = SettingsRepository(context)

        settings.setLastImportChangeTimestamp(1_800_000_456L)

        assertTrue("the preferences file is written", file.exists())
        assertTrue("and holds the record", file.readText().contains("1800000456"))
    }

    @Test
    fun itCanBeRecordedFromTheThreadTheCoreAnsweredOn() {
        val settings = SettingsRepository(context)
        val recorder = Thread { settings.setLastImportChangeTimestamp(1_800_000_123L) }
        recorder.start()
        recorder.join(5_000)

        assertEquals(1_800_000_123L, settings.lastImportChangeTimestamp)
        assertEquals(1_800_000_123L, SettingsRepository(context).lastImportChangeTimestamp)
    }

    @Test
    fun forgettingTheBackupHistory_forgetsAllThreeRecords_onDisk_andLeavesThePreferencesAlone() {
        val settings = SettingsRepository(context)
        settings.setLastExportTimestamp(1_800_000_000L)
        settings.setLastImportChangeTimestamp(1_800_000_100L)
        settings.setLastBannerDismissedTimestamp(1_800_000_200L)
        settings.setHideCodesUntilTapped(true)

        settings.clearBackupHistory()

        for (seen in listOf(settings, SettingsRepository(context))) {
            assertNull(seen.lastExportTimestamp)
            assertNull(seen.lastImportChangeTimestamp)
            assertNull(seen.lastBannerDismissedTimestamp)
            assertFalse(seen.hasBackupHistory)
            assertTrue("a preference is the user's, not the vault's", seen.hideCodesUntilTapped)
        }
    }
}
