package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** [AppVersionInfo.versionLabel]'s assembly (FR-ST-2) — the Settings "Version" row and [ui.AboutScreen] share this. */
@RunWith(AndroidJUnit4::class)
class AppVersionInfoInstrumentedTest {

    @Test
    fun normalHash_isShownInParentheses() {
        assertEquals("0.1.0 (a1b2c3d)", AppVersionInfo.versionLabel("0.1.0", "a1b2c3d"))
    }

    @Test
    fun unresolvedHash_fallsBackToAnHonestLabel_neverAFabricatedHash() {
        assertEquals("0.1.0 (unknown build)", AppVersionInfo.versionLabel("0.1.0", "unknown"))
    }

    @Test
    fun blankHash_alsoFallsBackHonestly() {
        assertEquals("0.1.0 (unknown build)", AppVersionInfo.versionLabel("0.1.0", ""))
    }
}
