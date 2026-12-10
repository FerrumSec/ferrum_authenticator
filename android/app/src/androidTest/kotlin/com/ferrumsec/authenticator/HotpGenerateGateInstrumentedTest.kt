package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiOtpType

/**
 * [HotpGenerateGate]'s pure "is the generate-new-code action applicable/usable right now" gate
 * (FR-AC-4) -- the TOTP exclusion, and FR-CD-3's "hide until tapped" mask applying to this new
 * action exactly as it applies to the row's own code display. Directly testable without a live
 * Compose tree or a live vault, same pattern as [NextCodePreviewInstrumentedTest]/
 * [EntryReorderInstrumentedTest].
 */
@RunWith(AndroidJUnit4::class)
class HotpGenerateGateInstrumentedTest {

    @Test
    fun isApplicable_trueOnlyForHotp() {
        assertTrue(HotpGenerateGate.isApplicable(FfiOtpType.HOTP))
        assertFalse(HotpGenerateGate.isApplicable(FfiOtpType.TOTP))
    }

    @Test
    fun canGenerateFromRow_totpIsNeverApplicable_regardlessOfMasking() {
        // A TOTP code is purely time-derived and has no counter to advance -- this must stay
        // false even if a caller mistakenly passes an "unmasked" combination.
        assertFalse(
            HotpGenerateGate.canGenerateFromRow(FfiOtpType.TOTP, hideUntilTapped = false, revealed = true),
        )
    }

    @Test
    fun canGenerateFromRow_hotpWithNoMasking_isAlwaysUsable() {
        assertTrue(
            HotpGenerateGate.canGenerateFromRow(FfiOtpType.HOTP, hideUntilTapped = false, revealed = false),
        )
    }

    @Test
    fun canGenerateFromRow_hotpMaskedAndNotYetRevealed_isNotUsable() {
        // FR-CD-3: the hide-until-tapped mask must not gain a new way around it -- a masked,
        // unrevealed row's code must not be obtainable/peekable via this action either.
        assertFalse(
            HotpGenerateGate.canGenerateFromRow(FfiOtpType.HOTP, hideUntilTapped = true, revealed = false),
        )
    }

    @Test
    fun canGenerateFromRow_hotpMaskedButRevealed_isUsable() {
        assertTrue(
            HotpGenerateGate.canGenerateFromRow(FfiOtpType.HOTP, hideUntilTapped = true, revealed = true),
        )
    }
}
