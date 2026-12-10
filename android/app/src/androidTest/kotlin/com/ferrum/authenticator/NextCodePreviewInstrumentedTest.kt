package com.ferrum.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiOtpType

/**
 * [NextCodePreview.shouldShowNextCode]'s timing/eligibility gate (FR-CD-4): the last-5-seconds
 * threshold and the TOTP-only exclusion of HOTP (which has no period to count down). Directly
 * testable without a live ticker — see the class doc for why this object doesn't also produce the
 * next code's *value* yet.
 */
@RunWith(AndroidJUnit4::class)
class NextCodePreviewInstrumentedTest {

    @Test
    fun totp_outsideTheLastFiveSeconds_doesNotShow() {
        assertFalse(NextCodePreview.shouldShowNextCode(secondsLeft = 29, otpType = FfiOtpType.TOTP))
        assertFalse(NextCodePreview.shouldShowNextCode(secondsLeft = 6, otpType = FfiOtpType.TOTP))
    }

    @Test
    fun totp_atTheFiveSecondBoundary_shows() {
        assertTrue(NextCodePreview.shouldShowNextCode(secondsLeft = 5, otpType = FfiOtpType.TOTP))
    }

    @Test
    fun totp_withinTheLastFiveSeconds_shows() {
        assertTrue(NextCodePreview.shouldShowNextCode(secondsLeft = 1, otpType = FfiOtpType.TOTP))
        assertTrue(NextCodePreview.shouldShowNextCode(secondsLeft = 3, otpType = FfiOtpType.TOTP))
    }

    @Test
    fun totp_oncePeriodHasAlreadyRolledOver_doesNotShow() {
        // secondsLeft <= 0 means the "current" code is already stale, not that the next one is
        // imminent -- that's the screen's own next tick's job to resolve, not this gate's.
        assertFalse(NextCodePreview.shouldShowNextCode(secondsLeft = 0, otpType = FfiOtpType.TOTP))
        assertFalse(NextCodePreview.shouldShowNextCode(secondsLeft = -1, otpType = FfiOtpType.TOTP))
    }

    @Test
    fun hotp_neverShows_regardlessOfSecondsLeft() {
        // FR-CD-4 is explicitly TOTP-only -- HOTP has no period to count down at all.
        assertFalse(NextCodePreview.shouldShowNextCode(secondsLeft = 1, otpType = FfiOtpType.HOTP))
        assertFalse(NextCodePreview.shouldShowNextCode(secondsLeft = 0, otpType = FfiOtpType.HOTP))
    }
}
