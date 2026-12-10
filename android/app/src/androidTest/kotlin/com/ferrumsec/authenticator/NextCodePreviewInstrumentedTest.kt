package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiOtpType

/**
 * [NextCodePreview.shouldShowNextCode]'s timing/eligibility gate (FR-CD-4): the last-5-seconds
 * threshold and the TOTP-only exclusion of HOTP (which has no period to count down). Also covers
 * [NextCodePreview.shouldFetchNextCode], the FR-CD-3-aware wrapper `CodeRow` actually calls, which
 * additionally suppresses the fetch while a row's current code is hidden-until-tapped and not yet
 * revealed. Directly testable without a live ticker or a live Compose tree.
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

    // [NextCodePreview.shouldFetchNextCode]: the mask-aware wrapper CodeRow actually calls before
    // fetching `VaultHandle.nextCode`. FR-CD-3's "hide until tapped" must defeat the next-code
    // fetch exactly as it defeats the current code's display -- this must never become a new way
    // to see a code without tapping its row to reveal it first.

    @Test
    fun fetch_hiddenAndNotYetRevealed_isSuppressedEvenWithinTheWindow() {
        assertFalse(
            NextCodePreview.shouldFetchNextCode(
                secondsLeft = 3,
                otpType = FfiOtpType.TOTP,
                hideUntilTapped = true,
                revealed = false,
            ),
        )
    }

    @Test
    fun fetch_hiddenButRevealed_followsTheSameWindowAsShouldShowNextCode() {
        assertTrue(
            NextCodePreview.shouldFetchNextCode(
                secondsLeft = 3,
                otpType = FfiOtpType.TOTP,
                hideUntilTapped = true,
                revealed = true,
            ),
        )
        assertFalse(
            NextCodePreview.shouldFetchNextCode(
                secondsLeft = 29,
                otpType = FfiOtpType.TOTP,
                hideUntilTapped = true,
                revealed = true,
            ),
        )
    }

    @Test
    fun fetch_hideUntilTappedOff_followsTheSameWindowAsShouldShowNextCode() {
        assertTrue(
            NextCodePreview.shouldFetchNextCode(
                secondsLeft = 1,
                otpType = FfiOtpType.TOTP,
                hideUntilTapped = false,
                revealed = false,
            ),
        )
        assertFalse(
            NextCodePreview.shouldFetchNextCode(
                secondsLeft = 6,
                otpType = FfiOtpType.TOTP,
                hideUntilTapped = false,
                revealed = false,
            ),
        )
    }

    @Test
    fun fetch_hiddenAndNotRevealed_neverShowsForHotpEither() {
        assertFalse(
            NextCodePreview.shouldFetchNextCode(
                secondsLeft = 1,
                otpType = FfiOtpType.HOTP,
                hideUntilTapped = true,
                revealed = false,
            ),
        )
    }
}
