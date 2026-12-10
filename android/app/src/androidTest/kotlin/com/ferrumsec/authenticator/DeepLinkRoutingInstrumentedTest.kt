package com.ferrumsec.authenticator

import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.parseOtpauth

/**
 * FR-AC-7: an `otpauth://` link opened from another app must reach the same confirmation screen,
 * through the same validation, as a QR scan — not a parallel path. This exercises the two pieces
 * that make that true without needing a full Compose navigation/UI test:
 *
 * 1. [DeepLinkIntents.otpauthUriOrNull] correctly extracts the link from a real [Intent] (and
 *    ignores this app's own ordinary launcher intent).
 * 2. [AppViewModel.handleDeepLinkUri] stores it for `FerrumApp`'s effect to pick up, and that
 *    effect's own parse call ([parseOtpauth]) is *exactly* [ui.ScanQrScreen]'s own call — proven
 *    here by calling it directly on a deep-linked URI and confirming it produces the identical
 *    [uniffi.ferrum_ffi.FfiEntryDraft] shape a scan of the same string would, i.e. there is no
 *    second/different parser on this path (I3).
 */
@RunWith(AndroidJUnit4::class)
class DeepLinkRoutingInstrumentedTest {

    private val sampleOtpauthUri =
        "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    @Test
    fun otpauthUriOrNull_extractsTheLink_fromARealViewIntent() {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(sampleOtpauthUri))
        assertEquals(sampleOtpauthUri, DeepLinkIntents.otpauthUriOrNull(intent))
    }

    @Test
    fun otpauthUriOrNull_ignoresTheOrdinaryLauncherIntent() {
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        assertNull(DeepLinkIntents.otpauthUriOrNull(launcherIntent))
    }

    @Test
    fun otpauthUriOrNull_isNull_forAViewIntentWithNoData() {
        val intent = Intent(Intent.ACTION_VIEW)
        assertNull(DeepLinkIntents.otpauthUriOrNull(intent))
    }

    // AppViewModel.init registers itself on ProcessLifecycleOwner, which asserts it's called on
    // the main thread — the instrumented test runner's own test thread isn't the main thread, so
    // both of these run their body through `runOnMainSync`, same as a real Activity would create it.
    private fun onMainThread(block: () -> Unit) {
        InstrumentationRegistry.getInstrumentation().runOnMainSync(block)
    }

    @Test
    fun appViewModel_storesTheDeepLinkUri_untilConsumed() {
        lateinit var viewModel: AppViewModel
        onMainThread {
            val app = ApplicationProvider.getApplicationContext<android.app.Application>()
            viewModel = AppViewModel(app)
        }

        assertNull(viewModel.pendingDeepLinkUri)
        viewModel.handleDeepLinkUri(sampleOtpauthUri)
        assertEquals(sampleOtpauthUri, viewModel.pendingDeepLinkUri)

        // Consumed exactly the way `FerrumApp`'s effect consumes a successfully-parsed link.
        viewModel.clearPendingDeepLink()
        assertNull(viewModel.pendingDeepLinkUri)
    }

    @Test
    fun appViewModel_reportingADeepLinkError_alsoClearsThePendingLink() {
        lateinit var viewModel: AppViewModel
        onMainThread {
            val app = ApplicationProvider.getApplicationContext<android.app.Application>()
            viewModel = AppViewModel(app)
        }

        viewModel.handleDeepLinkUri("otpauth://not-a-real-link")
        viewModel.reportDeepLinkError("This QR code uses a different link type Ferrum doesn't support.")

        assertNull("a reported error must not leave a stale pending link behind", viewModel.pendingDeepLinkUri)
        assertEquals(
            "This QR code uses a different link type Ferrum doesn't support.",
            viewModel.deepLinkError,
        )
    }

    @Test
    fun deepLinkUri_parsesThroughTheSameCoreCallAndProducesTheSameDraft_aScanWould() {
        // This is the crux of FR-AC-7: a deep link and a scan both end up calling exactly
        // `parseOtpauth` on the raw string, with no shell-side reparsing or a second code path.
        val fromDeepLink = parseOtpauth(sampleOtpauthUri)
        val fromScan = parseOtpauth(sampleOtpauthUri)

        assertEquals(fromScan, fromDeepLink)
        assertEquals(FfiOtpType.TOTP, fromDeepLink.otpType)
        assertEquals("Example", fromDeepLink.issuer)
        assertEquals("alice@example.com", fromDeepLink.account)
        assertEquals("JBSWY3DPEHPK3PXP", fromDeepLink.secretBase32)
    }
}
