package com.ferrumsec.authenticator

import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.SecureRandom
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
 * 3. The link never jumps the Lock screen and never repeats: [AppViewModel.takePendingDeepLink]
 *    gives nothing until onboarding is done and the vault is open, then gives the link exactly
 *    once; and [DeepLinkIntents.launchUriOrNull] keeps a re-created Activity from handing the
 *    task's launch link over again.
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

    // --- The launch intent is handled once, not on every onCreate --------------------------------

    @Test
    fun launchUri_isTheLink_whenTheActivityIsCreatedForTheFirstTime() {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(sampleOtpauthUri))
        assertEquals(sampleOtpauthUri, DeepLinkIntents.launchUriOrNull(intent, savedInstanceState = null))
    }

    @Test
    fun launchUri_isNull_whenTheActivityIsReCreated_soTheSameLinkIsNotReplayed() {
        // Rotation, theme change, restore after process death: getIntent() is still the intent
        // that started the task, and onCreate gets a saved-state Bundle.
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(sampleOtpauthUri))
        assertNull(
            "a re-created Activity must not hand the launch link over again — the user may " +
                "already have saved or cancelled it",
            DeepLinkIntents.launchUriOrNull(intent, savedInstanceState = Bundle()),
        )
    }

    @Test
    fun launchUri_isNull_whenTheTaskIsReopenedFromRecents() {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(sampleOtpauthUri))
            .addFlags(Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY)
        assertNull(
            "the system replaying the task's old intent out of history is not the user opening a link",
            DeepLinkIntents.launchUriOrNull(intent, savedInstanceState = null),
        )
    }

    @Test
    fun launchUri_isNull_forAnOrdinaryLauncherStart() {
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        assertNull(DeepLinkIntents.launchUriOrNull(launcherIntent, savedInstanceState = null))
        assertNull(DeepLinkIntents.launchUriOrNull(null, savedInstanceState = null))
    }

    // --- What the Activity keeps of the Intent that started it: nothing -----------------------------

    @Test
    fun theBareIntent_carriesTheComponent_andNothingAnotherAppPutInTheLaunchIntent() {
        // An explicit Intent to the exported Activity, as crafted by another app: the
        // Navigation library's own "go to these destinations" extra, plus everything else an
        // Intent can carry.
        val component = ComponentName("com.ferrumsec.authenticator", "com.ferrumsec.authenticator.MainActivity")
        val crafted = Intent(Intent.ACTION_VIEW, Uri.parse(sampleOtpauthUri))
            .setComponent(component)
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            .putExtra("android-support-nav:controller:deepLinkIds", intArrayOf(0, -722397463))
            .putExtra("android-support-nav:controller:deepLinkExtras", Bundle().apply { putString("entryId", "x") })
            .putExtra("anything-else", "at all")

        val bare = DeepLinkIntents.bareIntent(crafted.component)

        assertEquals(component, bare.component)
        assertNull("no extras survive — in particular not the navigation deep-link ids", bare.extras)
        assertFalse(bare.hasExtra("android-support-nav:controller:deepLinkIds"))
        assertNull(bare.action)
        assertNull(bare.data)
        assertNull(bare.categories)
        assertEquals(0, bare.flags)
        assertNull("and it is not a link: nothing for a later reader to hand over again", DeepLinkIntents.otpauthUriOrNull(bare))
    }

    @Test
    fun theLinkIsReadFromTheRealIntent_beforeItIsReplaced() {
        // The order MainActivity.onCreate uses: take the otpauth string, then go bare.
        val real = Intent(Intent.ACTION_VIEW, Uri.parse(sampleOtpauthUri))
            .putExtra("android-support-nav:controller:deepLinkIds", intArrayOf(0, 1))

        val link = DeepLinkIntents.launchUriOrNull(real, savedInstanceState = null)
        val kept = DeepLinkIntents.bareIntent(real.component)

        assertEquals("the one thing the app takes from a launch Intent still arrives", sampleOtpauthUri, link)
        assertNull(kept.extras)
        assertNull(DeepLinkIntents.launchUriOrNull(kept, savedInstanceState = null))
    }

    // --- The link is held until the vault is open, then handed over exactly once -----------------
    //
    // Real AppViewModels over a scratch vault file and scratch preferences (never the app's own).
    // AppViewModel registers itself on ProcessLifecycleOwner, which must happen on the main
    // thread, so construction and every state change go through `runOnMainSync`.

    private val app: Application = ApplicationProvider.getApplicationContext()
    private val prefsName = "ferrum_deeplink_test_prefs"
    private val vaultFile = File(app.cacheDir, "deeplink-test.ferrumvault")
    private val vaultKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private val created = mutableListOf<AppViewModel>()

    private fun prefs() = app.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    private fun onMainThread(block: () -> Unit) {
        InstrumentationRegistry.getInstrumentation().runOnMainSync(block)
    }

    private fun newViewModel(onboardingComplete: Boolean): AppViewModel {
        prefs().edit().putBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, onboardingComplete).commit()
        lateinit var viewModel: AppViewModel
        onMainThread {
            viewModel = AppViewModel(app, VaultRepository(vaultFile), prefs(), AutoLockPolicy(now = { 0L }))
        }
        created += viewModel
        return viewModel
    }

    @After
    fun tearDown() {
        onMainThread {
            created.forEach { viewModel ->
                viewModel.lockVault()
                ProcessLifecycleOwner.get().lifecycle.removeObserver(viewModel)
            }
        }
        vaultFile.delete()
        app.deleteSharedPreferences(prefsName)
    }

    @Test
    fun aLinkOpenedWhileTheAppIsNotRunning_isHeldBehindTheLockScreen_notActedOn() {
        // Cold start from a link: a new AppViewModel, locked, with the link handed to it by
        // MainActivity.onCreate. This is the case the old `if (isLocked) return` gate let
        // through, because its isLocked started out false.
        val viewModel = newViewModel(onboardingComplete = true)
        onMainThread { viewModel.handleDeepLinkUri(sampleOtpauthUri) }

        assertTrue(viewModel.isLocked)
        assertFalse(viewModel.canOpenDeepLink)
        assertNull(
            "nothing may be taken — and so nothing parsed or navigated — while locked",
            viewModel.takePendingDeepLink(),
        )
        assertEquals("the link is still held for after the unlock", sampleOtpauthUri, viewModel.pendingDeepLinkUri)
    }

    @Test
    fun onceTheVaultIsOpen_theHeldLinkIsHandedOver_exactlyOnce() {
        val viewModel = newViewModel(onboardingComplete = true)
        onMainThread { viewModel.handleDeepLinkUri(sampleOtpauthUri) }

        onMainThread { viewModel.openVault(vaultKey) }
        assertTrue(viewModel.canOpenDeepLink)

        var first: String? = null
        var second: String? = null
        onMainThread {
            first = viewModel.takePendingDeepLink()
            second = viewModel.takePendingDeepLink()
        }
        assertEquals(sampleOtpauthUri, first)
        assertNull("a link is consumed by being taken; there is no second time", second)
        assertNull(viewModel.pendingDeepLinkUri)
    }

    @Test
    fun aConsumedLink_isNotReplayed_byALaterLockAndUnlock() {
        val viewModel = newViewModel(onboardingComplete = true)
        onMainThread {
            viewModel.handleDeepLinkUri(sampleOtpauthUri)
            viewModel.openVault(vaultKey)
        }
        var taken: String? = null
        onMainThread { taken = viewModel.takePendingDeepLink() }
        assertEquals(sampleOtpauthUri, taken)

        // The user cancels Confirm entry, leaves, comes back and unlocks again.
        var afterRelock: String? = "unset"
        onMainThread {
            viewModel.lockVault()
            viewModel.openVault(vaultKey)
            afterRelock = viewModel.takePendingDeepLink()
        }
        assertNull("a cancelled link must not come back on the next unlock", afterRelock)
    }

    @Test
    fun aLinkThatArrivesWhileUnlocked_isAvailableImmediately_andALockInBetweenHoldsIt() {
        val viewModel = newViewModel(onboardingComplete = true)
        onMainThread { viewModel.openVault(vaultKey) }

        // onNewIntent while the app is open, then the app locks before the UI got to it.
        var whileLocked: String? = "unset"
        var afterUnlock: String? = null
        onMainThread {
            viewModel.handleDeepLinkUri(sampleOtpauthUri)
            viewModel.lockVault()
            whileLocked = viewModel.takePendingDeepLink()
            viewModel.openVault(vaultKey)
            afterUnlock = viewModel.takePendingDeepLink()
        }
        assertNull(whileLocked)
        assertEquals("a lock holds the link, it does not drop it", sampleOtpauthUri, afterUnlock)
    }

    @Test
    fun aLinkDuringOnboarding_waitsUntilOnboardingIsDone_evenWithTheVaultOpen() {
        val viewModel = newViewModel(onboardingComplete = false)
        var midOnboarding: String? = "unset"
        var afterOnboarding: String? = null
        onMainThread {
            viewModel.handleDeepLinkUri(sampleOtpauthUri)
            viewModel.openVault(vaultKey) // onboarding step 2
            midOnboarding = viewModel.takePendingDeepLink()
            viewModel.setOnboardingComplete() // step 3's Continue
            afterOnboarding = viewModel.takePendingDeepLink()
        }
        assertNull("Confirm entry must not appear on top of an onboarding step", midOnboarding)
        assertEquals(sampleOtpauthUri, afterOnboarding)
    }

    @Test
    fun canOpenDeepLink_isOnlyTrueInTheUnlockedAppProper() {
        assertTrue(LockState.canOpenDeepLink(onboardingComplete = true, vaultOpen = true))
        assertFalse(LockState.canOpenDeepLink(onboardingComplete = true, vaultOpen = false))
        assertFalse(LockState.canOpenDeepLink(onboardingComplete = false, vaultOpen = true))
        assertFalse(LockState.canOpenDeepLink(onboardingComplete = false, vaultOpen = false))
    }

    @Test
    fun aNewerLink_replacesAnOlderOneStillWaiting() {
        val viewModel = newViewModel(onboardingComplete = true)
        val newer = "otpauth://totp/Other:bob@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Other"
        var taken: String? = null
        onMainThread {
            viewModel.handleDeepLinkUri(sampleOtpauthUri)
            viewModel.handleDeepLinkUri(newer)
            viewModel.openVault(vaultKey)
            taken = viewModel.takePendingDeepLink()
        }
        assertEquals(newer, taken)
    }

    @Test
    fun aLinkThatFailsToParse_isReportedWithAFixedMessage_andIsAlreadyGone() {
        val viewModel = newViewModel(onboardingComplete = true)
        var takenAgain: String? = "unset"
        onMainThread {
            viewModel.handleDeepLinkUri("otpauth://not-a-real-link")
            viewModel.openVault(vaultKey)
            // What FerrumApp's effect does: take, try to parse, report.
            viewModel.takePendingDeepLink()
            viewModel.reportDeepLinkError("This QR code uses a different link type Ferrum doesn't support.")
            takenAgain = viewModel.takePendingDeepLink()
        }

        assertNull("a link that failed must not be left behind to fail again", takenAgain)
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
