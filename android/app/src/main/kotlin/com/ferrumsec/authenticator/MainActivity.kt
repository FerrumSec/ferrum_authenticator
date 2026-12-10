package com.ferrumsec.authenticator

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.fragment.app.FragmentActivity
import com.ferrumsec.authenticator.ui.FerrumApp

/**
 * Single-activity host for all nine... well, S3's five of the PRD's nine screens (Onboarding,
 * Code list, Add account, Confirm entry, plus a minimal Unlock gate — see `FerrumApp`'s final
 * report for what's deliberately deferred to S4/later sprints).
 *
 * Extends [FragmentActivity] (not a plain `ComponentActivity`) because [VaultKeyStore]'s
 * `BiometricPrompt` requires one.
 *
 * I8 / android-platform-security: [WindowManager.LayoutParams.FLAG_SECURE] is set once here, in
 * `onCreate`, before the first frame, covering every Compose destination this single Activity
 * hosts — including Onboarding, which doesn't show a code or secret either, but there's no
 * requirement that onboarding specifically be screenshot-able, so the simpler "always secure" is
 * used rather than toggling the flag per-screen.
 */
class MainActivity : FragmentActivity() {

    private val viewModel: AppViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        handleDeepLinkIntent(intent)

        setContent {
            FerrumApp(viewModel = viewModel)
        }
    }

    // FR-AC-7: the manifest's `otpauth://` intent-filter plus `launchMode="singleTask"` means a
    // link opened while this Activity is already running arrives here, not via a fresh onCreate.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLinkIntent(intent)
    }

    /**
     * [DeepLinkIntents.otpauthUriOrNull] does the actual Intent reading (unit-tested on its own);
     * this just forwards a non-null result into [AppViewModel]. Never inspects, parses, or
     * validates the URI itself (I3; the same string a QR scan decodes gets handed to `core/ffi`'s
     * `parseOtpauth` exactly the same way, in `FerrumApp`'s own effect, not here).
     */
    private fun handleDeepLinkIntent(intent: Intent?) {
        val uri = DeepLinkIntents.otpauthUriOrNull(intent) ?: return
        viewModel.handleDeepLinkUri(uri)
    }

    override fun onDestroy() {
        // Only close the vault/forget the session when the Activity is actually going away for
        // good (I2/I5: nothing secret should outlive that). A configuration change (e.g.
        // rotation) also calls onDestroy, but the AppViewModel instance — and the native
        // VaultHandle it holds — survives that by design (`by viewModels()`); closing it here
        // unconditionally would break every rotation (the next recomposition would find the
        // vault "closed" with no way to reopen it except a fresh BiometricPrompt, mid-session).
        // Full re-lock-on-background/timeout is S4's job, not this guard's.
        if (!isChangingConfigurations) {
            viewModel.lockVault()
        }
        super.onDestroy()
    }
}
