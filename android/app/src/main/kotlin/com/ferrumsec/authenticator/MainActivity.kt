package com.ferrumsec.authenticator

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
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

        // Android 15 and later draw an app that targets them behind the status and navigation
        // bars whether it asks or not. Asking, on every version, means there is one layout to
        // get right instead of two: the window is edge-to-edge from the first frame, and
        // `FerrumApp` keeps everything it draws inside the safe area (and `FerrumTheme` keeps
        // the bars' icons readable against the app's own light or dark background).
        enableEdgeToEdge()

        // FR-AC-7: a link that *started* this task is handled once, on first creation only.
        // `intent` is still that same launch intent on every later re-creation (rotation, theme
        // change, restore after process death) — see DeepLinkIntents.launchUriOrNull for why
        // those must not hand the link over again.
        val launchUri = DeepLinkIntents.launchUriOrNull(intent, savedInstanceState)

        // That string is all this app takes from a launch Intent. The Intent itself came from
        // whoever started this exported Activity, so it is replaced — before the ViewModel or
        // any UI exists — with one that says nothing: see DeepLinkIntents.bareIntent for what
        // the Navigation library would otherwise do with a crafted extra after every unlock.
        // On every creation, not just the first; and onNewIntent never calls setIntent, so a
        // later Intent can't put anything back.
        intent = DeepLinkIntents.bareIntent(componentName)

        launchUri?.let(viewModel::handleDeepLinkUri)

        setContent {
            FerrumApp(viewModel = viewModel)
        }
    }

    // FR-AC-7: the manifest's `otpauth://` intent-filter plus `launchMode="singleTask"` means a
    // link opened while this Activity is already running arrives here, not via a fresh onCreate.
    // Either way the Activity only ever *hands the raw string over* ([DeepLinkIntents] does the
    // Intent reading, unit-tested on its own): it never inspects, parses, or validates the URI
    // (I3), and it never navigates. [AppViewModel] holds the link until the vault is open, and
    // `FerrumApp` takes it from there exactly once — so a link can't put Confirm entry on top of
    // the Lock screen (I8), however the app was started.
    //
    // Deliberately no `setIntent(intent)` here: `getIntent()` stays the bare Intent onCreate
    // installed, so nothing that reads it later can be steered by what another app sends.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        DeepLinkIntents.otpauthUriOrNull(intent)?.let(viewModel::handleDeepLinkUri)
    }

    override fun onDestroy() {
        // Only close the vault/forget the session when the Activity is actually going away for
        // good (I2/I5: nothing secret should outlive that). A configuration change (e.g.
        // rotation) also calls onDestroy, but the AppViewModel instance — and the native
        // VaultHandle it holds — survives that by design (`by viewModels()`); closing it here
        // unconditionally would break every rotation (the next recomposition would find the
        // vault "closed" with no way to reopen it except a fresh BiometricPrompt, mid-session).
        // Re-lock on background/timeout is AppViewModel's ProcessLifecycleOwner observer, not
        // this guard. If the system later re-creates this Activity from saved state, it gets a
        // new AppViewModel over a closed vault — which is "locked" by derivation (LockState).
        if (!isChangingConfigurations) {
            viewModel.lockVault()
        }
        super.onDestroy()
    }
}
