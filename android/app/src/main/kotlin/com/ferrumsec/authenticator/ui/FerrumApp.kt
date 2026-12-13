package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.fragment.app.FragmentActivity
import androidx.navigation.NavController
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.ferrumsec.authenticator.AppViewModel
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.LockState
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Nav destinations of the *unlocked* app (plus onboarding). The Lock screen is deliberately not
 * one of them: it is not somewhere the app navigates to, it is what [FerrumApp] shows instead of
 * this whole graph while [AppViewModel.isLocked].
 */
internal object Routes {
    const val ONBOARDING_1 = "onboarding/1"
    const val ONBOARDING_2 = "onboarding/2"
    const val ONBOARDING_3 = "onboarding/3"
    const val CODE_LIST = "codeList"
    const val ADD_ACCOUNT = "addAccount"
    const val SCAN_QR = "scanQr"
    const val MANUAL_ENTRY = "manualEntry"
    const val CONFIRM_ENTRY = "confirmEntry"
    const val SETTINGS = "settings"
    const val EXPORT = "export"
    const val IMPORT = "import"
    const val IMPORT_GOOGLE_AUTH = "import/googleAuth"
    const val IMPORT_PLAIN_LIST = "import/plainList"
    const val IMPORT_OTHER_APPS = "import/otherApps"
    const val PLAINTEXT_EXPORT = "export/plaintext"
    const val ENTRY_DETAIL = "entryDetail/{entryId}"
    const val ABOUT = "about"
    const val OFFLINE_EXPLANATION = "offlineExplanation"
    const val CLOCK_DRIFT_HELP = "clockDriftHelp"

    fun entryDetail(entryId: String) = "entryDetail/$entryId"
}

/**
 * The root of the UI, and the app's lock gate (I8, FR-LK-1).
 *
 * Exactly one of two things is composed here: the Lock screen while [AppViewModel.isLocked], or
 * the unlocked app ([UnlockedApp], inside its own [UnlockedSessionHost]) otherwise. The choice is
 * a plain `if` on derived state, not a navigation event, which is what makes it hold in every
 * case navigation used to miss:
 *
 * - **From the first frame.** `isLocked` is true for any `AppViewModel` whose vault isn't open,
 *   including the brand-new one the system pairs with a *restored* back stack after it has killed
 *   the process. There is no "start destination" to be skipped and no effect that has to run
 *   first.
 * - **Nothing underneath.** While locked, the navigation host is not in the composition at all:
 *   no screen of the previous session is kept alive below the Lock screen, and none is drawn
 *   fading out over it (the navigation host's default 700 ms cross-fade used to show the old
 *   destination — a half-typed secret on Manual entry included — on top of the lock).
 * - **Nothing to come back to.** Each pass through the Lock screen starts a new [UiSession];
 *   the unlocked app is then built from scratch at the code list, and saved state from an earlier
 *   session or process is discarded rather than restored (see [SessionSavedState]).
 */
@Composable
fun FerrumApp(viewModel: AppViewModel) {
    val activity = LocalContext.current as FragmentActivity

    FerrumTheme(appearanceMode = viewModel.settingsRepository.appearanceMode) {
        // The window is edge-to-edge (see MainActivity): this Surface paints the app's
        // background all the way under the status bar, the navigation bar and any display
        // cutout, and the Box keeps every screen — the Lock screen included — out from under
        // them, and above the keyboard when it is showing. One place, so no screen can forget.
        Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
            Box(modifier = Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                if (viewModel.isLocked) {
                    LockScreen(activity = activity, viewModel = viewModel)
                } else {
                    UnlockedSessionHost(session = viewModel.uiSession) {
                        UnlockedApp(activity = activity, viewModel = viewModel)
                    }
                }
            }

            // FR-AC-7: a deep link that didn't parse (wrong scheme, malformed, unsupported type,
            // etc.) shows the same specific, fixed-string message a failed scan would
            // ([FfiErrorMessages.forParseError], never the raw link text — I2) rather than
            // silently doing nothing or crashing. Floats over whichever screen is currently shown
            // (there's no scan-screen context to render it inline into, unlike ScanQrScreen's own
            // in-line error text).
            val deepLinkError = viewModel.deepLinkError
            if (deepLinkError != null) {
                AlertDialog(
                    onDismissRequest = { viewModel.dismissDeepLinkError() },
                    containerColor = FerrumColors.Surface,
                    title = { Text(text = "Couldn't add this account", color = FerrumColors.TextPrimary) },
                    text = { Text(text = deepLinkError, color = FerrumColors.TextSecondary) },
                    confirmButton = {
                        TextButton(onClick = { viewModel.dismissDeepLinkError() }) {
                            Text(text = "OK", color = FerrumColors.Accent, fontWeight = FontWeight.SemiBold)
                        }
                    },
                )
            }
        }
    }
}

/**
 * Everything behind the lock gate: onboarding, then the code list and the screens reached from
 * it. Only ever composed while [AppViewModel.isLocked] is false, inside one [UnlockedSessionHost]
 * — so its [rememberNavController] is a new controller for every session.
 */
@Composable
private fun UnlockedApp(activity: FragmentActivity, viewModel: AppViewModel) {
    val navController = rememberNavController()
    val scope = rememberCoroutineScope()

    // Decided once per session, not re-read on every recomposition: the session that runs
    // onboarding goes on to show the code list, and changing a live NavHost's start destination
    // makes it throw away its back stack and start over. Which screen that is — all of
    // onboarding on a first run, its last step if it was left after the app lock was set up,
    // the code list otherwise — is [LockState.entryScreen]'s rule.
    val startDestination = remember {
        when (viewModel.entryScreen) {
            LockState.EntryScreen.ONBOARDING -> Routes.ONBOARDING_1
            LockState.EntryScreen.ONBOARDING_BACKUP_STEP -> Routes.ONBOARDING_3
            LockState.EntryScreen.CODE_LIST -> Routes.CODE_LIST
        }
    }

    // FR-AC-7: a link opened from another app is *held* by AppViewModel and handed over here —
    // once ([AppViewModel.takePendingDeepLink] forgets it as it returns it), and only when
    // [AppViewModel.canOpenDeepLink], i.e. onboarding is done and the vault is open. This effect
    // cannot run over the Lock screen at all: it lives in the unlocked app, which isn't composed
    // then. `parseOtpauth` here is the exact same `core/ffi` call [ScanQrScreen] uses on a scanned
    // string — this is "the same confirmation screen a scan uses," not a parallel path (I3: this
    // effect never inspects the URI itself beyond handing it to that one call). And as with a
    // scan, nothing is added unless the user then taps Save on Confirm entry (FR-AC-5).
    //
    // While an import is asking which accounts to keep, and while the result of answering is
    // on its screen, the link waits too (`canOpenDeepLink`):
    // it opens once that has been confirmed or backed out of.
    LaunchedEffect(viewModel.pendingDeepLinkUri, viewModel.canOpenDeepLink) {
        if (viewModel.openPendingDeepLink()) {
            navController.navigate(Routes.CONFIRM_ENTRY)
        }
    }

    // Seed-bearing state that belongs to one screen goes when that screen stops being the one
    // on top — by Save, Cancel, the system's back, anything: see [ScreenScopedSecrets]. The
    // listener is called synchronously as the destination changes (and once on registration,
    // with the current one), so it never acts on a stale screen.
    DisposableEffect(navController, viewModel) {
        val listener = NavController.OnDestinationChangedListener { _, destination, _ ->
            ScreenScopedSecrets.onDestinationShown(destination.route, viewModel)
        }
        navController.addOnDestinationChangedListener(listener)
        onDispose { navController.removeOnDestinationChangedListener(listener) }
    }

    // Exits: a screen's "go back" is `navController.leave(backStackEntry)`, never a bare
    // `popBackStack()` — see NavExits.kt. A bare pop removes whatever is on top *now*, so a
    // screen that asks twice (Entry detail after a delete did; a double-tapped back arrow does)
    // also closes the screen underneath it, down to an empty host.
    NavHost(navController = navController, startDestination = startDestination) {
        composable(Routes.ONBOARDING_1) {
            OnboardingStep1(
                onContinue = { navController.navigate(Routes.ONBOARDING_2) },
                // Design file (`s1_chip`'s sibling link, "Import from another app"):
                // rendered for visual parity, deliberately inert — the Import screen it
                // would lead to is a later sprint's scope, same treatment as the
                // Settings screen's Export/Import rows this sprint.
                onImportFromAnotherApp = {},
            )
        }
        composable(Routes.ONBOARDING_2) {
            OnboardingStep2(
                activity = activity,
                viewModel = viewModel,
                onUnlocked = { navController.navigate(Routes.ONBOARDING_3) },
            )
        }
        composable(Routes.ONBOARDING_3) {
            OnboardingStep3(
                onContinue = {
                    viewModel.setOnboardingComplete()
                    // The vault is open here: step 2 opened it, and had the app been
                    // backgrounded since, the Lock screen would have replaced this graph and
                    // the unlock after it would have resumed onboarding on this very step
                    // (LockState.entryScreen). The check stays as a guard, not a branch.
                    if (!viewModel.isLocked) {
                        navController.navigateToCodeList()
                    }
                },
            )
        }
        composable(Routes.CODE_LIST) {
            CodeListScreen(
                vaultRepository = viewModel.vaultRepository,
                settingsRepository = viewModel.settingsRepository,
                highlightedEntryId = viewModel.lastAddedEntryId,
                onAddAccount = { navController.navigate(Routes.ADD_ACCOUNT) },
                onSettings = { navController.navigate(Routes.SETTINGS) },
                onExport = { navController.navigate(Routes.EXPORT) },
                onOpenEntryDetail = { entryId -> navController.navigate(Routes.entryDetail(entryId)) },
            )
        }
        composable(
            Routes.ENTRY_DETAIL,
            arguments = listOf(androidx.navigation.navArgument("entryId") { type = androidx.navigation.NavType.StringType }),
        ) { backStackEntry ->
            val entryId = backStackEntry.arguments?.getString("entryId") ?: ""
            EntryDetailScreen(
                activity = activity,
                vaultRepository = viewModel.vaultRepository,
                settingsRepository = viewModel.settingsRepository,
                entryId = entryId,
                onBack = { navController.leave(backStackEntry) },
            )
        }
        composable(Routes.SETTINGS) { backStackEntry ->
            SettingsScreen(
                viewModel = viewModel,
                onExport = { navController.navigate(Routes.EXPORT) },
                onImport = { navController.navigate(Routes.IMPORT) },
                onDone = { navController.leave(backStackEntry) },
                onAbout = { navController.navigate(Routes.ABOUT) },
                onOfflineExplanation = { navController.navigate(Routes.OFFLINE_EXPLANATION) },
                onClockDriftHelp = { navController.navigate(Routes.CLOCK_DRIFT_HELP) },
            )
        }
        composable(Routes.ABOUT) { backStackEntry ->
            AboutScreen(onBack = { navController.leave(backStackEntry) })
        }
        composable(Routes.OFFLINE_EXPLANATION) { backStackEntry ->
            OfflineExplanationScreen(onBack = { navController.leave(backStackEntry) })
        }
        composable(Routes.CLOCK_DRIFT_HELP) { backStackEntry ->
            ClockDriftHelpScreen(onBack = { navController.leave(backStackEntry) })
        }
        composable(Routes.EXPORT) { backStackEntry ->
            ExportScreen(
                activity = activity,
                vaultRepository = viewModel.vaultRepository,
                settingsRepository = viewModel.settingsRepository,
                ownPickerAutoLock = viewModel.ownPickerAutoLock,
                onBack = { navController.leave(backStackEntry) },
                onExported = { navController.leave(backStackEntry) },
                onPlaintextExport = { navController.navigate(Routes.PLAINTEXT_EXPORT) },
            )
        }
        composable(Routes.PLAINTEXT_EXPORT) { backStackEntry ->
            PlaintextExportScreen(
                activity = activity,
                vaultRepository = viewModel.vaultRepository,
                ownPickerAutoLock = viewModel.ownPickerAutoLock,
                onBack = { navController.leave(backStackEntry) },
                onExported = { navController.leave(backStackEntry) },
            )
        }
        composable(Routes.IMPORT) { backStackEntry ->
            ImportScreen(
                ownPickerAutoLock = viewModel.ownPickerAutoLock,
                importChoices = viewModel.importChoices,
                lastImportOutcome = viewModel.lastImportOutcome,
                onBack = { navController.leave(backStackEntry) },
                onGoogleAuth = { navController.navigate(Routes.IMPORT_GOOGLE_AUTH) },
                onPlainList = { navController.navigate(Routes.IMPORT_PLAIN_LIST) },
                onOtherApps = { navController.navigate(Routes.IMPORT_OTHER_APPS) },
                onImported = { outcome -> viewModel.recordImportOutcome(outcome) },
            )
        }
        composable(Routes.IMPORT_GOOGLE_AUTH) { backStackEntry ->
            ImportGoogleAuthScreen(
                importChoices = viewModel.importChoices,
                onBack = { navController.leave(backStackEntry) },
                onDone = { outcome ->
                    viewModel.recordImportOutcome(outcome)
                    navController.leave(backStackEntry)
                },
            )
        }
        composable(Routes.IMPORT_PLAIN_LIST) { backStackEntry ->
            ImportPlainListScreen(
                importChoices = viewModel.importChoices,
                onBack = { navController.leave(backStackEntry) },
                onDone = { outcome ->
                    viewModel.recordImportOutcome(outcome)
                    navController.leave(backStackEntry)
                },
            )
        }
        composable(Routes.IMPORT_OTHER_APPS) { backStackEntry ->
            ImportOtherAppsScreen(
                ownPickerAutoLock = viewModel.ownPickerAutoLock,
                importChoices = viewModel.importChoices,
                onBack = { navController.leave(backStackEntry) },
                onDone = { outcome ->
                    viewModel.recordImportOutcome(outcome)
                    navController.leave(backStackEntry)
                },
            )
        }
        composable(Routes.ADD_ACCOUNT) { backStackEntry ->
            AddAccountScreen(
                onBack = { navController.leave(backStackEntry) },
                onScanQr = { navController.navigate(Routes.SCAN_QR) },
                onManualEntry = { navController.navigate(Routes.MANUAL_ENTRY) },
                onImport = { navController.navigate(Routes.IMPORT) },
            )
        }
        composable(Routes.SCAN_QR) { backStackEntry ->
            ScanQrScreen(
                onBack = { navController.leave(backStackEntry) },
                onParsed = { draft ->
                    viewModel.setPendingDraftFrom(draft)
                    navController.navigate(Routes.CONFIRM_ENTRY)
                },
            )
        }
        composable(Routes.MANUAL_ENTRY) { backStackEntry ->
            ManualEntryScreen(
                onBack = { navController.leave(backStackEntry) },
                onValidated = { draft ->
                    viewModel.setPendingDraftFrom(draft)
                    navController.navigate(Routes.CONFIRM_ENTRY)
                },
            )
        }
        composable(Routes.CONFIRM_ENTRY) { backStackEntry ->
            // Read once for this visit, not on every recomposition: the draft is dropped from
            // the ViewModel the moment this screen stops being the one on top, while this
            // composable is still on its way out — and it must go on showing what it showed,
            // not mistake "being left" for "nothing to confirm" and navigate somewhere.
            val draft = remember(backStackEntry) { viewModel.pendingDraft }
            if (draft == null) {
                // Nothing pending (e.g. process death mid-flow) — nothing to confirm, so
                // there is nothing safe to show here; bounce back to the code list rather
                // than crash or fabricate a draft.
                navController.navigateToCodeList()
            } else {
                // FR-AC-6: a match found by `VaultHandle.findDuplicate` — non-null while
                // the "Keep both or Cancel" prompt is up. `findDuplicate`'s own result
                // (`FfiEntry`, which deliberately carries no `secret` — I2) is exactly what
                // this screen needs to describe the existing match without ever comparing
                // secrets itself (I3: the matching logic lives only in `core`).
                var duplicateMatch by remember(draft) { mutableStateOf<FfiEntry?>(null) }
                // A save or a duplicate check that really failed (a full disk, say) says so
                // here. It used to say nothing — and the duplicate check, which had no catch,
                // took the app down. `null` also when the vault locked: then nothing is said.
                var saveError by remember(draft) { mutableStateOf<String?>(null) }

                fun saveDraft() {
                    scope.launch {
                        try {
                            val saved = viewModel.vaultRepository.inSession { handle ->
                                withContext(Dispatchers.IO) { handle.addEntry(draft.ffi) }
                            }
                            viewModel.markAdded(saved.id)
                            navController.popBackStack(Routes.CODE_LIST, inclusive = false)
                        } catch (e: FfiVaultException) {
                            // Not saved, or not known to be (FR-AC-5): the user stays on Confirm entry
                            // and can tap Save again. (If the core broke the call off it did
                            // not say what became of it, and the sentence promises nothing;
                            // what the core guarantees is that the vault in memory never holds
                            // a change the file does not, so nothing is listed that was not
                            // saved.)
                            saveError = FfiErrorMessages.forChangeError(e)
                        }
                    }
                }

                ConfirmEntryScreen(
                    draft = draft.ffi,
                    errorText = saveError,
                    onCancel = {
                        viewModel.clearPendingDraft()
                        navController.popBackStack(Routes.CODE_LIST, inclusive = false)
                    },
                    onSave = {
                        saveError = null
                        scope.launch {
                            try {
                                val duplicate = viewModel.vaultRepository.inSession { handle ->
                                    withContext(Dispatchers.IO) { handle.findDuplicate(draft.ffi) }
                                }
                                if (duplicate != null) {
                                    // Neither silently added nor silently blocked (FR-AC-6) —
                                    // the user decides via the dialog below.
                                    duplicateMatch = duplicate
                                } else {
                                    saveDraft()
                                }
                            } catch (e: FfiVaultException) {
                                saveError = FfiErrorMessages.forVaultError(e)
                            }
                        }
                    },
                )

                val duplicate = duplicateMatch
                if (duplicate != null) {
                    AlertDialog(
                        onDismissRequest = { duplicateMatch = null },
                        containerColor = FerrumColors.Surface,
                        // Design-fidelity pass: aligned with iOS's exact copy
                        // (`ConfirmEntryView.swift`'s duplicate-confirmation alert) —
                        // Android's detection was already wired (this dialog, calling
                        // `findDuplicate` below), just with its own independently-worded
                        // text; only the copy changed here.
                        title = { Text(text = "You may already have this account", color = FerrumColors.TextPrimary) },
                        text = {
                            // Scrolls: the name in it may be 255 characters, and a dialog cuts
                            // off what it cannot fit rather than scrolling it.
                            Text(
                                text = "An account that looks the same — " +
                                    "${duplicate.issuer ?: duplicate.account} — is already in your " +
                                    "vault. Add this one as well?",
                                color = FerrumColors.TextSecondary,
                                modifier = Modifier.verticalScroll(rememberScrollState()),
                            )
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                duplicateMatch = null
                                saveDraft()
                            }) {
                                Text(text = "Keep both", color = FerrumColors.Accent, fontWeight = FontWeight.SemiBold)
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = {
                                duplicateMatch = null
                                viewModel.clearPendingDraft()
                                navController.popBackStack(Routes.CODE_LIST, inclusive = false)
                            }) {
                                Text(text = "Cancel", color = FerrumColors.TextSecondary)
                            }
                        },
                    )
                }
            }
        }
    }
}

private fun NavHostController.navigateToCodeList() {
    navigate(Routes.CODE_LIST) {
        popUpTo(0) { inclusive = true }
    }
}
