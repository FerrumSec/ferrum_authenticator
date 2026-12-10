package com.ferrum.authenticator.ui

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.fragment.app.FragmentActivity
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.ferrum.authenticator.AppViewModel
import com.ferrum.authenticator.ui.theme.FerrumColors
import com.ferrum.authenticator.ui.theme.FerrumTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiVaultException

/** Nav destinations — the subset of the PRD's nine screens built so far (S3's five plus S4's Lock/Settings). */
private object Routes {
    const val ONBOARDING_1 = "onboarding/1"
    const val ONBOARDING_2 = "onboarding/2"
    const val ONBOARDING_3 = "onboarding/3"
    const val LOCK = "lock"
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
}

@Composable
fun FerrumApp(viewModel: AppViewModel) {
    val activity = LocalContext.current as FragmentActivity
    val navController = rememberNavController()
    val scope = rememberCoroutineScope()

    // FR-LK-2/FR-LK-3/I8: whenever AppViewModel's whole-app auto-lock (ProcessLifecycleOwner-
    // driven) or a manual lock flips isLocked true, jump back to the Lock screen immediately,
    // regardless of which screen was on top — "locked means nothing visible" (I8) has to apply
    // from every screen, not just ones that happen to check for it themselves.
    LaunchedEffect(viewModel.isLocked) {
        if (viewModel.isLocked && viewModel.isOnboardingComplete()) {
            navController.navigate(Routes.LOCK) { popUpTo(0) { inclusive = true } }
        }
    }

    FerrumTheme(appearanceMode = viewModel.settingsRepository.appearanceMode) {
        Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
            NavHost(
                navController = navController,
                startDestination = if (viewModel.isOnboardingComplete()) Routes.LOCK else Routes.ONBOARDING_1,
            ) {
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
                            navController.navigateToCodeList()
                        },
                    )
                }
                composable(Routes.LOCK) {
                    LockScreen(
                        activity = activity,
                        viewModel = viewModel,
                        onUnlocked = { navController.navigateToCodeList() },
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
                    )
                }
                composable(Routes.SETTINGS) {
                    SettingsScreen(
                        viewModel = viewModel,
                        onExport = { navController.navigate(Routes.EXPORT) },
                        onImport = { navController.navigate(Routes.IMPORT) },
                        onDone = { navController.popBackStack() },
                    )
                }
                composable(Routes.EXPORT) {
                    ExportScreen(
                        activity = activity,
                        vaultRepository = viewModel.vaultRepository,
                        settingsRepository = viewModel.settingsRepository,
                        onBack = { navController.popBackStack() },
                        onExported = { navController.popBackStack() },
                    )
                }
                composable(Routes.IMPORT) {
                    ImportScreen(
                        vaultRepository = viewModel.vaultRepository,
                        lastImportOutcome = viewModel.lastImportOutcome,
                        onBack = { navController.popBackStack() },
                        onGoogleAuth = { navController.navigate(Routes.IMPORT_GOOGLE_AUTH) },
                        onPlainList = { navController.navigate(Routes.IMPORT_PLAIN_LIST) },
                        onImported = { outcome -> viewModel.recordImportOutcome(outcome) },
                    )
                }
                composable(Routes.IMPORT_GOOGLE_AUTH) {
                    ImportGoogleAuthScreen(
                        vaultRepository = viewModel.vaultRepository,
                        onBack = { navController.popBackStack() },
                        onDone = { outcome ->
                            viewModel.recordImportOutcome(outcome)
                            navController.popBackStack()
                        },
                    )
                }
                composable(Routes.IMPORT_PLAIN_LIST) {
                    ImportPlainListScreen(
                        vaultRepository = viewModel.vaultRepository,
                        onBack = { navController.popBackStack() },
                        onDone = { outcome ->
                            viewModel.recordImportOutcome(outcome)
                            navController.popBackStack()
                        },
                    )
                }
                composable(Routes.ADD_ACCOUNT) {
                    AddAccountScreen(
                        onBack = { navController.popBackStack() },
                        onScanQr = { navController.navigate(Routes.SCAN_QR) },
                        onManualEntry = { navController.navigate(Routes.MANUAL_ENTRY) },
                    )
                }
                composable(Routes.SCAN_QR) {
                    ScanQrScreen(
                        onBack = { navController.popBackStack() },
                        onParsed = { draft ->
                            viewModel.setPendingDraftFrom(draft)
                            navController.navigate(Routes.CONFIRM_ENTRY)
                        },
                    )
                }
                composable(Routes.MANUAL_ENTRY) {
                    ManualEntryScreen(
                        onBack = { navController.popBackStack() },
                        onValidated = { draft ->
                            viewModel.setPendingDraftFrom(draft)
                            navController.navigate(Routes.CONFIRM_ENTRY)
                        },
                    )
                }
                composable(Routes.CONFIRM_ENTRY) {
                    val draft = viewModel.pendingDraft
                    if (draft == null) {
                        // Nothing pending (e.g. process death mid-flow) — nothing to confirm, so
                        // there is nothing safe to show here; bounce back to the code list rather
                        // than crash or fabricate a draft.
                        navController.navigateToCodeList()
                    } else {
                        ConfirmEntryScreen(
                            draft = draft,
                            onCancel = {
                                viewModel.clearPendingDraft()
                                navController.popBackStack(Routes.CODE_LIST, inclusive = false)
                            },
                            onSave = {
                                scope.launch {
                                    try {
                                        val saved = withContext(Dispatchers.IO) {
                                            viewModel.vaultRepository.requireHandle().addEntry(draft)
                                        }
                                        viewModel.markAdded(saved.id)
                                        navController.popBackStack(Routes.CODE_LIST, inclusive = false)
                                    } catch (e: FfiVaultException) {
                                        // S3 has no dedicated error-toast component yet; surfacing
                                        // nothing silently wrong here would violate FR-AC-5's
                                        // "nothing is written until confirmed" only in the success
                                        // direction, so at minimum this must not pretend to have
                                        // saved. Left as a no-op retry point: the user stays on
                                        // Confirm entry and can tap Save again.
                                    }
                                }
                            },
                        )
                    }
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
