package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.ferrumsec.authenticator.AppViewModel
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.parseOtpauth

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
    const val IMPORT_OTHER_APPS = "import/otherApps"
    const val PLAINTEXT_EXPORT = "export/plaintext"
    const val ENTRY_DETAIL = "entryDetail/{entryId}"
    const val ABOUT = "about"
    const val OFFLINE_EXPLANATION = "offlineExplanation"
    const val CLOCK_DRIFT_HELP = "clockDriftHelp"

    fun entryDetail(entryId: String) = "entryDetail/$entryId"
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

    // FR-AC-7: a deep link only ever reaches Confirm entry once the vault is actually unlocked
    // (I8 — never navigate anything on top of the Lock screen before that), and only once per
    // link (`clearPendingDeepLink`/`reportDeepLinkError` both null `pendingDeepLinkUri` out).
    // `parseOtpauth` here is the exact same `core/ffi` call [ScanQrScreen] uses on a scanned
    // string — this is "the same confirmation screen a scan uses," not a parallel path (I3: this
    // effect never inspects the URI itself beyond handing it to that one call).
    LaunchedEffect(viewModel.pendingDeepLinkUri, viewModel.isLocked) {
        val uri = viewModel.pendingDeepLinkUri ?: return@LaunchedEffect
        if (viewModel.isLocked) return@LaunchedEffect
        try {
            val draft = parseOtpauth(uri)
            viewModel.setPendingDraftFrom(draft)
            viewModel.clearPendingDeepLink()
            navController.navigate(Routes.CONFIRM_ENTRY)
        } catch (e: FfiParseException) {
            viewModel.reportDeepLinkError(FfiErrorMessages.forParseError(e))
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
                        onBack = { navController.popBackStack() },
                    )
                }
                composable(Routes.SETTINGS) {
                    SettingsScreen(
                        viewModel = viewModel,
                        onExport = { navController.navigate(Routes.EXPORT) },
                        onImport = { navController.navigate(Routes.IMPORT) },
                        onDone = { navController.popBackStack() },
                        onAbout = { navController.navigate(Routes.ABOUT) },
                        onOfflineExplanation = { navController.navigate(Routes.OFFLINE_EXPLANATION) },
                        onClockDriftHelp = { navController.navigate(Routes.CLOCK_DRIFT_HELP) },
                    )
                }
                composable(Routes.ABOUT) {
                    AboutScreen(onBack = { navController.popBackStack() })
                }
                composable(Routes.OFFLINE_EXPLANATION) {
                    OfflineExplanationScreen(onBack = { navController.popBackStack() })
                }
                composable(Routes.CLOCK_DRIFT_HELP) {
                    ClockDriftHelpScreen(onBack = { navController.popBackStack() })
                }
                composable(Routes.EXPORT) {
                    ExportScreen(
                        activity = activity,
                        vaultRepository = viewModel.vaultRepository,
                        settingsRepository = viewModel.settingsRepository,
                        onBack = { navController.popBackStack() },
                        onExported = { navController.popBackStack() },
                        onPlaintextExport = { navController.navigate(Routes.PLAINTEXT_EXPORT) },
                    )
                }
                composable(Routes.PLAINTEXT_EXPORT) {
                    PlaintextExportScreen(
                        activity = activity,
                        vaultRepository = viewModel.vaultRepository,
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
                        onOtherApps = { navController.navigate(Routes.IMPORT_OTHER_APPS) },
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
                composable(Routes.IMPORT_OTHER_APPS) {
                    ImportOtherAppsScreen(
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
                        onImport = { navController.navigate(Routes.IMPORT) },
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
                        // FR-AC-6: a match found by `VaultHandle.findDuplicate` — non-null while
                        // the "Keep both or Cancel" prompt is up. `findDuplicate`'s own result
                        // (`FfiEntry`, which deliberately carries no `secret` — I2) is exactly what
                        // this screen needs to describe the existing match without ever comparing
                        // secrets itself (I3: the matching logic lives only in `core`).
                        var duplicateMatch by remember(draft) { mutableStateOf<FfiEntry?>(null) }

                        fun saveDraft() {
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
                        }

                        ConfirmEntryScreen(
                            draft = draft,
                            onCancel = {
                                viewModel.clearPendingDraft()
                                navController.popBackStack(Routes.CODE_LIST, inclusive = false)
                            },
                            onSave = {
                                scope.launch {
                                    val duplicate = withContext(Dispatchers.IO) {
                                        viewModel.vaultRepository.requireHandle().findDuplicate(draft)
                                    }
                                    if (duplicate != null) {
                                        // Neither silently added nor silently blocked (FR-AC-6) —
                                        // the user decides via the dialog below.
                                        duplicateMatch = duplicate
                                    } else {
                                        saveDraft()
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
                                    Text(
                                        text = "An account that looks the same — " +
                                            "${duplicate.issuer ?: duplicate.account} — is already in your " +
                                            "vault. Add this one as well?",
                                        color = FerrumColors.TextSecondary,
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
                            Text(text = "OK", color = FerrumColors.Accent, fontWeight = androidx.compose.ui.text.font.FontWeight.SemiBold)
                        }
                    },
                )
            }
        }
    }
}

private fun NavHostController.navigateToCodeList() {
    navigate(Routes.CODE_LIST) {
        popUpTo(0) { inclusive = true }
    }
}
