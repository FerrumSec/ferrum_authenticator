package com.ferrum.authenticator.ui

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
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

/** Nav destinations for S3's screens — the subset of the PRD's nine screens this sprint builds. */
private object Routes {
    const val ONBOARDING_1 = "onboarding/1"
    const val ONBOARDING_2 = "onboarding/2"
    const val ONBOARDING_3 = "onboarding/3"
    const val UNLOCK = "unlock"
    const val CODE_LIST = "codeList"
    const val ADD_ACCOUNT = "addAccount"
    const val SCAN_QR = "scanQr"
    const val MANUAL_ENTRY = "manualEntry"
    const val CONFIRM_ENTRY = "confirmEntry"
}

@Composable
fun FerrumApp(viewModel: AppViewModel) {
    val activity = LocalContext.current as FragmentActivity
    val navController = rememberNavController()
    val scope = rememberCoroutineScope()

    FerrumTheme {
        Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
            NavHost(
                navController = navController,
                startDestination = if (viewModel.isOnboardingComplete()) Routes.UNLOCK else Routes.ONBOARDING_1,
            ) {
                composable(Routes.ONBOARDING_1) {
                    OnboardingStep1(onContinue = { navController.navigate(Routes.ONBOARDING_2) })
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
                composable(Routes.UNLOCK) {
                    UnlockScreen(
                        activity = activity,
                        viewModel = viewModel,
                        onUnlocked = { navController.navigateToCodeList() },
                    )
                }
                composable(Routes.CODE_LIST) {
                    CodeListScreen(
                        vaultRepository = viewModel.vaultRepository,
                        highlightedEntryId = viewModel.lastAddedEntryId,
                        onAddAccount = { navController.navigate(Routes.ADD_ACCOUNT) },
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
