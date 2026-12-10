package com.ferrumsec.authenticator.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.QrAnalyzer
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.parseOtpauth

/**
 * Add-by-QR (FR-AC-1): CameraX [ImageAnalysis] + [QrAnalyzer] (ZXing) decode frames entirely
 * on-device; the raw decoded string goes straight to `core/ffi`'s [parseOtpauth] — this file never
 * parses the `otpauth://` payload itself (I3). On success, hands the parsed [FfiEntryDraft] to
 * [onParsed] (the caller navigates to Confirm entry — FR-AC-5, nothing saved yet). On a parse
 * failure, shows [FfiErrorMessages]'s specific mapped message and stays on this screen with the
 * camera still running — nothing is saved (FR-AC-1's acceptance criterion).
 */
@Composable
fun ScanQrScreen(onBack: () -> Unit, onParsed: (FfiEntryDraft) -> Unit) {
    val context = LocalContext.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var requestedOnce by remember { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }
    // Guards against navigating to Confirm entry more than once: CameraX keeps streaming frames
    // (and may decode the same QR code again) for the brief moment before this screen is
    // actually replaced in the nav backstack.
    val navigatedAway = remember { AtomicBoolean(false) }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted -> hasCameraPermission = granted }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = FerrumColors.TextPrimary,
                    )
                }
                Text(text = "Add account", color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            }

            if (!hasCameraPermission) {
                // FR-AC-1 / android-platform-security: explain why the camera is needed *before*
                // the system permission dialog appears, the first time.
                Column(
                    modifier = Modifier.fillMaxSize().padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Text(
                        text = "Ferrum needs the camera to scan a QR code",
                        color = FerrumColors.TextPrimary,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "The camera only reads the QR code on screen. Frames never leave this device.",
                        color = FerrumColors.TextSecondary,
                        fontSize = 14.sp,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(
                        onClick = {
                            requestedOnce = true
                            permissionLauncher.launch(Manifest.permission.CAMERA)
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = FerrumColors.Accent,
                            contentColor = FerrumColors.AccentOnDark,
                        ),
                    ) {
                        Text(text = if (requestedOnce) "Allow in Settings" else "Allow camera access")
                    }
                }
            } else {
                Box(modifier = Modifier.fillMaxWidth().weight(1f), contentAlignment = Alignment.Center) {
                    // Design-fidelity pass: Quar's `s4_view` ("Viewfinder") group has its own dark
                    // card fill/border (`#0a0e13`/`#1f2833`) as the base layer behind the live
                    // camera preview — missing here before, so the preview briefly started on a
                    // plain background instead of this card while the camera was warming up.
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .clip(RoundedCornerShape(20.dp))
                            .background(FerrumColors.ViewfinderBackground)
                            .border(1.dp, FerrumColors.Border, RoundedCornerShape(20.dp)),
                    )
                    CameraPreviewWithAnalysis(
                        onDecoded = { raw ->
                            try {
                                val draft = parseOtpauth(raw)
                                errorText = null
                                if (navigatedAway.compareAndSet(false, true)) {
                                    onParsed(draft)
                                }
                            } catch (e: FfiParseException) {
                                errorText = FfiErrorMessages.forParseError(e)
                            }
                        },
                    )
                    Image(
                        painter = painterResource(R.drawable.ic_viewfinder_corners),
                        contentDescription = null,
                        modifier = Modifier.size(260.dp),
                    )
                }
                Column(
                    modifier = Modifier.fillMaxWidth().padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = errorText ?: "Point the camera at the QR code",
                        // Design-fidelity pass: Quar's `s4` idle caption samples as `#e9eef4`
                        // (TextPrimary), not secondary gray — was `FerrumColors.TextSecondary`.
                        color = if (errorText != null) FerrumColors.Warning else FerrumColors.TextPrimary,
                        fontSize = 14.sp,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    )
                }
            }
        }
    }
}

/**
 * `internal`, not `private`: reused as-is by [ImportGoogleAuthScreen] (S5), which needs the exact
 * same CameraX+ZXing pipeline for a different decode target (`otpauth-migration://` rather than
 * `otpauth://`) — duplicating this would mean two copies of the same camera-binding code to keep
 * in sync.
 */
@Composable
internal fun CameraPreviewWithAnalysis(onDecoded: (String) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
    val onDecodedState = rememberUpdatedState(onDecoded)

    DisposableEffect(Unit) {
        onDispose { analyzerExecutor.shutdown() }
    }

    AndroidView(
        modifier = Modifier.fillMaxSize(),
        factory = { ctx ->
            val previewView = PreviewView(ctx)
            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
            cameraProviderFuture.addListener(
                {
                    val cameraProvider = cameraProviderFuture.get()
                    val preview = Preview.Builder().build().also {
                        it.setSurfaceProvider(previewView.surfaceProvider)
                    }
                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                    analysis.setAnalyzer(
                        analyzerExecutor,
                        QrAnalyzer { raw -> onDecodedState.value(raw) },
                    )

                    cameraProvider.unbindAll()
                    cameraProvider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis,
                    )
                },
                ContextCompat.getMainExecutor(ctx),
            )
            previewView
        },
    )
}
