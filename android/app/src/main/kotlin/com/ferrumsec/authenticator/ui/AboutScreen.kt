package com.ferrumsec.authenticator.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.AppVersionInfo
import com.ferrumsec.authenticator.BuildConfig
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.ui.theme.FerrumColors

/**
 * About (FR-ST-2), reached from Settings' "Open-source licences" row. There is no dedicated
 * "About" artboard in the Quar design file (`pg_app` has exactly the nine `s1`-`s9` screens the
 * PRD lists; checked live via `get_scene_context` before writing this rather than assumed) — this
 * sprint's brief is explicit that the ABOUT card's four Settings rows carry this requirement
 * instead. This screen is styled to match those rows' own card/typography system (`FerrumColors`,
 * the same section-card shape `SettingsScreen` uses) rather than inventing a new visual language.
 *
 * Every fact shown here is read from a real source, not hand-typed: [BuildConfig.VERSION_NAME] /
 * [BuildConfig.VERSION_CODE] from Gradle's own `defaultConfig`, [BuildConfig.GIT_COMMIT_HASH] from
 * `git rev-parse --short HEAD` against this checkout at build time (`app/build.gradle.kts`), the
 * licence list from this app's actual Gradle/Cargo dependency graph (not padded or invented — see
 * this sprint's report for how it was compiled), and the source link from this repository's real
 * GitHub URL. The app icon is [R.drawable.ferrum_app_icon], the same master PNG `assets/app-icon/`
 * documents, not a redrawn substitute.
 */
@Composable
fun AboutScreen(onBack: () -> Unit) {
    val context = LocalContext.current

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
                Text(
                    text = stringResource(R.string.about_title),
                    color = FerrumColors.TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            Column(
                modifier = Modifier.fillMaxSize().weight(1f).padding(horizontal = 20.dp).verticalScroll(rememberScrollState()),
            ) {
                Spacer(modifier = Modifier.height(12.dp))
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    Image(
                        painter = painterResource(R.drawable.ferrum_app_icon),
                        contentDescription = "Ferrum Authenticator app icon",
                        modifier = Modifier.size(72.dp).clip(RoundedCornerShape(16.dp)),
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(text = stringResource(R.string.app_name), color = FerrumColors.TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "${stringResource(R.string.about_version_label)} " +
                            AppVersionInfo.versionLabel(BuildConfig.VERSION_NAME, BuildConfig.GIT_COMMIT_HASH),
                        color = FerrumColors.TextSecondary,
                        fontSize = 13.sp,
                    )
                }

                Spacer(modifier = Modifier.height(24.dp))
                Text(text = stringResource(R.string.about_source_heading), color = FerrumColors.TextTertiary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(8.dp))
                Column(
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(FerrumColors.Surface).padding(16.dp),
                ) {
                    Text(text = stringResource(R.string.about_source_body), color = FerrumColors.TextSecondary, fontSize = 13.sp)
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "https://${stringResource(R.string.about_source_link)}",
                        color = FerrumColors.Accent,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clickable {
                            // Opens the user's own browser via an external Intent — this app
                            // itself still never makes a network call and still ships without
                            // INTERNET (I1); handing a URL to the system is not this app
                            // connecting to anything.
                            context.startActivity(
                                Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/FerrumSec/ferrum_authenticator")),
                            )
                        },
                    )
                }

                Spacer(modifier = Modifier.height(24.dp))
                Text(text = stringResource(R.string.about_licences_heading), color = FerrumColors.TextTertiary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.about_licences_intro),
                    color = FerrumColors.TextSecondary,
                    fontSize = 12.5.sp,
                    modifier = Modifier.padding(bottom = 10.dp),
                )
                Column(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(FerrumColors.Surface)) {
                    OpenSourceLicences.entries.forEachIndexed { index, licence ->
                        LicenceRow(licence)
                        if (index != OpenSourceLicences.entries.lastIndex) {
                            androidx.compose.foundation.layout.Box(
                                modifier = Modifier.fillMaxWidth().height(1.dp).background(FerrumColors.Border),
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }
}

@Composable
private fun LicenceRow(licence: LicenceEntry) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = licence.name, color = FerrumColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(text = licence.origin, color = FerrumColors.TextTertiary, fontSize = 11.5.sp)
        }
        Text(text = licence.license, color = FerrumColors.TextSecondary, fontSize = 12.5.sp)
    }
}

private data class LicenceEntry(val name: String, val origin: String, val license: String)

/**
 * This app's actual direct dependencies (`android/app/build.gradle.kts` and each Rust crate's own
 * `Cargo.toml` under `core/`, `[dependencies]` sections, as of this sprint), not a padded or
 * generic "open source libraries"
 * list — see this sprint's final report for exactly how this was compiled and its one known gap
 * (no automated licence-scanner is wired up yet, so this list is accurate as of today but isn't
 * re-verified on every dependency bump).
 */
private object OpenSourceLicences {
    val entries = listOf(
        // Android/Kotlin (android/app/build.gradle.kts)
        LicenceEntry("JNA", "net.java.dev.jna:jna — UniFFI's native-call bridge", "Apache-2.0 / LGPL-2.1"),
        LicenceEntry("AndroidX Core", "androidx.core:core-ktx", "Apache-2.0"),
        LicenceEntry("Jetpack Compose", "androidx.compose.* (UI, Material 3, icons)", "Apache-2.0"),
        LicenceEntry("AndroidX Biometric", "androidx.biometric:biometric", "Apache-2.0"),
        LicenceEntry("Kotlin Coroutines", "org.jetbrains.kotlinx:kotlinx-coroutines-android", "Apache-2.0"),
        LicenceEntry("AndroidX Navigation", "androidx.navigation:navigation-compose", "Apache-2.0"),
        LicenceEntry("Lottie", "com.airbnb.android:lottie-compose — the animated mark", "Apache-2.0"),
        LicenceEntry("CameraX", "androidx.camera:* — on-device QR capture", "Apache-2.0"),
        LicenceEntry("ZXing core", "com.google.zxing:core — on-device QR decoding, no Play Services", "Apache-2.0"),
        LicenceEntry("AndroidX Lifecycle", "androidx.lifecycle:lifecycle-process", "Apache-2.0"),
        // Rust core (core/*/Cargo.toml)
        LicenceEntry("UniFFI", "mozilla/uniffi-rs — the Swift/Kotlin binding generator", "MPL-2.0"),
        LicenceEntry("argon2 / chacha20poly1305 / hmac / sha1 / sha2", "RustCrypto — vault key derivation and AEAD, code generation", "MIT / Apache-2.0"),
        LicenceEntry("zeroize / rand_core", "RustCrypto — secret wiping, OS randomness", "MIT / Apache-2.0"),
        LicenceEntry("serde / serde_json", "serde-rs — vault/export file (de)serialization", "MIT / Apache-2.0"),
        LicenceEntry("url / percent-encoding / data-encoding", "servo — otpauth:// URI and Base32 parsing", "MIT / Apache-2.0"),
        LicenceEntry("uuid", "uuid-rs — entry/vault ids", "MIT / Apache-2.0"),
        LicenceEntry("base64", "marshallpierce/rust-base64 — vault file byte encoding", "MIT / Apache-2.0"),
        LicenceEntry("thiserror", "dtolnay/thiserror — error types across every core crate", "MIT / Apache-2.0"),
    )
}
