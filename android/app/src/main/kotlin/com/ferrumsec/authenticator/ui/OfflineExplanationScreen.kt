package com.ferrumsec.authenticator.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.BuildConfig
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.ui.theme.FerrumColors

/**
 * FR-ST-3: "a page that explains why the app is offline... describes the missing network
 * permission on Android and how to check it." No dedicated artboard exists for this in the Quar
 * design file (checked live, same as [AboutScreen]'s doc comment) — Settings' own "Why this app is
 * offline" row is where this requirement lives, so this screen is styled to match that card
 * system rather than inventing a new one.
 *
 * I1: every claim here is literally, mechanically true of *this* manifest and *this* build — no
 * app-side "check" is simulated or implied; both verification paths this screen names are things
 * Android itself reports, not something Ferrum Authenticator inspects about itself and asserts.
 * The "Open app permissions" button below opens Android's own per-app permissions screen via
 * [Settings.ACTION_APPLICATION_DETAILS_SETTINGS] — a system Settings deep link, not a network
 * call — so the user can read the real, current manifest state themselves rather than trust this
 * screen's word for it.
 */
@Composable
fun OfflineExplanationScreen(onBack: () -> Unit) {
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
                    text = stringResource(R.string.offline_title),
                    color = FerrumColors.TextPrimary,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            Column(
                modifier = Modifier.fillMaxSize().weight(1f).padding(horizontal = 20.dp).verticalScroll(rememberScrollState()),
            ) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(text = stringResource(R.string.offline_body_1), color = FerrumColors.TextSecondary, fontSize = 14.sp)
                Spacer(modifier = Modifier.height(14.dp))
                Text(text = stringResource(R.string.offline_body_2), color = FerrumColors.TextSecondary, fontSize = 14.sp)

                Spacer(modifier = Modifier.height(24.dp))
                Text(
                    text = stringResource(R.string.offline_how_to_check_heading),
                    color = FerrumColors.TextTertiary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(modifier = Modifier.height(8.dp))
                Column(
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(FerrumColors.Surface).padding(16.dp),
                ) {
                    Text(text = stringResource(R.string.offline_how_to_check_settings), color = FerrumColors.TextSecondary, fontSize = 13.5.sp)
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(text = stringResource(R.string.offline_how_to_check_adb), color = FerrumColors.TextSecondary, fontSize = 13.5.sp)
                }

                Spacer(modifier = Modifier.height(20.dp))
                Button(
                    onClick = {
                        context.startActivity(
                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                                .setData(Uri.parse("package:${BuildConfig.APPLICATION_ID}")),
                        )
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Accent, contentColor = FerrumColors.AccentOnDark),
                ) {
                    Text(text = stringResource(R.string.offline_open_settings_button), fontWeight = FontWeight.SemiBold)
                }
                Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }
}
