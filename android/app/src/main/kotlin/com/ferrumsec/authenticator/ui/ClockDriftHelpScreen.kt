package com.ferrumsec.authenticator.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.background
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
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.ui.theme.FerrumColors

/**
 * FR-CD-5: "help text tells the user to turn on automatic date and time; the app never asks the
 * network for the time." No Quar artboard covers this either (checked live, same as
 * [OfflineExplanationScreen]) — reached from a new Settings row this sprint adds (the design
 * file's `s9` predates this requirement being built, so there's no existing row to repurpose; the
 * S5 backup-banner dismiss "×" set the precedent for adding a control the mockup doesn't draw
 * rather than skip a literal PRD requirement).
 *
 * I1: the fix this screen points at is entirely local to the device (Android's own date & time
 * settings) — this screen and the button on it never make or imply a network call of any kind,
 * including asking any time server what the "real" time is. [Settings.ACTION_DATE_SETTINGS] opens
 * Android's own system settings page; this app does not read or set the clock itself.
 */
@Composable
fun ClockDriftHelpScreen(onBack: () -> Unit) {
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
                    text = stringResource(R.string.clock_drift_title),
                    color = FerrumColors.TextPrimary,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            Column(
                modifier = Modifier.fillMaxSize().weight(1f).padding(horizontal = 20.dp).verticalScroll(rememberScrollState()),
            ) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(text = stringResource(R.string.clock_drift_body_1), color = FerrumColors.TextSecondary, fontSize = 14.sp)
                Spacer(modifier = Modifier.height(14.dp))
                Text(text = stringResource(R.string.clock_drift_body_2), color = FerrumColors.TextSecondary, fontSize = 14.sp)

                Spacer(modifier = Modifier.height(24.dp))
                Text(
                    text = stringResource(R.string.clock_drift_fix_heading),
                    color = FerrumColors.TextTertiary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(modifier = Modifier.height(8.dp))
                Column(
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(FerrumColors.Surface).padding(16.dp),
                ) {
                    Text(text = stringResource(R.string.clock_drift_fix_body), color = FerrumColors.TextSecondary, fontSize = 13.5.sp)
                }

                Spacer(modifier = Modifier.height(20.dp))
                Button(
                    onClick = { context.startActivity(Intent(Settings.ACTION_DATE_SETTINGS)) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Accent, contentColor = FerrumColors.AccentOnDark),
                ) {
                    Text(text = stringResource(R.string.clock_drift_open_settings_button), fontWeight = FontWeight.SemiBold)
                }
                Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }
}
