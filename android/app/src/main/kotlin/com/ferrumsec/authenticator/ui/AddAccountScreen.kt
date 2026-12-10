package com.ferrumsec.authenticator.ui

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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.ui.theme.FerrumColors

/**
 * Add account screen (`s4` in the PRD's screen set): choose how to add. Matches the reference
 * design's "4 Add account" frame's two rows ("Enter setup key" / manual, and the scan-QR entry
 * point above them, drawn here as a row rather than the big camera preview box since the preview
 * itself only appears once scanning actually starts — see [ScanQrScreen]).
 *
 * The reference frame's third row, "Import from another app," is deliberately omitted: building
 * the Import screen it leads to is explicitly out of S3's scope (see this task's final report).
 */
@Composable
fun AddAccountScreen(
    onBack: () -> Unit,
    onScanQr: () -> Unit,
    onManualEntry: () -> Unit,
) {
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
                    text = "Add account",
                    color = FerrumColors.TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp)) {
                AddAccountRow(
                    title = "Scan QR code",
                    subtitle = "Point the camera at the QR code",
                    onClick = onScanQr,
                )
                Spacer(modifier = Modifier.height(12.dp))
                AddAccountRow(
                    title = "Enter setup key",
                    subtitle = "Type the secret by hand",
                    onClick = onManualEntry,
                )
                Spacer(modifier = Modifier.height(20.dp))
                // Design file (`s4`'s footer text, below the Import row): a one-line privacy
                // reassurance tying directly to I1/I2 — worth keeping even though the Import row
                // itself stays out of scope (no Import screen exists yet).
                Text(
                    text = "The camera only reads QR codes.\nFrames never leave this device.",
                    color = FerrumColors.TextTertiary,
                    fontSize = 12.5.sp,
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@Composable
private fun AddAccountRow(title: String, subtitle: String, onClick: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(FerrumColors.Surface)
            .clickable(onClick = onClick)
            .padding(16.dp),
    ) {
        Text(text = title, color = FerrumColors.TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        Text(text = subtitle, color = FerrumColors.TextSecondary, fontSize = 13.sp)
    }
}
