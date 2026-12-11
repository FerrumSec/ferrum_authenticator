package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Edit
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint

/**
 * Add account screen (`s4` in the PRD's screen set): choose how to add. Matches the reference
 * design's "4 Add account" frame's rows ("Enter setup key" / manual, and the scan-QR entry point
 * above them, drawn here as a row rather than the big camera preview box since the preview itself
 * only appears once scanning actually starts — see [ScanQrScreen]).
 *
 * Design-fidelity pass: the reference frame's third row, "Import from another app" (`s4_import`),
 * was deliberately left out since S3 (the Import screen it leads to was out of scope then) — added
 * back now that `ImportScreen` exists, matching the now-fixed iOS copy
 * ("Import from another app" / "Google, Aegis, 2FAS, Ente, Proton") and Quar's own `s4_dl_icon`
 * download glyph (already exported as `R.drawable.ic_download`, same asset `ImportScreen` uses).
 */
@Composable
fun AddAccountScreen(
    onBack: () -> Unit,
    onScanQr: () -> Unit,
    onManualEntry: () -> Unit,
    onImport: () -> Unit,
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
                    // Reuses the exported `viewfinder-corners.svg` asset (the same scan glyph
                    // `ScanQrScreen`'s own viewfinder overlay draws) rather than a Material
                    // substitute — `material-icons-core` (this app's only icon dependency, I6)
                    // has no camera/QR glyph, and this one is already an exact Quar asset.
                    iconDrawableRes = R.drawable.ic_viewfinder_corners,
                    title = "Scan QR code",
                    subtitle = "Point the camera at the QR code",
                    onClick = onScanQr,
                )
                Spacer(modifier = Modifier.height(12.dp))
                AddAccountRow(
                    icon = Icons.Filled.Edit,
                    title = "Enter setup key",
                    subtitle = "Type the secret by hand",
                    onClick = onManualEntry,
                )
                Spacer(modifier = Modifier.height(12.dp))
                AddAccountRow(
                    iconDrawableRes = R.drawable.ic_download,
                    title = "Import from another app",
                    subtitle = "Google, Aegis, 2FAS, Ente, Proton",
                    onClick = onImport,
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

/**
 * Design-fidelity pass: Quar's `s4_manual`/`s4_import` rows each have a 36dp rounded `#141b24`
 * icon container with an accent-green glyph before the title/subtitle text — this row had no icon
 * at all before. [icon] (a Material glyph, for the two rows with no exported Quar asset — same
 * substitute iOS's `AddAccountRow` uses for its SF Symbols) and [iconDrawableRes] (an exported
 * vector asset, for the Import row's exact `s4_dl_icon` download glyph) are mutually exclusive;
 * exactly one is non-null at any call site.
 */
@Composable
private fun AddAccountRow(
    icon: ImageVector? = null,
    iconDrawableRes: Int? = null,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(FerrumColors.Surface)
            .clickable(onClick = onClick)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(FerrumColors.SurfaceVariant),
            contentAlignment = Alignment.Center,
        ) {
            if (icon != null) {
                Icon(imageVector = icon, contentDescription = null, tint = FerrumColors.Accent, modifier = Modifier.size(18.dp))
            } else if (iconDrawableRes != null) {
                // `ic_viewfinder_corners`' own intrinsic size (56dp, sized for the full-screen QR
                // overlay) is bigger than this 36dp badge; `ic_download`'s (16x17dp) isn't — both
                // get the same explicit cap so neither overflows or looks inconsistent next to
                // [icon]'s 18dp Material glyphs above.
                Image(
                    painter = painterResource(iconDrawableRes),
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                    colorFilter = FerrumIconTint.onSurface,
                )
            }
        }
        Spacer(modifier = Modifier.size(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, color = FerrumColors.TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Text(text = subtitle, color = FerrumColors.TextSecondary, fontSize = 13.sp)
        }
        // `s4_manual`/`s4_import`'s own trailing chevron (`#5c6877` stroke) — was missing
        // alongside the icon badge.
        Text(text = "〉", color = FerrumColors.TextTertiary, fontSize = 14.sp)
    }
}
