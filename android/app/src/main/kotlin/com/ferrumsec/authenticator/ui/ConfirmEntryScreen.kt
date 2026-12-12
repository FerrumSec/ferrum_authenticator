package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.CodeAccessibility
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import uniffi.ferrum_ffi.FfiCodeParams
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiOtpException
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.generate

/**
 * Confirm entry (FR-AC-5), matching the reference design's "5 Confirm entry" frame: issuer,
 * account, type/algorithm/digits/period, a live preview code, and explicit Save/Cancel actions.
 * Nothing is written to the vault until [onSave] is invoked — this screen itself never calls
 * `VaultHandle.addEntry`; the caller does, only after the user taps Save.
 */
@Composable
fun ConfirmEntryScreen(
    draft: FfiEntryDraft,
    onCancel: () -> Unit,
    onSave: () -> Unit,
    /** Why the last Save did not happen, or `null`. Fixed text only (I2). */
    errorText: String? = null,
) {
    val previewCode = remember(draft) {
        try {
            generate(
                FfiCodeParams(
                    otpType = draft.otpType,
                    secretBase32 = draft.secretBase32,
                    algorithm = draft.algorithm,
                    digits = draft.digits,
                    periodSecs = draft.periodSecs,
                    counter = draft.counter,
                ),
                (System.currentTimeMillis() / 1000L).toULong(),
            ).code
        } catch (e: FfiOtpException) {
            // No preview is the whole consequence. The failure is not shown and not kept: its
            // text is the core's, and this record carries the secret.
            null
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onCancel) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = FerrumColors.TextPrimary,
                    )
                }
                // Design-fidelity pass: Quar's `s5` title samples as "Exo 2 17 600" — was 20sp.
                Text(text = "Confirm account", color = FerrumColors.TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
            }

            // Scrolls. An issuer and an account name may each be 255 characters, and both are
            // shown here in full, twice over at the largest font: without this the card took the
            // whole screen and Save and Cancel were pushed off the bottom of it — an account the
            // core accepts, and no way to confirm it. Nothing changes while everything fits.
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(20.dp))
                        .background(FerrumColors.Surface)
                        .padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier.size(56.dp).clip(CircleShape).background(FerrumColors.SurfaceVariant),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = (draft.issuer?.firstOrNull() ?: draft.account.firstOrNull() ?: '?')
                                .uppercaseChar().toString(),
                            color = FerrumColors.TextPrimary,
                            fontSize = 22.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = draft.issuer ?: draft.account,
                        color = FerrumColors.TextPrimary,
                        // Design-fidelity pass: Quar's `s5` header issuer name samples as
                        // "Exo 2 20 700" — was 18sp.
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(text = draft.account, color = FerrumColors.TextSecondary, fontSize = 13.sp)

                    Spacer(modifier = Modifier.height(16.dp))
                    // Design-fidelity pass: Quar's `s5_card` has exactly two dividers — one right
                    // after the header, one right before the Current-code row — not one before
                    // every row. Was missing entirely.
                    HorizontalDivider(color = FerrumColors.Border, thickness = 1.dp)
                    Spacer(modifier = Modifier.height(4.dp))
                    DetailRow("Type", if (draft.otpType == FfiOtpType.TOTP) "Time-based (TOTP)" else "Counter-based (HOTP)")
                    DetailRow("Algorithm", draft.algorithm.name.replace("SHA", "SHA-"))
                    if (draft.otpType == FfiOtpType.TOTP) {
                        DetailRow("Digits and period", "${draft.digits} digits, ${draft.periodSecs ?: 30}s")
                    } else {
                        DetailRow("Digits and counter", "${draft.digits} digits, counter ${draft.counter ?: 0}")
                    }
                    if (previewCode != null) {
                        Spacer(modifier = Modifier.height(4.dp))
                        HorizontalDivider(color = FerrumColors.Border, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(text = "Current code", color = FerrumColors.TextSecondary, fontSize = 13.sp)
                            // Design file (`s5_card`): the preview code is "JetBrains Mono 22 600"
                            // in the accent green, not a plain detail row — it's meant to read the
                            // same way the Code list's own codes do, not blend in as just another
                            // Type/Algorithm/Digits row.
                            Text(
                                text = previewCode.chunked(3).joinToString(" "),
                                color = FerrumColors.Accent,
                                fontSize = 20.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                // FR-AX-1: read digit by digit, same as every other code this app
                                // shows (CodeListScreen's CodeRow, EntryDetailScreen's CodeCard) —
                                // not just left to TalkBack's own number-parsing heuristics.
                                modifier = Modifier.semantics {
                                    contentDescription = CodeAccessibility.digitsContentDescription(previewCode)
                                },
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))
                Text(
                    text = "Nothing is saved until you confirm.",
                    color = FerrumColors.TextSecondary,
                    fontSize = 12.sp,
                )

                if (errorText != null) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(text = errorText, color = FerrumColors.Danger, fontSize = 13.sp)
                }

                Spacer(modifier = Modifier.height(24.dp))
                Button(
                    onClick = onSave,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FerrumColors.Accent,
                        contentColor = FerrumColors.AccentOnDark,
                    ),
                ) {
                    Text(text = "Save account", fontWeight = FontWeight.SemiBold)
                }
                Spacer(modifier = Modifier.height(12.dp))
                OutlinedButton(
                    onClick = onCancel,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    // Design-fidelity pass: Quar's `s5` Cancel button stroke is `#1f2833` at
                    // 1.2px — was relying on Material3's default outline color instead.
                    border = BorderStroke(1.2.dp, FerrumColors.Border),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = FerrumColors.TextPrimary),
                ) {
                    Text(text = "Cancel")
                }
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(text = label, color = FerrumColors.TextSecondary, fontSize = 13.sp)
        // Design-fidelity pass: Quar's `s5_card` row values sample as "Exo 2 14 600" — was 13sp.
        Text(text = value, color = FerrumColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
    }
}
