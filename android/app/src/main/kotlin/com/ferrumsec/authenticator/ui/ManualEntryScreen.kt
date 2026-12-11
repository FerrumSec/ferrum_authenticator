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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.PendingDraft
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.validateManualEntry

/**
 * Add-by-hand (FR-AC-2): issuer/account/Base32-secret fields, validated by `core/ffi`'s
 * [validateManualEntry] on Save — never hand-parsed/validated in Kotlin (I3). An invalid secret
 * (or any other field) is rejected inline, right here, before anything reaches Confirm entry or
 * the vault.
 */
@Composable
fun ManualEntryScreen(
    onBack: () -> Unit,
    onValidated: (PendingDraft) -> Unit,
) {
    var otpType by remember { mutableStateOf(FfiOtpType.TOTP) }
    var issuer by remember { mutableStateOf("") }
    var account by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var algorithm by remember { mutableStateOf(FfiAlgorithm.SHA1) }
    var digits by remember { mutableStateOf("6") }
    var period by remember { mutableStateOf("30") }
    var counter by remember { mutableStateOf("0") }
    var errorText by remember { mutableStateOf<String?>(null) }

    fun save() {
        errorText = null
        val digitsValue = digits.toUIntOrNull()
        if (digitsValue == null) {
            errorText = "The number of digits isn't valid."
            return
        }
        try {
            val draft = validateManualEntry(
                otpType = otpType,
                issuer = issuer.ifBlank { null },
                account = account,
                secretBase32 = secret,
                algorithm = algorithm,
                digits = digitsValue,
                periodSecs = if (otpType == FfiOtpType.TOTP) period.toULongOrNull() else null,
                counter = if (otpType == FfiOtpType.HOTP) counter.toULongOrNull() else null,
            )
            onValidated(PendingDraft(draft))
        } catch (e: FfiParseException) {
            errorText = FfiErrorMessages.forParseError(e)
        }
    }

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
                Text(text = "Enter setup key", color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            }

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 20.dp)
                    .verticalScroll(rememberScrollState()),
            ) {
                FerrumTextField(label = "Issuer (optional)", value = issuer, onValueChange = { issuer = it })
                Spacer(modifier = Modifier.height(12.dp))
                FerrumTextField(label = "Account", value = account, onValueChange = { account = it })
                Spacer(modifier = Modifier.height(12.dp))
                // The setup key: shown as typed (it has to be checked against its source), but
                // on a keyboard that does not learn from it — see [SecretFieldKeyboard].
                FerrumTextField(
                    label = "Secret (Base32)",
                    value = secret,
                    onValueChange = { secret = it },
                    keyboardOptions = SecretFieldKeyboard.options,
                )
                Spacer(modifier = Modifier.height(12.dp))
                FerrumTextField(
                    label = "Digits",
                    value = digits,
                    onValueChange = { digits = it },
                )

                if (otpType == FfiOtpType.TOTP) {
                    Spacer(modifier = Modifier.height(12.dp))
                    FerrumTextField(label = "Period (seconds)", value = period, onValueChange = { period = it })
                } else {
                    Spacer(modifier = Modifier.height(12.dp))
                    FerrumTextField(label = "Initial counter", value = counter, onValueChange = { counter = it })
                }

                Spacer(modifier = Modifier.height(16.dp))
                OtpTypeToggle(selected = otpType, onSelect = { otpType = it })
                Spacer(modifier = Modifier.height(12.dp))
                AlgorithmToggle(selected = algorithm, onSelect = { algorithm = it })

                if (errorText != null) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(text = errorText ?: "", color = FerrumColors.Warning, fontSize = 13.sp)
                }

                Spacer(modifier = Modifier.height(24.dp))
                Button(
                    onClick = { save() },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FerrumColors.Accent,
                        contentColor = FerrumColors.AccentOnDark,
                    ),
                ) {
                    Text(text = "Continue", fontWeight = FontWeight.SemiBold)
                }
                Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }
}

@Composable
private fun FerrumTextField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        keyboardOptions = keyboardOptions,
        modifier = Modifier.fillMaxWidth(),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = FerrumColors.Accent,
            unfocusedBorderColor = FerrumColors.Border,
            focusedTextColor = FerrumColors.TextPrimary,
            unfocusedTextColor = FerrumColors.TextPrimary,
            focusedLabelColor = FerrumColors.Accent,
            unfocusedLabelColor = FerrumColors.TextSecondary,
        ),
    )
}

@Composable
private fun OtpTypeToggle(selected: FfiOtpType, onSelect: (FfiOtpType) -> Unit) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(FfiOtpType.TOTP, FfiOtpType.HOTP).forEach { type ->
            val isSelected = type == selected
            Text(
                text = if (type == FfiOtpType.TOTP) "Time-based (TOTP)" else "Counter-based (HOTP)",
                color = if (isSelected) FerrumColors.AccentOnDark else FerrumColors.TextSecondary,
                fontSize = 13.sp,
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (isSelected) FerrumColors.Accent else FerrumColors.Surface)
                    .clickable { onSelect(type) }
                    .padding(horizontal = 12.dp, vertical = 8.dp),
            )
        }
    }
}

@Composable
private fun AlgorithmToggle(selected: FfiAlgorithm, onSelect: (FfiAlgorithm) -> Unit) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FfiAlgorithm.values().forEach { alg ->
            val isSelected = alg == selected
            Text(
                text = alg.name,
                color = if (isSelected) FerrumColors.AccentOnDark else FerrumColors.TextSecondary,
                fontSize = 13.sp,
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (isSelected) FerrumColors.Accent else FerrumColors.Surface)
                    .clickable { onSelect(alg) }
                    .padding(horizontal = 12.dp, vertical = 8.dp),
            )
        }
    }
}
