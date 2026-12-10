package com.ferrumsec.authenticator.ui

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
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.ImportOutcome
import com.ferrumsec.authenticator.ImportResultFormatting
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Import > Plain otpauth:// list (FR-IM-3): a paste area plus `core/ffi`'s
 * [uniffi.ferrum_ffi.VaultHandle.importPlainOtpauthList] — this file never parses the pasted text
 * itself (I3), it only displays the good/bad-line counts and each bad line's own reason that the
 * native call already worked out, never a single generic "some lines failed."
 */
@Composable
fun ImportPlainListScreen(
    vaultRepository: VaultRepository,
    onBack: () -> Unit,
    onDone: (ImportOutcome.PlainOtpauthList) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var importing by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<ImportOutcome.PlainOtpauthList?>(null) }

    fun runImport() {
        importing = true
        scope.launch {
            val outcome = withContext(Dispatchers.IO) {
                val r = vaultRepository.requireHandle().importPlainOtpauthList(text)
                ImportOutcome.PlainOtpauthList(r.report, r.badLines)
            }
            result = outcome
            importing = false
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
                Text(text = "Plain otpauth:// list", color = FerrumColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            }

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .weight(1f)
                    .padding(horizontal = 20.dp)
                    .verticalScroll(rememberScrollState()),
            ) {
                Text(
                    text = "Paste one otpauth:// link per line.",
                    color = FerrumColors.TextSecondary,
                    fontSize = 14.sp,
                )
                Spacer(modifier = Modifier.height(12.dp))
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it; result = null },
                    enabled = !importing,
                    modifier = Modifier.fillMaxWidth().height(220.dp),
                    textStyle = androidx.compose.ui.text.TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                    placeholder = { Text(text = "otpauth://totp/Example:alice?secret=...") },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = FerrumColors.Accent,
                        unfocusedBorderColor = FerrumColors.Border,
                        focusedTextColor = FerrumColors.TextPrimary,
                        unfocusedTextColor = FerrumColors.TextPrimary,
                    ),
                )

                Spacer(modifier = Modifier.height(16.dp))
                Button(
                    onClick = { runImport() },
                    enabled = !importing && text.isNotBlank(),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Accent, contentColor = FerrumColors.AccentOnDark),
                ) {
                    if (importing) {
                        CircularProgressIndicator(modifier = Modifier.height(20.dp), color = FerrumColors.AccentOnDark, strokeWidth = 2.dp)
                    } else {
                        Text(text = "Import", fontWeight = FontWeight.SemiBold)
                    }
                }

                val currentResult = result
                if (currentResult != null) {
                    Spacer(modifier = Modifier.height(20.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        ResultStat(currentResult.report.added, "added")
                        ResultStat(currentResult.report.updated, "updated")
                        ResultStat(currentResult.report.skipped, "skipped")
                    }

                    if (currentResult.badLines.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(16.dp))
                        Text(
                            text = "${currentResult.badLines.size} line${if (currentResult.badLines.size == 1) "" else "s"} could not be imported:",
                            color = FerrumColors.AmberText,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        currentResult.badLines.forEach { line ->
                            Text(
                                text = ImportResultFormatting.badLineDescription(line),
                                color = FerrumColors.TextSecondary,
                                fontSize = 12.5.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(top = 6.dp),
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(20.dp))
                    Button(
                        onClick = { onDone(currentResult) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Surface, contentColor = FerrumColors.TextPrimary),
                    ) {
                        Text(text = "Done", fontWeight = FontWeight.SemiBold)
                    }
                }
                Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }
}

@Composable
private fun ResultStat(count: UInt, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text = count.toString(), color = FerrumColors.TextPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        Text(text = label, color = FerrumColors.TextSecondary, fontSize = 12.sp)
    }
}
