package com.ferrumsec.authenticator.ui

import androidx.activity.compose.BackHandler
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
import androidx.compose.runtime.key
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
import com.ferrumsec.authenticator.ImportCall
import com.ferrumsec.authenticator.ImportChoicesController
import com.ferrumsec.authenticator.ImportChoicesEnded
import com.ferrumsec.authenticator.ImportExtras
import com.ferrumsec.authenticator.ImportOrigin
import com.ferrumsec.authenticator.PastedList
import com.ferrumsec.authenticator.UsableText
import androidx.compose.runtime.LaunchedEffect
import com.ferrumsec.authenticator.ImportOutcome
import com.ferrumsec.authenticator.ImportResultFormatting
import com.ferrumsec.authenticator.ImportSizeLimit
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import kotlinx.coroutines.launch

/**
 * Import > Plain otpauth:// list (FR-IM-3): a paste area plus `core/ffi`'s
 * [uniffi.ferrum_ffi.VaultHandle.importPlainOtpauthList] — this file never parses the pasted text
 * itself (I3), it only displays the good/bad-line counts and each bad line's own reason that the
 * native call already worked out, never a single generic "some lines failed."
 *
 * Pasted text is held to the same size limit as a picked file ([ImportSizeLimit]): the field
 * refuses to grow past it, and Import checks again before the core is called.
 *
 * **The field is emptied when the import starts** (owner's decision of 2026-12-13) — replaced
 * by a new field, in fact, so that its undo history goes too — and the list is then held only
 * as long as the core call needs it ([PastedList]). Every line of it is
 * a secret, and it used to stay in the field — and so in this screen's state — for as long as
 * the import's questions were up, and after. So: a list that was imported is gone from the
 * field; so is one whose import was started and failed (a save that failed, say), or asked its
 * questions and was backed out of — it has to be pasted again. A list the import never took —
 * one the field itself refuses (half an emoji in it), one over the size limit, an import that
 * could not be started — stays where it is, to be put right.
 */
@Composable
fun ImportPlainListScreen(
    importChoices: ImportChoicesController,
    onBack: () -> Unit,
    onDone: (ImportOutcome.PlainOtpauthList) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    // Which paste field this is. A new number is a new field: see where the field is emptied.
    var fieldIdentity by remember { mutableStateOf(0) }
    var importing by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<ImportOutcome.PlainOtpauthList?>(null) }
    var errorText by remember { mutableStateOf<String?>(null) }

    // Half an emoji cannot be handed to the core at all: said under the field, with Import off.
    val listProblem = remember(text) { UsableText.listProblem(text) }

    fun runImport() {
        errorText = null
        if (listProblem != null) return
        if (!ImportSizeLimit.allows(text)) {
            errorText = ImportSizeLimit.TOO_LARGE_MESSAGE
            return
        }
        // What an earlier import of this screen showed is not left under a new one: if the new
        // one fails, or asks and is backed out of, the old counts would read as its result.
        result = null
        importing = true
        // The import starts here, and here the field is emptied: from this line the list is
        // in `list`, and `list` gives it up as the core is called.
        //
        // Emptying the text is not enough to empty the *field*. Compose's text field keeps an
        // undo history of what it has held — for Ctrl+Z on a hardware keyboard — and setting
        // its text from here does not clear it: an undo would bring the list, every secret
        // of it, back into a field that reads as empty. So the field is not emptied but
        // replaced: a new identity is a new field, and the old one goes with all it kept.
        val list = PastedList(text)
        text = ""
        fieldIdentity += 1
        scope.launch {
            try {
                val call = importChoices.importing(
                    ImportOrigin.PLAIN_LIST,
                    { it.outcome },
                    { ImportExtras.PlainOtpauthList(it.badLines) },
                ) { handle -> handle.importPlainOtpauthList(list.takeForTheCore()) }
                when (call) {
                    // Not started — this screen is no longer the one on top, or another import
                    // has not finished — so the core was never handed the list: it goes back
                    // into the field it was taken from.
                    null -> list.takeBackUnused()?.let { text = it }
                    // A failed save, for one. Fixed text only (I2) — and none at all if the
                    // vault locked meanwhile.
                    is ImportCall.Failed -> errorText = call.message
                    // Done — or the list asks which accounts to keep, and this screen is the
                    // choices screen until that ends; its result comes back through
                    // `importChoices.ended`.
                    is ImportCall.Answered ->
                        call.report?.let { report -> result = ImportOutcome.PlainOtpauthList(report, call.result.badLines) }
                }
            } finally {
                // However this ended — also if this screen went away before the import began.
                list.drop()
                importing = false
            }
        }
    }

    // An import started here that asked which accounts to keep has ended: show what it did, or
    // why it did nothing — as an import that asked nothing would have.
    LaunchedEffect(importChoices.ended) {
        when (val ended = importChoices.takeEnded(ImportOrigin.PLAIN_LIST)) {
            is ImportChoicesEnded.Imported -> {
                errorText = null
                result = ended.extras.outcome(ended.report) as? ImportOutcome.PlainOtpauthList
            }
            is ImportChoicesEnded.Failed -> errorText = ended.message
            is ImportChoicesEnded.Cancelled, null -> Unit
        }
    }

    // While it is waiting, this screen is the choices screen: see [ImportChoicesScreen].
    val waiting = importChoices.pending
    if (waiting != null && waiting.origin == ImportOrigin.PLAIN_LIST) {
        ImportChoicesScreen(waiting, importChoices)
        return
    }

    // While the list is being imported this screen is not left: what comes back — a result,
    // or questions — has nowhere else to arrive.
    val busy = importing || importChoices.inFlight == ImportOrigin.PLAIN_LIST
    BackHandler(enabled = busy) {}

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack, enabled = !busy) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = if (busy) FerrumColors.TextTertiary else FerrumColors.TextPrimary,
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
                // A new field whenever it has been emptied for an import — `runImport` says why.
                key(fieldIdentity) {
                    OutlinedTextField(
                        value = text,
                        onValueChange = { pasted ->
                            // Never hold more than the import limit, however it arrived.
                            if (ImportSizeLimit.allows(pasted)) {
                                text = pasted
                                result = null
                                errorText = null
                            } else {
                                errorText = ImportSizeLimit.TOO_LARGE_MESSAGE
                            }
                        },
                        enabled = !busy,
                        isError = listProblem != null,
                        // Every line pasted here carries a secret: no learning keyboard.
                        keyboardOptions = SecretFieldKeyboard.options,
                        modifier = Modifier.fillMaxWidth().height(220.dp).fieldProblem(listProblem),
                        textStyle = androidx.compose.ui.text.TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                        placeholder = { Text(text = "otpauth://totp/Example:alice?secret=...") },
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = FerrumColors.Accent,
                            unfocusedBorderColor = FerrumColors.Border,
                            focusedTextColor = FerrumColors.TextPrimary,
                            unfocusedTextColor = FerrumColors.TextPrimary,
                        ),
                    )
                }

                if (listProblem != null) {
                    FieldProblemText(listProblem)
                }

                Spacer(modifier = Modifier.height(16.dp))
                Button(
                    onClick = { runImport() },
                    enabled = !busy && text.isNotBlank() && listProblem == null,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = FerrumColors.Accent, contentColor = FerrumColors.AccentOnDark),
                ) {
                    if (busy) {
                        CircularProgressIndicator(modifier = Modifier.height(20.dp), color = FerrumColors.AccentOnDark, strokeWidth = 2.dp)
                    } else {
                        Text(text = "Import", fontWeight = FontWeight.SemiBold)
                    }
                }

                if (errorText != null) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(text = errorText ?: "", color = FerrumColors.Danger, fontSize = 13.sp)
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
                        // Not while another import of this screen is under way.
                        enabled = !busy,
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
