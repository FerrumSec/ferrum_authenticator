package com.ferrum.authenticator.ui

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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrum.authenticator.ClipboardHelper
import com.ferrum.authenticator.R
import com.ferrum.authenticator.VaultRepository
import com.ferrum.authenticator.ui.theme.FerrumColors
import kotlinx.coroutines.delay
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiOtpType

/**
 * Code list / home screen (FR-CD-1, FR-CD-2), matching the reference design's "3 Code list" frame:
 * title + add button, entries with issuer/account/grouped code/time-left, one-tap copy.
 *
 * S3 scope note: the search field and the "N accounts not backed up" banner shown in the
 * reference image belong to later requirements (search isn't in this sprint's FR set; the backup
 * banner needs the Export screen, explicitly out of scope here) — omitted rather than wired to
 * nothing.
 */
@Composable
fun CodeListScreen(
    vaultRepository: VaultRepository,
    highlightedEntryId: String?,
    onAddAccount: () -> Unit,
) {
    val context = LocalContext.current
    var tick by remember { mutableLongStateOf(0L) }

    LaunchedEffectOneSecondTicker { tick = it }

    val entries = remember(tick) { vaultRepository.requireHandle().listEntries() }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 20.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Codes",
                    color = FerrumColors.TextPrimary,
                    fontSize = 30.sp,
                    fontWeight = FontWeight.Bold,
                )
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(FerrumColors.Accent)
                        .clickable(onClick = onAddAccount)
                        .semantics { contentDescription = "Add account" },
                    contentAlignment = Alignment.Center,
                ) {
                    androidx.compose.foundation.Image(
                        painter = painterResource(R.drawable.ic_add_plus),
                        contentDescription = null,
                    )
                }
            }

            if (entries.isEmpty()) {
                EmptyCodeList(onAddAccount)
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(
                        horizontal = 20.dp,
                        vertical = 8.dp,
                    ),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(entries, key = { it.id }) { entry ->
                        CodeRow(
                            entry = entry,
                            highlighted = entry.id == highlightedEntryId,
                            onCopy = { code -> ClipboardHelper.copyCode(context, code) },
                            vaultRepository = vaultRepository,
                            tick = tick,
                        )
                    }
                }
                Text(
                    text = "${entries.size} account${if (entries.size == 1) "" else "s"}, stored on this device only",
                    color = FerrumColors.TextSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                )
            }
        }
    }
}

@Composable
private fun EmptyCodeList(onAddAccount: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = "No accounts yet",
            color = FerrumColors.TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = "Add your first account by scanning a QR code or entering its setup key by hand.",
            color = FerrumColors.TextSecondary,
            fontSize = 14.sp,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(24.dp))
        androidx.compose.material3.Button(
            onClick = onAddAccount,
            colors = androidx.compose.material3.ButtonDefaults.buttonColors(
                containerColor = FerrumColors.Accent,
                contentColor = FerrumColors.AccentOnDark,
            ),
            shape = RoundedCornerShape(14.dp),
        ) {
            Text(text = "Add account", fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun CodeRow(
    entry: FfiEntry,
    highlighted: Boolean,
    onCopy: (String) -> Unit,
    vaultRepository: VaultRepository,
    tick: Long,
) {
    val code = remember(entry.id, tick) {
        runCatching { vaultRepository.requireHandle().currentCode(entry.id) }.getOrNull()
    }

    val grouped = code?.code?.chunked(3)?.joinToString(" ") ?: "------"
    val spacedForA11y = code?.code?.toCharArray()?.joinToString(" ") ?: "no code"

    val timeLeftText = remember(code, entry.otpType) {
        if (code == null) {
            ""
        } else if (entry.otpType == FfiOtpType.HOTP) {
            "Counter ${entry.counter ?: 0}"
        } else {
            val now = System.currentTimeMillis() / 1000L
            val secondsLeft = (code.validUntil.toLong() - now).coerceAtLeast(0)
            "New code in ${secondsLeft}s"
        }
    }

    val timeLeftA11y = remember(code, entry.otpType) {
        if (code == null) {
            ""
        } else if (entry.otpType == FfiOtpType.HOTP) {
            "counter-based code, does not expire by time"
        } else {
            val now = System.currentTimeMillis() / 1000L
            val secondsLeft = (code.validUntil.toLong() - now).coerceAtLeast(0)
            "$secondsLeft seconds remaining"
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(if (highlighted) FerrumColors.SurfaceVariant else FerrumColors.Surface)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = entry.issuer ?: entry.account,
                color = FerrumColors.TextPrimary,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = entry.account,
                color = FerrumColors.TextSecondary,
                fontSize = 13.sp,
            )
        }

        Column(horizontalAlignment = Alignment.End) {
            Text(
                text = grouped,
                color = FerrumColors.Accent,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { contentDescription = spacedForA11y },
            )
            Text(
                text = timeLeftText,
                color = FerrumColors.TextSecondary,
                fontSize = 11.sp,
                modifier = Modifier.semantics { contentDescription = timeLeftA11y },
            )
        }

        Spacer(modifier = Modifier.size(8.dp))

        IconButton(
            onClick = { code?.let { onCopy(it.code) } },
            modifier = Modifier.semantics { contentDescription = "Copy code for ${entry.issuer ?: entry.account}" },
        ) {
            androidx.compose.foundation.Image(
                painter = painterResource(R.drawable.ic_copy),
                contentDescription = null,
            )
        }
    }
}

/** Ticks once a second so [CodeListScreen] regenerates every visible code (FR-CD-1's "no stale code"). */
@Composable
private fun LaunchedEffectOneSecondTicker(onTick: (Long) -> Unit) {
    androidx.compose.runtime.LaunchedEffect(Unit) {
        var counter = 0L
        while (true) {
            onTick(counter)
            counter += 1
            delay(1_000L)
        }
    }
}
