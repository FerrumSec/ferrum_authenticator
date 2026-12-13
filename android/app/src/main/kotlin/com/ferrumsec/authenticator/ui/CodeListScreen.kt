package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.ferrumsec.authenticator.Core
import com.ferrumsec.authenticator.DrawnRead
import com.ferrumsec.authenticator.NothingToList
import com.ferrumsec.authenticator.ClipboardHelper
import com.ferrumsec.authenticator.CodeAccessibility
import com.ferrumsec.authenticator.EntryReorder
import com.ferrumsec.authenticator.FfiErrorMessages
import com.ferrumsec.authenticator.HotpGenerateGate
import com.ferrumsec.authenticator.R
import com.ferrumsec.authenticator.SettingsRepository
import com.ferrumsec.authenticator.VaultRepository
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import com.ferrumsec.authenticator.ui.theme.FerrumIconTint
import kotlin.math.roundToInt
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Code list / home screen (FR-CD-1, FR-CD-2, FR-OR-1), matching the reference design's "3 Code
 * list" frame: title + add button, a search field (`s3_search`), entries with issuer/account/
 * grouped code/time-left, one-tap copy.
 *
 * S6 adds the search field (FR-OR-1): [CodeListSearch.filter] does the actual matching (a plain,
 * unit-tested function, not inline here) over whatever [entries] this screen already holds — no
 * new core call, since issuer/account are already in every [uniffi.ferrum_ffi.FfiEntry] this
 * screen lists. S5 added the "N accounts not backed up" banner (`s3_banner` in the design file)
 * that was deferred here — see [BackupBanner].
 *
 * S6 also adds drag-to-reorder (FR-OR-2, long-press a row then drag — there's no separate drag
 * handle; the design file has no such glyph and `assets/README.md` is explicit that minor chrome
 * like this isn't worth inventing an icon for). [entries] from [uniffi.ferrum_ffi.VaultHandle
 * .listEntries] is rendered in the order it comes back, favourites-first and all — **this screen
 * never re-sorts it**, per that method's own doc comment ("a shell should render what this
 * returns as-is rather than re-sorting it"); a drop calls
 * [uniffi.ferrum_ffi.VaultHandle.reorder] with the full resulting id order and nothing else
 * changes it client-side.
 */
@Composable
fun CodeListScreen(
    vaultRepository: VaultRepository,
    settingsRepository: SettingsRepository,
    highlightedEntryId: String?,
    onAddAccount: () -> Unit,
    onSettings: () -> Unit,
    onExport: () -> Unit,
    onOpenEntryDetail: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var tick by remember { mutableLongStateOf(0L) }
    val moveUpLabel = androidx.compose.ui.res.stringResource(R.string.reorder_move_up)
    val moveDownLabel = androidx.compose.ui.res.stringResource(R.string.reorder_move_down)

    // Keyed on the vault's own open/closed state (not just `Unit`) so a lock/unlock cycle always
    // starts a brand-new ticker coroutine while this screen stays composed, rather than relying
    // solely on `CodeListScreen`'s own composable instance being torn down and recreated by
    // navigation. User-reported bug: the countdown sometimes freezes permanently (no crash, the
    // rest of the screen stays responsive) after a background/foreground + re-auth cycle — this
    // self-heals regardless of exactly which Compose/Navigation-internal timing produced the
    // stuck coroutine, at effectively no cost (`tick`'s numeric value itself is never shown; only
    // `code.validUntil - now()`, computed fresh every tick, drives what's displayed).
    LaunchedEffectOneSecondTicker(restartKey = vaultRepository.isOpen()) { tick = it }

    // Defensive, not just tidy: this screen's own ticker recomposes once a second regardless of
    // lock state, and FR-LK-2's auto-lock can lock the vault (ProcessLifecycleOwner's onStop,
    // see AppViewModel) in between two ticks, strictly before FerrumApp's lock gate has actually
    // swapped this composable out for the Lock screen — a real race hit during manual S4
    // testing (a crash on a fast background/foreground cycle). A locked vault is "nothing to
    // show" here ([VaultRepository.read]): safe (I2/I3: no crypto/parsing happens in this
    // branch either), and it self-corrects the moment the Lock screen takes over.
    //
    // And a read the core broke off (`CoreBoundary.kt`) leaves the rows as they were last read,
    // not empty — and an empty list it leaves behind is not drawn as an empty vault: see
    // [DrawnRead] and [NothingToList].
    val entriesRead = remember { DrawnRead<List<FfiEntry>>(emptyList()) }
    val entries = remember(tick) {
        entriesRead.read(vaultRepository) { it.listEntries() }
    }

    // FR-OR-1: filters as the user types, across issuer and account name. Purely an in-memory
    // view over `entries` — the backup banner, the "not backed up" count, and every other use of
    // `entries` below stay keyed off the *unfiltered* list, since search narrows what's shown, not
    // what the vault actually contains.
    var searchQuery by remember { mutableStateOf("") }
    val visibleEntries = remember(entries, searchQuery) {
        com.ferrumsec.authenticator.CodeListSearch.filter(entries, searchQuery)
    }

    // FR-EX-2: the reminder banner. `hasChangedSinceExport` is the native, I3-respecting
    // "anything changed" check (never computed by comparing timestamps in Kotlin); `shouldShow`
    // layers the dismiss-and-reappear-after-30-days timing on top via BackupBannerPolicy, which is
    // independently unit-tested (BackupBannerPolicyInstrumentedTest) rather than hand-verified
    // here. Recomputed whenever the entry list changes (an add/edit/delete, or an export just
    // having happened) via the `tick`/`entries` keys, not on every one-second tick alone.
    //
    // The core's answer is half of it since 2026-12-13. An account an import adds from a Ferrum
    // backup keeps the file's dates, so the core does not count it as a change — and a vault
    // just filled from an old backup would never be reminded. So the app also records when an
    // import last changed the vault (`SettingsRepository.lastImportChangeTimestamp`), and the
    // reminder speaks for either: `BackupBannerPolicy.changedSinceLastExport`.
    //
    // A read the core broke off keeps the answer before it and is asked again at the next
    // tick, rather than standing as "nothing changed" until the list next changes.
    val changedRead = remember { DrawnRead(false) }
    val coreSaysChanged = remember(entries, if (changedRead.isStale) tick else 0) {
        changedRead.read(vaultRepository) {
            it.hasChangedSince(settingsRepository.lastExportTimestamp ?: 0L)
        }
    }
    val hasChangedSinceExport = com.ferrumsec.authenticator.BackupBannerPolicy.changedSinceLastExport(
        coreSaysChanged = coreSaysChanged,
        lastImportChangeAt = settingsRepository.lastImportChangeTimestamp,
        lastExportAt = settingsRepository.lastExportTimestamp,
    )
    val backupBannerPolicy = remember { com.ferrumsec.authenticator.BackupBannerPolicy() }
    val showBackupBanner = entries.isNotEmpty() &&
        backupBannerPolicy.shouldShow(hasChangedSinceExport, settingsRepository.lastBannerDismissedTimestamp)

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
                    // Design-fidelity pass: Quar's `s3` title samples as "Exo 2 32 700" — was 30sp.
                    fontSize = 32.sp,
                    fontWeight = FontWeight.Bold,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    // "More button" (s3_more in the design file: a bordered circle with three
                    // small dots) — this sprint's entry point into the Settings screen (s9); no
                    // dedicated icon asset exists for it (assets/README.md lists it as
                    // deliberately not exported, same as the search glyph), so it's drawn with
                    // plain shapes rather than substituting an unrelated icon set.
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(FerrumColors.Surface)
                            .border(1.dp, FerrumColors.Border, CircleShape)
                            .clickable(onClick = onSettings)
                            .semantics { contentDescription = "Settings" },
                        contentAlignment = Alignment.Center,
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                            repeat(3) {
                                Box(
                                    modifier = Modifier
                                        .size(3.6.dp)
                                        .clip(CircleShape)
                                        .background(FerrumColors.TextSecondary),
                                )
                            }
                        }
                    }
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
                            colorFilter = FerrumIconTint.onAccent,
                        )
                    }
                }
            }

            if (entries.isNotEmpty()) {
                SearchField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp),
                )
                Spacer(modifier = Modifier.height(12.dp))
            }

            if (showBackupBanner) {
                BackupBanner(
                    accountCount = entries.size,
                    onExport = onExport,
                    onDismiss = {
                        settingsRepository.setLastBannerDismissedTimestamp(System.currentTimeMillis() / 1000L)
                    },
                )
            }

            if (entries.isEmpty()) {
                // No rows — which is an empty vault only if the latest read of this session said
                // so. "No accounts yet" over a vault whose list could not be read would tell
                // someone with no other copy that the only copy is gone (both apps' rule,
                // 2026-12-13; see [NothingToList]). This screen is composed anew after every add
                // or import, so the read that decides here is never from before one.
                when (NothingToList.of(entriesRead)) {
                    NothingToList.THE_VAULT_IS_EMPTY -> EmptyCodeList(onAddAccount)
                    // The tick above goes on asking; the first read that answers replaces this.
                    NothingToList.THE_LIST_COULD_NOT_BE_READ -> ListCouldNotBeRead()
                    // Locked under this screen: the Lock screen is about to be what is drawn.
                    NothingToList.NOTHING_IS_KNOWN -> Unit
                }
            } else if (visibleEntries.isEmpty()) {
                NoSearchResults(searchQuery)
            } else {
                // FR-OR-2: drag-to-reorder only makes sense over the *full*, unfiltered order
                // `listEntries()` returns — disabled while a search is narrowing what's shown,
                // rather than silently reordering a subset in a way that would look wrong the
                // moment the search is cleared.
                val reorderEnabled = searchQuery.isBlank() && visibleEntries.size > 1

                // The live drag order, optimistically updated as a row is dragged past others.
                // Reset whenever the underlying (unfiltered) entry list actually changes content
                // (add/delete/import, or a `reorder()` this screen itself just persisted) — not
                // on every one-second code-refresh tick, since `entries`/`visibleEntries` are
                // structurally equal (not just same reference) across ticks when nothing changed,
                // so `remember` doesn't recompute this unless the order or membership really did.
                var localOrder by remember(visibleEntries) { mutableStateOf(visibleEntries.map { it.id }) }
                var reorderError by remember { mutableStateOf<String?>(null) }
                var draggingId by remember { mutableStateOf<String?>(null) }
                var dragOffsetPx by remember { mutableStateOf(0f) }

                // Shared by the drag gesture's onDragEnd and the TalkBack custom actions below —
                // one "persist this order" implementation, not two, so there's only ever one path
                // that calls `VaultHandle.reorder`.
                fun persistOrder(order: List<String>) {
                    scope.launch {
                        try {
                            vaultRepository.inSession { handle ->
                                withContext(Dispatchers.IO) { handle.reorder(order) }
                            }
                            reorderError = null
                        } catch (e: FfiVaultException) {
                            // This had no catch at all: a save that failed (a full disk) took
                            // the app down. Now the list goes back to the order that is really
                            // stored, and says why — or says nothing, if the vault locked.
                            // (If the core broke the call off, the order as last read: the
                            // next read, a second later at most, shows which it really is.)
                            localOrder = visibleEntries.map { it.id }
                            reorderError = FfiErrorMessages.forChangeError(e)
                        }
                    }
                }

                if (reorderError != null) {
                    Text(
                        text = reorderError ?: "",
                        color = FerrumColors.AmberText,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(horizontal = 24.dp, vertical = 4.dp),
                    )
                }

                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(
                        horizontal = 20.dp,
                        vertical = 8.dp,
                    ),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    itemsIndexed(localOrder, key = { _, id -> id }) { _, id ->
                        val entry = visibleEntries.firstOrNull { it.id == id }
                        if (entry == null) {
                            // Shouldn't happen (localOrder is derived from visibleEntries' own
                            // ids) but fail safe rather than crash this row if it ever does.
                            return@itemsIndexed
                        }
                        val isDragging = draggingId == id
                        var rowHeightPx by remember { mutableStateOf(0) }

                        CodeRow(
                            entry = entry,
                            highlighted = entry.id == highlightedEntryId,
                            onCopy = { code ->
                                ClipboardHelper.copyCode(
                                    context,
                                    code,
                                    clearAfterMillis = settingsRepository.clipboardClearSeconds * 1_000L,
                                )
                            },
                            onOpenDetail = { onOpenEntryDetail(entry.id) },
                            vaultRepository = vaultRepository,
                            tick = tick,
                            hideUntilTapped = settingsRepository.hideCodesUntilTapped,
                            modifier = Modifier
                                .animateItem()
                                .zIndex(if (isDragging) 1f else 0f)
                                .graphicsLayer { translationY = if (isDragging) dragOffsetPx else 0f }
                                .onSizeChanged { rowHeightPx = it.height }
                                .let { base ->
                                    if (!reorderEnabled) {
                                        base
                                    } else {
                                        base.pointerInput(id) {
                                            detectDragGesturesAfterLongPress(
                                                onDragStart = {
                                                    draggingId = id
                                                    dragOffsetPx = 0f
                                                },
                                                onDrag = { change, dragAmount ->
                                                    change.consume()
                                                    dragOffsetPx += dragAmount.y
                                                    val heightPx = rowHeightPx
                                                    if (heightPx <= 0) return@detectDragGesturesAfterLongPress
                                                    val moveBy = (dragOffsetPx / heightPx).roundToInt()
                                                    if (moveBy != 0) {
                                                        val currentIndex = localOrder.indexOf(id)
                                                        val targetIndex = (currentIndex + moveBy)
                                                            .coerceIn(0, localOrder.lastIndex)
                                                        if (targetIndex != currentIndex) {
                                                            localOrder = EntryReorder.moved(localOrder, currentIndex, targetIndex)
                                                            dragOffsetPx -= moveBy * heightPx
                                                        }
                                                    }
                                                },
                                                onDragEnd = {
                                                    draggingId = null
                                                    dragOffsetPx = 0f
                                                    persistOrder(localOrder)
                                                },
                                                onDragCancel = {
                                                    draggingId = null
                                                    dragOffsetPx = 0f
                                                },
                                            )
                                        }
                                    }
                                }
                                .let { base ->
                                    // FR-AX-1/FR-OR-2: the TalkBack-accessible alternative to the
                                    // drag gesture above — flagged as a gap at the end of S6 and
                                    // closed here. Same `EntryReorder` arithmetic and the same
                                    // `persistOrder` call the drag gesture's `onDragEnd` uses, so
                                    // there's exactly one "move and persist" implementation behind
                                    // both the gesture and the accessible action.
                                    if (!reorderEnabled) {
                                        base
                                    } else {
                                        base.semantics {
                                            customActions = listOf(
                                                CustomAccessibilityAction(moveUpLabel) {
                                                    val newOrder = EntryReorder.moveUp(localOrder, id)
                                                    if (newOrder != null) {
                                                        localOrder = newOrder
                                                        persistOrder(newOrder)
                                                        true
                                                    } else {
                                                        false
                                                    }
                                                },
                                                CustomAccessibilityAction(moveDownLabel) {
                                                    val newOrder = EntryReorder.moveDown(localOrder, id)
                                                    if (newOrder != null) {
                                                        localOrder = newOrder
                                                        persistOrder(newOrder)
                                                        true
                                                    } else {
                                                        false
                                                    }
                                                },
                                            )
                                        }
                                    }
                                },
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

/**
 * FR-EX-2's reminder banner (`s3_banner` in the Quar design file): an amber dot, "N accounts are
 * not backed up," and an "Export" link, read from the live scene graph's own colors/copy
 * (`#2a2110`/`#5a4515`/`#ffc247`/`#ffd98a` — see [FerrumColors.AmberSurface] etc.). The design
 * file doesn't draw a dismiss control on this banner, but FR-EX-2 explicitly requires one
 * ("dismissible... returns after 30 days") — a small "×" is added here rather than skipping the
 * requirement to stay literal to the mockup.
 */
@Composable
private fun BackupBanner(accountCount: Int, onExport: () -> Unit, onDismiss: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(FerrumColors.AmberSurface)
            .border(1.dp, FerrumColors.AmberBorder, RoundedCornerShape(12.dp))
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(modifier = Modifier.size(8.dp).clip(CircleShape).background(FerrumColors.AmberDot))
        Spacer(modifier = Modifier.size(10.dp))
        Text(
            text = "$accountCount account${if (accountCount == 1) "" else "s"} ${if (accountCount == 1) "is" else "are"} not backed up",
            color = FerrumColors.AmberText,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = "Export",
            color = FerrumColors.AmberDot,
            fontSize = 14.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.clickable(onClick = onExport),
        )
        Spacer(modifier = Modifier.size(14.dp))
        Text(
            text = "✕",
            color = FerrumColors.AmberDot,
            fontSize = 14.sp,
            modifier = Modifier
                .clickable(onClick = onDismiss)
                .semantics { contentDescription = "Dismiss backup reminder" },
        )
    }
    Spacer(modifier = Modifier.height(12.dp))
}

/**
 * FR-OR-1's search field (`s3_search` in the Quar design file: a `#0e131a`-filled, `#1f2833`-
 * bordered 44dp-tall rounded rectangle with a magnifying-glass glyph and "Search accounts"
 * placeholder). The magnifying glass itself isn't one of `assets/`'s exported icons —
 * `assets/README.md` is explicit that this glyph is "a standard system glyph... not a
 * brand-specific asset worth round-tripping through Quar" — so [Icons.Filled.Search] (Material)
 * stands in, matching that guidance rather than hand-drawing or substituting an unrelated asset.
 */
@Composable
private fun SearchField(value: String, onValueChange: (String) -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            // FR-AX-2: a fixed `.height(44.dp)` clipped this row's own placeholder/typed text at
            // the largest system font scale (confirmed by rendering at `fontScale = 2.0` — see
            // this sprint's report) since 15sp text needs more than 44dp once scaled. `heightIn
            // (min = ...)` keeps the normal-scale look identical but lets the row grow instead of
            // clipping when the system font is larger.
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(FerrumColors.Surface)
            .border(1.dp, FerrumColors.Border, RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Filled.Search,
            contentDescription = null,
            tint = FerrumColors.TextTertiary,
            modifier = Modifier.size(18.dp),
        )
        Spacer(modifier = Modifier.size(10.dp))
        Box(modifier = Modifier.weight(1f)) {
            if (value.isEmpty()) {
                Text(text = "Search accounts", color = FerrumColors.TextTertiary, fontSize = 15.sp)
            }
            androidx.compose.foundation.text.BasicTextField(
                value = value,
                onValueChange = onValueChange,
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(color = FerrumColors.TextPrimary, fontSize = 15.sp),
                cursorBrush = androidx.compose.ui.graphics.SolidColor(FerrumColors.Accent),
                modifier = Modifier.fillMaxWidth().semantics { contentDescription = "Search accounts" },
            )
        }
        if (value.isNotEmpty()) {
            Text(
                text = "✕",
                color = FerrumColors.TextTertiary,
                fontSize = 13.sp,
                modifier = Modifier
                    .clickable { onValueChange("") }
                    .semantics { contentDescription = "Clear search" },
            )
        }
    }
}

/** FR-OR-1: "no matches" — distinct from [EmptyCodeList] (no accounts at all vs. none match the query). */
@Composable
private fun NoSearchResults(query: String) {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = "No accounts match “$query”",
            color = FerrumColors.TextSecondary,
            fontSize = 15.sp,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        )
    }
}

/**
 * Where the empty state would be, while the list of accounts has not been read: the core broke
 * the read off, and no read since the unlock has answered. One fixed sentence — the app's one
 * for a call the core broke off — and nothing that says or suggests there are no accounts: no
 * "Add your first account", no mark of a fresh start. The screen's tick reads again every
 * second, and the list takes this text's place the moment a read answers.
 */
@Composable
private fun ListCouldNotBeRead() {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = Core.BROKE_OFF_MESSAGE,
            color = FerrumColors.TextPrimary,
            fontSize = 16.sp,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        )
    }
}

@Composable
private fun EmptyCodeList(onAddAccount: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        // The same animated mark Onboarding/Lock use (`HeroMark`, `assets/lottie/hero-mark.json`)
        // -- this screen never had one at all, flagged by the user directly.
        HeroMark()
        Spacer(modifier = Modifier.height(24.dp))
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
    onOpenDetail: () -> Unit,
    vaultRepository: VaultRepository,
    tick: Long,
    hideUntilTapped: Boolean,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()

    // FR-AC-4: bumped after a successful `generateHotpCode` call so `code` below recomputes
    // immediately, independent of the once-a-second `tick` -- a direct user action (tapping
    // "generate new code") must show its result right away, not after waiting for the next tick
    // like a passive background refresh would. Keyed by entry.id, same as `revealed` below, so a
    // row doesn't inherit another row's nonce if entries are added/removed/reordered.
    var regenerateNonce by remember(entry.id) { mutableIntStateOf(0) }

    // Transient, user-visible failure from a "generate new code" tap (FR-AC-4 is a direct user
    // action, unlike `currentCode`'s passive per-tick fetch above, so its failure must surface --
    // not be silently swallowed by `runCatching { }.getOrNull()`). No dedicated Snackbar/Toast
    // pattern exists anywhere in this codebase yet; this mirrors EntryDetailScreen's own
    // `actionMessage` inline-banner treatment rather than inventing a new one for this one button.
    var generateError by remember(entry.id) { mutableStateOf<String?>(null) }

    // No code to show is the answer to any vault error here — the vault having locked, and the
    // core having broken the call off, included: see [VaultRepository.codeToShow].
    val code = remember(entry.id, tick, regenerateNonce) { vaultRepository.codeToShow(entry.id) }

    // FR-CD-3: "with the option on, no code is rendered until the user taps its row." Reveal
    // state is per-entry (keyed by id, not by tick) so it survives the once-a-second code
    // refresh, and resets to hidden again whenever the setting is freshly turned on for a row
    // that hadn't been tapped yet. Tapping the row — not just the copy button — reveals it,
    // matching FR-CD-3's "its row," and the code itself (never a seed — I2) is still generated
    // in memory regardless of whether it's drawn, so nothing is fetched twice just to reveal it.
    var revealed by remember(entry.id) { mutableStateOf(!hideUntilTapped) }
    val showCode = !hideUntilTapped || revealed

    val grouped = code?.code?.chunked(3)?.joinToString(" ") ?: "------"
    val spacedForA11y = code?.code?.let { CodeAccessibility.digitsContentDescription(it) } ?: "no code"
    val displayedText = if (showCode) grouped else "• • •  • • •"
    val displayedA11y = if (showCode) spacedForA11y else CodeAccessibility.HIDDEN_CODE_CONTENT_DESCRIPTION

    // Current-period seconds-left (TOTP only) -- shared by the time-left text/ring below and by
    // FR-CD-4's next-code eligibility gate just below that.
    //
    // Deliberately a plain `val`, NOT `remember(code, ...)` (that was the actual bug behind the
    // user-reported "countdown freezes permanently" report, confirmed live via logging: `code` is
    // a UniFFI data class with structural equality, and `currentCode()` returns a *value-equal*
    // `FfiCode` for the entire ~30s period it's valid for -- not a new value each tick. A
    // `remember` keyed on it therefore only recomputed once per period, at whatever instant `code`
    // first took that value, and then returned that one stale snapshot for the rest of the period
    // no matter how many times `tick` advanced and recomposed this row -- "New code in Ns" so
    // looked frozen for up to ~30s at a time, jumping to a fresh value only at each period
    // boundary. `EntryDetailScreen`'s equivalent (`CodeCard`) was never affected because it was
    // already a plain `val`, recomputed on every recomposition `tick` forces (see its own
    // `CodeCard` doc comment) -- matching that pattern here, rather than memoizing a cheap
    // computation that needs to re-run every single tick regardless of whether `code` itself
    // changed.
    val secondsLeft = if (code == null || entry.otpType != FfiOtpType.TOTP) {
        null
    } else {
        val now = System.currentTimeMillis() / 1000L
        (code.validUntil.toLong() - now).coerceAtLeast(0)
    }

    val timeLeftText = if (code == null) {
        ""
    } else if (entry.otpType == FfiOtpType.HOTP) {
        "Counter ${entry.counter ?: 0}"
    } else {
        "New code in ${secondsLeft ?: 0}s"
    }

    val timeLeftA11y = if (code == null) {
        ""
    } else if (entry.otpType == FfiOtpType.HOTP) {
        CodeAccessibility.COUNTER_BASED_CONTENT_DESCRIPTION
    } else {
        CodeAccessibility.secondsRemainingContentDescription(secondsLeft ?: 0)
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(if (highlighted) FerrumColors.SurfaceVariant else FerrumColors.Surface)
            .let { base ->
                if (hideUntilTapped && !revealed) {
                    base.clickable(onClickLabel = "Reveal code") { revealed = true }
                } else {
                    // FR-OR-3/FR-OR-4/FR-OR-5: once a code is visible (or hiding is off), tapping
                    // the row opens Entry detail (`s6`) rather than doing nothing — the Copy
                    // button below has its own `IconButton` click target and isn't affected by
                    // this row-level one.
                    base.clickable(onClickLabel = "View account details", onClick = onOpenDetail)
                }
            }
            .padding(horizontal = 16.dp, vertical = 14.dp),
    ) {
        // Direct user request: issuer and account each get their own full-width line now,
        // instead of sharing a column squeezed beside the code block -- a long issuer/account
        // name used to truncate with an ellipsis well before it ran out of the row's actual
        // width. Avatar, code, and the trailing controls move to the row below this text.
        //
        // One line each, cut at the end: a name may be 255 characters, and a row that showed
        // all of it was most of a screen tall. The whole name is on Entry detail, and a screen
        // reader is still given all of it here.
        Text(
            text = entry.issuer ?: entry.account,
            color = FerrumColors.TextPrimary,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = entry.account,
            color = FerrumColors.TextSecondary,
            fontSize = 13.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(modifier = Modifier.height(10.dp))

        Row(verticalAlignment = Alignment.CenterVertically) {
            // Design-fidelity pass: Quar's `s3_row1`..`row5` each start with a 40x40 colored
            // circle holding the issuer's first letter. See [AvatarPalette] (ported from iOS's
            // `CodeRowView.AvatarPalette`) for the per-issuer color.
            val avatarLabel = entry.issuer?.takeIf { it.isNotEmpty() } ?: entry.account
            Box(
                modifier = Modifier.size(40.dp).clip(CircleShape).background(AvatarPalette.color(avatarLabel)),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = (avatarLabel.firstOrNull() ?: '?').uppercaseChar().toString(),
                    color = Color.White,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Spacer(modifier = Modifier.size(14.dp))

            Column {
                Text(
                    text = displayedText,
                    // Design-fidelity pass: Quar's `s3` rows sample the code text as `#e9eef4`
                    // (TextPrimary, white) — accent green is only correct on the Confirm-entry
                    // preview (`s5`), which this row is not. Was `FerrumColors.Accent`.
                    color = FerrumColors.TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                    // Design file (`s3`/`s5`): the code itself is set in "JetBrains Mono" — the
                    // bundled font isn't vendored into this app yet, so the platform monospace
                    // family stands in (same fixed-digit-width intent, not a brand-exact match).
                    fontFamily = FontFamily.Monospace,
                    softWrap = false,
                    overflow = TextOverflow.Clip,
                    modifier = Modifier.semantics { contentDescription = displayedA11y },
                )
                Text(
                    text = timeLeftText,
                    color = FerrumColors.TextSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.semantics { contentDescription = timeLeftA11y },
                )
                // FR-AC-4: a transient, user-visible failure from the "generate new code" tap
                // below -- not auto-dismissed, same as EntryDetailScreen's `actionMessage`, since
                // a brief inline sentence next to the row it's about is clearer than timing its
                // disappearance.
                if (entry.otpType == FfiOtpType.HOTP && generateError != null) {
                    Text(
                        text = generateError ?: "",
                        color = FerrumColors.Danger,
                        fontSize = 10.sp,
                        modifier = Modifier.semantics { contentDescription = generateError ?: "" },
                    )
                }
            }

            Spacer(modifier = Modifier.weight(1f))

        // PRD "Interaction rules": "Time left is shown as a number as well as a ring" — the
        // design file's row (`s3_row1`) draws this as a small dashed-arc ellipse next to the
        // code; FR-AX-2 means it can't be the *only* way time-left is conveyed (the text above
        // already covers that), and per android-platform-security's accessibility guidance this
        // ring is purely decorative (contentDescription = null) since the row's own text already
        // carries the equivalent information for TalkBack.
        if (code != null && entry.otpType == FfiOtpType.TOTP) {
            val periodSecs = (entry.periodSecs ?: 30uL).toLong().coerceAtLeast(1)
            val ringSecondsLeft = (secondsLeft ?: 0L).coerceIn(0, periodSecs)
            val fraction = ringSecondsLeft.toFloat() / periodSecs.toFloat()
            // `padding` before `size` (not after): applied after a fixed `size`, padding insets
            // *into* that already-fixed box on the padded side only (here, width -8dp, height
            // unchanged), turning the circle into a 14x22dp oval -- confirmed live on-device, not
            // just read from the code. Padding first, then size last, keeps the ring a true square
            // regardless of which sides are padded.
            TimeLeftRing(fraction = fraction, modifier = Modifier.padding(start = 8.dp).size(22.dp))
        } else if (entry.otpType == FfiOtpType.HOTP) {
            // FR-AC-4: the counter-advance fix's user-facing trigger -- until now an HOTP entry's
            // code was frozen forever since nothing ever called `generateHotpCode`. Hidden
            // entirely (not just disabled) while the row is masked and not yet revealed
            // ([HotpGenerateGate.canGenerateFromRow]'s own masking gate): FR-CD-3's hide-until-
            // tapped mask must not gain a new way around it via this button.
            val canGenerate = HotpGenerateGate.canGenerateFromRow(entry.otpType, hideUntilTapped, revealed)
            if (canGenerate) {
                IconButton(
                    onClick = {
                        scope.launch {
                            try {
                                vaultRepository.inSession { handle ->
                                    withContext(Dispatchers.IO) { handle.generateHotpCode(entry.id) }
                                }
                                generateError = null
                                regenerateNonce += 1
                            } catch (e: FfiVaultException) {
                                // `null` for a vault that locked meanwhile: nothing is shown.
                                generateError = FfiErrorMessages.forChangeError(e)
                            }
                        }
                    },
                    modifier = Modifier.semantics {
                        contentDescription = "Generate new code for ${entry.issuer ?: entry.account}"
                    },
                ) {
                    Icon(
                        imageVector = Icons.Filled.Refresh,
                        contentDescription = null,
                        tint = FerrumColors.TextSecondary,
                    )
                }
            }
        }

        Spacer(modifier = Modifier.size(8.dp))

        IconButton(
            onClick = { code?.let { onCopy(it.code) } },
            modifier = Modifier.semantics { contentDescription = "Copy code for ${entry.issuer ?: entry.account}" },
        ) {
            androidx.compose.foundation.Image(
                painter = painterResource(R.drawable.ic_copy),
                contentDescription = null,
                colorFilter = FerrumIconTint.onSurface,
            )
        }
        }
    }
}

/**
 * The small countdown ring next to a TOTP code (`s3_row1`'s dashed-arc ellipse in the design
 * file), decreasing clockwise from 12 o'clock as [fraction] (time remaining / period) falls. It
 * only ticks once a second along with the rest of [CodeRow] — no continuous frame-by-frame
 * animation — so it's already a "discrete-step indicator" by construction and needs no separate
 * reduced-motion fallback (android-platform-security's FR-AX-2 guidance).
 */
@Composable
private fun TimeLeftRing(fraction: Float, modifier: Modifier = Modifier) {
    val stroke = Stroke(width = with(androidx.compose.ui.platform.LocalDensity.current) { 2.5.dp.toPx() })
    // Design-fidelity pass: resolved outside the `Canvas` draw lambda (a plain `DrawScope`, not
    // `@Composable`) now that [FerrumColors] reads a CompositionLocal under the hood — it used to
    // be a fixed `val`, callable from anywhere, but a `@Composable` getter isn't.
    val trackColor = FerrumColors.Border
    val progressColor = FerrumColors.Accent
    Canvas(modifier = modifier) {
        drawArc(
            color = trackColor,
            startAngle = -90f,
            sweepAngle = 360f,
            useCenter = false,
            style = stroke,
        )
        drawArc(
            color = progressColor,
            startAngle = -90f,
            sweepAngle = 360f * fraction.coerceIn(0f, 1f),
            useCenter = false,
            style = stroke,
        )
    }
}

/**
 * Ticks once a second so [CodeListScreen] regenerates every visible code (FR-CD-1's "no stale
 * code"). [restartKey] forces a fresh coroutine (and a fresh `counter`, harmless — see the call
 * site's comment) whenever it changes, on top of the usual "restarts if this composable itself
 * leaves and re-enters composition" behavior `LaunchedEffect` already gives a fixed key.
 */
@Composable
private fun LaunchedEffectOneSecondTicker(restartKey: Any? = Unit, onTick: (Long) -> Unit) {
    androidx.compose.runtime.LaunchedEffect(restartKey) {
        com.ferrumsec.authenticator.TickerLoop.run(onTick = onTick)
    }
}
