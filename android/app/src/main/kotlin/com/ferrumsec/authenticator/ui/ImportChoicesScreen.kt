package com.ferrumsec.authenticator.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.ConflictCard
import com.ferrumsec.authenticator.ConflictRow
import com.ferrumsec.authenticator.ImportChoicesController
import com.ferrumsec.authenticator.ImportChoicesCopy
import com.ferrumsec.authenticator.PendingImportChoices
import com.ferrumsec.authenticator.ui.theme.FerrumColors
import uniffi.ferrum_ffi.FfiConflictChoice

/**
 * "Choose which to keep" — the Quar design file's `s10` artboard ("10 Import choices"), read from
 * the scene graph: title bar with Back and the accent "Set all"; a subtitle; one card per
 * account the import asks about (avatar, issuer and name as the code list has them; a "This
 * phone" / "The file" table of exactly the rows the core said differ; a three-way choice,
 * "This phone" by default); and, pinned to the bottom, what the rest of the file will do,
 * "Nothing changes until you import.", and the Import button.
 *
 * It is not a navigation destination. An import screen draws it **in place of itself** for as
 * long as an import it started is waiting ([ImportChoicesController.pending]) — so Back returns
 * to exactly where the import was started, with what that screen keeps (the scanner's running
 * totals; the picked file's screen as it was). It does **not** bring back the pasted list: the
 * paste field is emptied when its import starts, so that no list of secrets sits in a screen's
 * state under the questions (`ImportPlainListScreen`), and after Back the list has to be pasted
 * again. And nothing else can be reached from here: no other screen, and so no call that
 * changes the vault under the questions. The system's back is taken
 * ([BackHandler]) and means the same as the Back control: the import is dropped, nothing is
 * imported, nothing is asked.
 *
 * Everything it shows is in [pending], which the controller holds and a lock drops; this
 * composable keeps nothing but whether the "Set all" menu is open. No secret is on it — a card
 * names an account by what the code list already shows — and it is covered by `FLAG_SECURE`
 * like every screen of the one Activity.
 *
 * A file can raise hundreds of questions: the cards are a lazy list. At a large system font the
 * rows put their label above the two values instead of beside them, so nothing is squeezed.
 */
@Composable
internal fun ImportChoicesScreen(pending: PendingImportChoices, controller: ImportChoicesController) {
    val busy = pending.busy
    var setAllOpen by remember { mutableStateOf(false) }
    // At a large system font the note above the button is five lines, and pinned there with
    // the button it leaves the cards a strip a few lines high to scroll in. So there it is
    // the last thing in the list instead — still directly above the button once the cards have
    // been gone through — and only the button stays pinned.
    val largeText = LocalDensity.current.fontScale > 1.3f
    val note = listOfNotNull(ImportChoicesCopy.forecast(pending.rest), ImportChoicesCopy.NOTHING_CHANGES).joinToString("\n")

    // The system's back is this screen's Back. While the import is being carried out it does
    // nothing (the controller ignores it), like the control.
    BackHandler { controller.back() }

    Surface(modifier = Modifier.fillMaxSize(), color = FerrumColors.Background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(start = 8.dp, end = 12.dp, top = 12.dp, bottom = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = { controller.back() }, enabled = !busy) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = if (busy) FerrumColors.TextTertiary else FerrumColors.TextPrimary,
                    )
                }
                // `s10_title`: "Exo 2 17 600", centred. Two lines at most: at the largest font
                // it does not fit in one beside Back and "Set all", and it is not a name.
                Text(
                    text = ImportChoicesCopy.TITLE,
                    color = FerrumColors.TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f).padding(horizontal = 4.dp),
                )
                Box {
                    // `s10_set_all`: "Exo 2 16 600", `#6cf56a`.
                    TextButton(
                        onClick = { setAllOpen = true },
                        enabled = !busy,
                        modifier = Modifier.semantics { contentDescription = "Set all accounts to the same choice" },
                    ) {
                        Text(
                            text = ImportChoicesCopy.SET_ALL,
                            color = if (busy) FerrumColors.TextTertiary else FerrumColors.Accent,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                        )
                    }
                    DropdownMenu(
                        expanded = setAllOpen,
                        onDismissRequest = { setAllOpen = false },
                        containerColor = FerrumColors.Surface,
                    ) {
                        for (choice in FfiConflictChoice.values()) {
                            DropdownMenuItem(
                                text = { Text(text = ImportChoicesCopy.choiceLabel(choice), color = FerrumColors.TextPrimary) },
                                onClick = {
                                    setAllOpen = false
                                    controller.chooseAll(choice)
                                },
                            )
                        }
                    }
                }
            }

            LazyColumn(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                contentPadding = PaddingValues(start = 24.dp, end = 24.dp, bottom = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                item(contentType = "subtitle") {
                    // `s10_subtitle`: "Exo 2 15 400", `#93a0b0`; 18 above the first card.
                    Text(
                        text = ImportChoicesCopy.subtitle(pending.cards.size),
                        color = FerrumColors.TextSecondary,
                        fontSize = 15.sp,
                        lineHeight = 21.sp,
                        modifier = Modifier.padding(bottom = 6.dp),
                    )
                }
                // By position, with no key of their own: two cards may be about the same
                // entry on the phone, so the entry's id does not tell them apart. One content
                // type for all of them, so a card scrolled away is reused for the next one —
                // a file can raise hundreds of questions.
                itemsIndexed(pending.cards, contentType = { _, _ -> "card" }) { index, card ->
                    ConflictCardView(
                        card = card,
                        choice = pending.choices[index],
                        enabled = !busy,
                        onChoose = { controller.choose(index, it) },
                    )
                }
                if (largeText) {
                    item(contentType = "note") { FooterNote(note, Modifier.padding(top = 4.dp)) }
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth().padding(start = 24.dp, end = 24.dp, top = 12.dp, bottom = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                if (!largeText) {
                    FooterNote(note, Modifier)
                    Spacer(modifier = Modifier.height(24.dp))
                }
                // `s10_import_btn`: 342x54, radius 14, `#6cf56a`; label "Exo 2 17 700", `#04130a`.
                Button(
                    onClick = { controller.confirm() },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FerrumColors.Accent,
                        contentColor = FerrumColors.AccentOnDark,
                    ),
                ) {
                    if (busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp).semantics { contentDescription = "Importing" },
                            color = FerrumColors.Accent,
                            strokeWidth = 2.dp,
                        )
                    } else {
                        Text(text = ImportChoicesCopy.IMPORT, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

/** `s10_note`: "Exo 2 13 400", centred, `#93a0b0` (the secondary text colour); 24 above the button. */
@Composable
private fun FooterNote(text: String, modifier: Modifier) {
    Text(
        text = text,
        color = FerrumColors.TextSecondary,
        fontSize = 13.sp,
        lineHeight = 18.2.sp,
        textAlign = TextAlign.Center,
        modifier = modifier.fillMaxWidth(),
    )
}

/**
 * One account (`s10_card1`): a 16-radius `#0e131a` card with a 1px `#1f2833` outline; avatar,
 * issuer and name; a divider; the two column headers; one row per setting the file offers; the
 * choice.
 *
 * The column the choice would not keep is dimmed: "This phone" dims the file's, "The file" the
 * phone's, "Keep both" neither.
 */
@Composable
private fun ConflictCardView(
    card: ConflictCard,
    choice: FfiConflictChoice,
    enabled: Boolean,
    onChoose: (FfiConflictChoice) -> Unit,
) {
    val phoneDimmed = choice == FfiConflictChoice.USE_FILE
    val fileDimmed = choice == FfiConflictChoice.KEEP_PHONE
    // Beside each other as designed; label above the values once the font is large enough
    // that three columns of a 342-wide card cannot hold a word each.
    val stacked = LocalDensity.current.fontScale > 1.3f

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(FerrumColors.Surface)
            .border(1.dp, FerrumColors.Border, RoundedCornerShape(16.dp))
            .padding(horizontal = 24.dp, vertical = 16.dp),
    ) {
        // The account and its rows are one thing to a screen reader: "Demo Cloud, alex-dev.
        // Digits: this phone 6, the file 8." The choice below is its own group.
        Column(modifier = Modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = card.spoken }) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier.size(36.dp).clip(CircleShape).background(AvatarPalette.color(card.avatarLabel)),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = (card.avatarLabel.firstOrNull() ?: '?').uppercaseChar().toString(),
                        color = Color.White,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                Spacer(modifier = Modifier.size(12.dp))
                // One line each, as on the code list: a name may be 255 characters.
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = card.title,
                        color = FerrumColors.TextPrimary,
                        fontSize = 15.sp,
                        lineHeight = 18.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = card.account,
                        color = FerrumColors.TextSecondary,
                        fontSize = 12.5.sp,
                        lineHeight = 15.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Spacer(modifier = Modifier.height(14.dp))
            Box(modifier = Modifier.fillMaxWidth().height(1.dp).background(FerrumColors.Border))
            Spacer(modifier = Modifier.height(11.dp))

            // `s10_c1_col_phone` / `_file`: "Exo 2 12.5 400", `#93a0b0`.
            Row(modifier = Modifier.fillMaxWidth()) {
                if (!stacked) Spacer(modifier = Modifier.weight(LABEL_COLUMN))
                ColumnHeader(ImportChoicesCopy.THIS_PHONE, Modifier.weight(if (stacked) 1f else PHONE_COLUMN))
                ColumnHeader(ImportChoicesCopy.THE_FILE, Modifier.weight(if (stacked) 1f else FILE_COLUMN))
            }
            for (row in card.rows) {
                SettingRow(row = row, stacked = stacked, phoneDimmed = phoneDimmed, fileDimmed = fileDimmed)
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
        ChoiceTrack(choice = choice, enabled = enabled, stacked = stacked, onChoose = onChoose)
    }
}

@Composable
private fun ColumnHeader(text: String, modifier: Modifier) {
    Text(
        text = text,
        color = FerrumColors.TextSecondary,
        fontSize = 12.5.sp,
        lineHeight = 15.sp,
        modifier = modifier.padding(end = 6.dp),
    )
}

/** `s10_c1_r1_*`: label "Exo 2 13.5 400" `#93a0b0`; values "Exo 2 14 600" `#e9eef4`, `#5c6877` when dimmed. */
@Composable
private fun SettingRow(row: ConflictRow, stacked: Boolean, phoneDimmed: Boolean, fileDimmed: Boolean) {
    val label: @Composable (Modifier) -> Unit = { modifier ->
        Text(text = row.label, color = FerrumColors.TextSecondary, fontSize = 13.5.sp, lineHeight = 17.sp, modifier = modifier)
    }
    val onPhone: @Composable (Modifier) -> Unit = { modifier ->
        Text(
            text = row.onPhone,
            color = when {
                phoneDimmed -> FerrumColors.TextTertiary
                row.phoneHasNone -> FerrumColors.TextSecondary
                else -> FerrumColors.TextPrimary
            },
            fontSize = 14.sp,
            lineHeight = 17.sp,
            fontWeight = if (row.phoneHasNone) FontWeight.Normal else FontWeight.SemiBold,
            // What the user wrote is three lines, then cut (all of it is in what a screen
            // reader is told). A setting is a word or a number, and wraps rather than being cut.
            maxLines = if (row.freeText) 3 else Int.MAX_VALUE,
            overflow = TextOverflow.Ellipsis,
            modifier = modifier.padding(end = 6.dp),
        )
    }
    val inFile: @Composable (Modifier) -> Unit = { modifier ->
        Text(
            text = row.inFile,
            color = when {
                fileDimmed -> FerrumColors.TextTertiary
                row.fileHasNone -> FerrumColors.TextSecondary
                else -> FerrumColors.TextPrimary
            },
            fontSize = 14.sp,
            lineHeight = 17.sp,
            fontWeight = if (row.fileHasNone) FontWeight.Normal else FontWeight.SemiBold,
            maxLines = if (row.freeText) 3 else Int.MAX_VALUE,
            overflow = TextOverflow.Ellipsis,
            modifier = modifier,
        )
    }

    if (stacked) {
        Column(modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
            label(Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth().padding(top = 2.dp)) {
                onPhone(Modifier.weight(1f))
                inFile(Modifier.weight(1f))
            }
        }
    } else {
        // 26 from one row to the next, as in the design.
        Row(modifier = Modifier.fillMaxWidth().padding(top = 9.dp)) {
            label(Modifier.weight(LABEL_COLUMN).padding(end = 8.dp))
            onPhone(Modifier.weight(PHONE_COLUMN))
            inFile(Modifier.weight(FILE_COLUMN))
        }
    }
}

/**
 * `s10_c1_track`: a 40-high, 10-radius `#141b24` track holding the three choices; the chosen one
 * on a 32-high, 8-radius `#0b2212` pill with a 1px `#1c5a2a` outline and `#6cf56a` text, the
 * others `#93a0b0`. A group of three of which one is selected, and said so to a screen reader.
 */
@Composable
private fun ChoiceTrack(choice: FfiConflictChoice, enabled: Boolean, stacked: Boolean, onChoose: (FfiConflictChoice) -> Unit) {
    val track = Modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(10.dp))
        .background(FerrumColors.ChoiceTrack)
        .selectableGroup()
    if (stacked) {
        // At a large font "This phone" does not fit a third of the card without breaking in
        // the middle of a word: the three go one under the other, each on a line of its own.
        Column(modifier = track) {
            for (option in FfiConflictChoice.values()) {
                ChoiceOption(option, option == choice, enabled, Modifier.fillMaxWidth().heightIn(min = 40.dp), onChoose)
            }
        }
    } else {
        Row(
            modifier = track.heightIn(min = 40.dp).height(IntrinsicSize.Min),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            for (option in FfiConflictChoice.values()) {
                ChoiceOption(option, option == choice, enabled, Modifier.weight(1f).fillMaxHeight(), onChoose)
            }
        }
    }
}

/** One of the three: the whole cell takes the tap; the pill is drawn inside it. */
@Composable
private fun ChoiceOption(
    option: FfiConflictChoice,
    selected: Boolean,
    enabled: Boolean,
    modifier: Modifier,
    onChoose: (FfiConflictChoice) -> Unit,
) {
    Box(
        modifier = modifier
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = { onChoose(option) })
            .padding(horizontal = 3.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .clip(RoundedCornerShape(8.dp))
                .then(
                    if (selected) {
                        Modifier
                            .background(FerrumColors.SuccessBackground)
                            .border(1.dp, FerrumColors.SuccessBorder, RoundedCornerShape(8.dp))
                    } else {
                        Modifier
                    },
                )
                .padding(horizontal = 4.dp, vertical = 7.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = ImportChoicesCopy.choiceLabel(option),
                color = if (selected) FerrumColors.Accent else FerrumColors.TextSecondary,
                fontSize = 13.5.sp,
                lineHeight = 18.sp,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
            )
        }
    }
}

// The card's 294-wide table in the design: a 96-wide label column and two 92-wide value columns,
// with 8 and 6 between them.
private const val LABEL_COLUMN = 104f
private const val PHONE_COLUMN = 98f
private const val FILE_COLUMN = 92f
