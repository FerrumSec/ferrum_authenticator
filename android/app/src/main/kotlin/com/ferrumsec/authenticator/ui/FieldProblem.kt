package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ferrumsec.authenticator.ui.theme.FerrumColors

/**
 * What a text field shows, and says, while what is in it cannot be saved — over its length
 * limit, mostly (`FieldLimits`). Two halves, used together by every such field:
 *
 * - [FieldProblemText], directly under the field, in the colour the app's inline validation
 *   already uses (`Warning`). It is a live region: TalkBack reads it out when it appears,
 *   without the user having to go looking for why the button below went grey.
 * - [fieldProblem] on the field itself, so that TalkBack, landing on the field, says what is
 *   wrong with it in these words rather than Material's own "Invalid input".
 *
 * The message is one of `FieldLimits`' fixed sentences. Nothing of what was typed is in it.
 */
@Composable
internal fun FieldProblemText(problem: String) {
    Text(
        text = problem,
        color = FerrumColors.Warning,
        fontSize = 13.sp,
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 4.dp, top = 4.dp, end = 4.dp)
            .semantics { liveRegion = LiveRegionMode.Polite },
    )
}

/** Marks a text field as holding something that cannot be saved, with [problem] as the reason. */
internal fun Modifier.fieldProblem(problem: String?): Modifier =
    if (problem == null) this else semantics { error(problem) }
