package com.ferrumsec.authenticator.ui

import android.provider.Settings
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.airbnb.lottie.compose.LottieAnimation
import com.airbnb.lottie.compose.LottieCompositionSpec
import com.airbnb.lottie.compose.LottieConstants
import com.airbnb.lottie.compose.animateLottieCompositionAsState
import com.airbnb.lottie.compose.rememberLottieComposition

/**
 * The animated Ferrum Authenticator mark (`assets/lottie/hero-mark.json`), shared by the
 * Onboarding and Lock screens per `assets/README.md` — driven by `lottie-compose`
 * (`com.airbnb.android:lottie-compose`), not reimplemented natively, per `quar-design-source`.
 *
 * Checks `Settings.Global.ANIMATOR_DURATION_SCALE` (android-platform-security's accessibility
 * guidance, FR-AX-2): a user who has turned off system animations gets a static frame instead of
 * the looping animation.
 */
@Composable
fun HeroMark(modifier: Modifier = Modifier.size(182.dp)) {
    val context = LocalContext.current
    val reduceMotion = remember(context) {
        Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
    }

    val composition by rememberLottieComposition(LottieCompositionSpec.Asset("lottie/hero-mark.json"))

    if (reduceMotion) {
        LottieAnimation(composition = composition, progress = { 0f }, modifier = modifier)
    } else {
        val progress by animateLottieCompositionAsState(
            composition = composition,
            iterations = LottieConstants.IterateForever,
        )
        LottieAnimation(composition = composition, progress = { progress }, modifier = modifier)
    }
}
