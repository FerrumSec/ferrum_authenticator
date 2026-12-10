package com.ferrumsec.authenticator

import android.content.Intent

/**
 * FR-AC-7's intent-reading logic, pulled out of [MainActivity] as a plain function so it's
 * directly unit-testable (constructing a real [Intent] needs no Activity/emulator UI, just the
 * Android `Intent`/`Uri` classes) rather than only exercisable by driving a whole Activity.
 *
 * Deliberately returns the URI's raw string and nothing else — this never inspects *what's in* the
 * URI (I3; only `core/ffi`'s `parseOtpauth` does that, in [ui.FerrumApp]'s own effect).
 */
object DeepLinkIntents {

    /**
     * The `otpauth://` string carried by `intent`, or `null` if `intent` isn't an
     * [Intent.ACTION_VIEW] with data — including this app's own ordinary `MAIN`/`LAUNCHER` cold
     * -start intent, which must not be mistaken for a deep link.
     */
    fun otpauthUriOrNull(intent: Intent?): String? {
        if (intent?.action != Intent.ACTION_VIEW) return null
        return intent.data?.toString()
    }
}
