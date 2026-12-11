package com.ferrumsec.authenticator

import android.content.ComponentName
import android.content.Intent
import android.os.Bundle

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

    /**
     * The link to act on when an Activity instance is *created* — `onCreate`, as opposed to
     * `onNewIntent`, where the intent is by definition new and [otpauthUriOrNull] is enough.
     *
     * `getIntent()` keeps returning the intent that started the task for as long as the task
     * lives, so `onCreate` sees the same link again on every rotation, theme change and restore
     * after process death, and again when the task is reopened from Recents after its Activity
     * finished. Only the first of those is the user opening a link; the rest would bring Confirm
     * entry back for a link they already saved — or already cancelled. So this returns the link
     * only when the Activity is being created for the first time ([savedInstanceState] is `null`)
     * and the system isn't replaying the task's old intent out of history.
     */
    fun launchUriOrNull(intent: Intent?, savedInstanceState: Bundle?): String? {
        if (savedInstanceState != null) return null
        if (intent != null && intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return null
        return otpauthUriOrNull(intent)
    }

    /**
     * The Intent [MainActivity] keeps once `onCreate` has read the one thing it wants from the
     * real one (the `otpauth://` string, via [launchUriOrNull]): the same component and nothing
     * else — no action, no data, no flags, no extras.
     *
     * The Activity is exported, so anything on the device can start it with an Intent of its own
     * making, and other code reads `activity.intent` long after `onCreate`. In particular the
     * Navigation library calls `handleDeepLink(activity.intent)` every time a new controller is
     * given its graph, and honours an extra named `android-support-nav:controller:deepLinkIds`
     * as "go to these destinations". This app builds a new controller after every unlock, so
     * one crafted launch Intent chose the screen each session opened on — the plain-text export
     * instead of the code list, say — for as long as the Activity lived. Replacing the Intent
     * leaves nothing for any later reader to act on. It has to happen on *every* creation: a
     * re-created Activity is handed the original Intent again.
     */
    fun bareIntent(component: ComponentName?): Intent = Intent().setComponent(component)
}
