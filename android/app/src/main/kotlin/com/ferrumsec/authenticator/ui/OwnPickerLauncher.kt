package com.ferrumsec.authenticator.ui

import android.content.ActivityNotFoundException
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import com.ferrumsec.authenticator.OwnPickerAutoLock

/**
 * What became of a request to open one of the app's own pickers. Anything but [LAUNCHED] means
 * no picker is coming and no result ever will: the screen must drop whatever it was holding for
 * the picker (an export's bytes are wiped, not just forgotten) and show [failureMessage].
 */
internal enum class PickerLaunch(val failureMessage: String?) {
    LAUNCHED(null),

    /**
     * The app was no longer in front, or the vault was no longer open, by the time the picker
     * was due to open — typically the user left during an export's key derivation.
     */
    INTERRUPTED("That was interrupted before the file picker could open. Nothing was read or saved — try again."),

    /** The device has no activity that can show the picker. */
    NO_PICKER("No app on this device can show the file picker, so files can't be opened or saved here."),
}

/**
 * How this app opens a system document picker — "choose a file to import", "choose where to save
 * the backup".
 *
 * The picker is another app's full-screen activity, so to auto-lock (FR-LK-2) opening it is
 * indistinguishable from the user leaving: under the default "Immediately" setting the vault was
 * locked about 700 ms after the picker appeared, and the import or export that had opened it
 * came back to a closed vault. This launcher brackets the round trip with [OwnPickerAutoLock]:
 * [launch] says "one of our own pickers is opening" immediately before it opens, and the result
 * callback says "it's back" before the screen's own handler runs. What that buys — no lock on
 * the way out, a lock on the way back only after five minutes away — is
 * [com.ferrumsec.authenticator.AutoLockPolicy]'s decision, not this class's.
 *
 * Because that mark *suspends auto-lock*, [launch] refuses to set it unless a picker can
 * actually be about to appear:
 *
 * - **The host Activity must be resumed.** Not every launch comes straight from a tap: an export
 *   launches its save picker after a key derivation. If the user presses Home during the
 *   derivation, it can finish — and reach `launch` — in the ~700 ms before the app is reported
 *   as backgrounded. The system silently drops a `startActivityForResult` from an app that is
 *   no longer in front, so no picker would open and no result would ever clear the mark; the
 *   background event would then see the mark, not lock, and leave the vault open for up to the
 *   five-minute grace. The check is on the *Activity*, not on the destination's own lifecycle:
 *   a destination is not RESUMED until its enter animation ends, and a row tapped during that
 *   animation is a perfectly good tap.
 * - **The vault must be open.** There is nothing to import into or export from otherwise.
 *
 * Refused, it neither marks nor launches, and says so ([PickerLaunch.INTERRUPTED]).
 *
 * Every picker launch in the app goes through here and nothing else does, so the two halves of
 * the bracket can't be separated or borrowed. (The camera-permission dialog doesn't need it: it
 * is drawn over this app, which stays started.)
 */
internal class OwnPickerLauncher<I>(
    private val launcher: ActivityResultLauncher<I>,
    private val autoLock: OwnPickerAutoLock,
    private val isHostResumed: () -> Boolean,
) {
    fun launch(input: I): PickerLaunch {
        if (!isHostResumed() || !autoLock.isVaultOpen) return PickerLaunch.INTERRUPTED

        autoLock.pickerLaunching()
        try {
            launcher.launch(input)
        } catch (e: ActivityNotFoundException) {
            // No picker opened, so no result will ever arrive to end the round trip — end it
            // here rather than leave auto-lock suspended, and tell the screen in its own terms.
            autoLock.pickerReturned()
            return PickerLaunch.NO_PICKER
        } catch (e: Exception) {
            autoLock.pickerReturned()
            throw e
        }
        return PickerLaunch.LAUNCHED
    }
}

/**
 * The other end of the round trip: ends it for auto-lock, then hands [result] to the screen —
 * unless the vault has locked in the meantime, in which case the result is *dropped* and
 * [onDropped] runs instead.
 *
 * A result can arrive over a locked vault when the user sat in the picker past the five-minute
 * grace: coming back locks first, and the platform delivers the picker's result straight after,
 * before the Lock screen has replaced the screen that was waiting for it. Handing it over would
 * write an export — the plain-text one included — after the lock, or run an import against a
 * closed vault. [onDropped] is where a screen wipes what it was holding for the picker.
 */
internal fun <O> deliverOwnPickerResult(
    autoLock: OwnPickerAutoLock,
    result: O,
    onResult: (O) -> Unit,
    onDropped: () -> Unit,
) {
    autoLock.pickerReturned()
    if (autoLock.isVaultOpen) {
        onResult(result)
    } else {
        onDropped()
    }
}

/**
 * [rememberLauncherForActivityResult] for one of the app's own pickers — see [OwnPickerLauncher]
 * for the launch side and [deliverOwnPickerResult] for the result side.
 *
 * @param onResultDropped called instead of [onResult] when the picker's result arrived after
 *   the vault had locked; wipe anything held for the picker here.
 */
@Composable
internal fun <I, O> rememberOwnPickerLauncher(
    contract: ActivityResultContract<I, O>,
    autoLock: OwnPickerAutoLock,
    onResultDropped: () -> Unit = {},
    onResult: (O) -> Unit,
): OwnPickerLauncher<I> {
    val currentOnResult by rememberUpdatedState(onResult)
    val currentOnResultDropped by rememberUpdatedState(onResultDropped)
    val currentAutoLock by rememberUpdatedState(autoLock)
    val launcher = rememberLauncherForActivityResult(contract) { result ->
        deliverOwnPickerResult(currentAutoLock, result, currentOnResult, currentOnResultDropped)
    }
    // The Activity that owns the result registry is the one that will start the picker; it is
    // also a LifecycleOwner. If it somehow isn't, nothing is ever "resumed" and nothing launches.
    val host = LocalActivityResultRegistryOwner.current as? LifecycleOwner
    return remember(launcher, autoLock, host) {
        OwnPickerLauncher(launcher, autoLock) {
            host?.lifecycle?.currentState?.isAtLeast(Lifecycle.State.RESUMED) == true
        }
    }
}
