package com.ferrumsec.authenticator.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import com.ferrumsec.authenticator.OwnPickerAutoLock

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
 * Every picker launch in the app goes through here and nothing else does, so the two halves of
 * the bracket can't be separated or borrowed. (The camera-permission dialog doesn't need it: it
 * is drawn over this app, which stays started.)
 */
internal class OwnPickerLauncher<I>(
    private val launcher: ActivityResultLauncher<I>,
    private val autoLock: OwnPickerAutoLock,
) {
    fun launch(input: I) {
        autoLock.pickerLaunching()
        try {
            launcher.launch(input)
        } catch (e: Exception) {
            // No picker opened (e.g. no app on the device can handle the request), so no result
            // will ever arrive to end the round trip — end it here rather than leave it pending.
            autoLock.pickerReturned()
            throw e
        }
    }
}

/** [rememberLauncherForActivityResult] for one of the app's own pickers — see [OwnPickerLauncher]. */
@Composable
internal fun <I, O> rememberOwnPickerLauncher(
    contract: ActivityResultContract<I, O>,
    autoLock: OwnPickerAutoLock,
    onResult: (O) -> Unit,
): OwnPickerLauncher<I> {
    val currentOnResult by rememberUpdatedState(onResult)
    val currentAutoLock by rememberUpdatedState(autoLock)
    val launcher = rememberLauncherForActivityResult(contract) { result ->
        currentAutoLock.pickerReturned()
        currentOnResult(result)
    }
    return remember(launcher, autoLock) { OwnPickerLauncher(launcher, autoLock) }
}
