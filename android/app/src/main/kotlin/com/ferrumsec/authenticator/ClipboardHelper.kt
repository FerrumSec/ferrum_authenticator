package com.ferrumsec.authenticator

import android.content.ClipData
import android.content.ClipDescription
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.getSystemService

/**
 * FR-CD-2: one-tap copy, sensitive-flagged where the OS supports it, expiring after a configured
 * timeout. Android's `ClipboardManager` has no built-in expiry — this implements it with a
 * `Handler.postDelayed` check, per `android-platform-security`'s guidance, that only clears the
 * clipboard if it *still* holds the code this class put there (the user may have copied something
 * else in the meantime).
 *
 * S4/FR-ST-1: the clear delay is now a parameter, not hardcoded — [SettingsRepository
 * .clipboardClearSeconds] supplies it, so changing the Settings screen's "Clear clipboard" row
 * takes effect on the very next copy, with no restart.
 */
object ClipboardHelper {

    /** The original S3 default, kept as this function's fallback when no duration is specified. */
    const val CLEAR_AFTER_MILLIS = 60_000L

    private const val CLIP_LABEL = "Ferrum code"

    private val mainHandler = Handler(Looper.getMainLooper())

    /**
     * Copies [code] (a generated OTP code, never a secret — I2) to the clipboard, flags it
     * sensitive on API 33+ (suppresses the system's clipboard-preview UI), and schedules a clear
     * after [clearAfterMillis] (defaults to [CLEAR_AFTER_MILLIS]; callers should pass the
     * user-configured [SettingsRepository.clipboardClearSeconds] instead).
     */
    fun copyCode(context: Context, code: String, clearAfterMillis: Long = CLEAR_AFTER_MILLIS) {
        val clipboard = context.getSystemService<android.content.ClipboardManager>() ?: return
        val clip = ClipData.newPlainText(CLIP_LABEL, code)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = android.os.PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }

        clipboard.setPrimaryClip(clip)

        mainHandler.postDelayed({ clearIfStillOurs(context, code) }, clearAfterMillis)
    }

    private fun clearIfStillOurs(context: Context, code: String) {
        val clipboard = context.getSystemService<android.content.ClipboardManager>() ?: return
        val current = clipboard.primaryClip
        val currentText = current?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        if (currentText == code) {
            // Overwrite with an empty clip rather than leaving the stale code in place; the user
            // may have copied something else already, in which case currentText != code and this
            // branch is skipped entirely, matching android-platform-security's guidance.
            clipboard.setPrimaryClip(ClipData.newPlainText(CLIP_LABEL, ""))
        }
    }
}
