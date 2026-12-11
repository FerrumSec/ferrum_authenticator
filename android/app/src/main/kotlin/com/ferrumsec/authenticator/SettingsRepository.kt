package com.ferrumsec.authenticator

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/** FR-ST-1's "appearance" choice. [SYSTEM] follows the OS light/dark setting (the existing default). */
enum class AppearanceMode(val label: String) {
    SYSTEM("System"),
    LIGHT("Light"),
    DARK("Dark"),
}

/** One discrete clipboard-clear duration shown in Settings, per FR-CD-2/FR-ST-1. */
data class ClipboardClearOption(val seconds: Int, val label: String)

val ClipboardClearOptions = listOf(
    ClipboardClearOption(15, "After 15 s"),
    ClipboardClearOption(30, "After 30 s"),
    ClipboardClearOption(60, "After 60 s"),
    ClipboardClearOption(120, "After 2 min"),
)

/**
 * Backs the Settings screen (`s9` in the Quar design file) and FR-ST-1: lock timing, hidden
 * codes, clipboard expiry, and appearance, "each taking effect without a restart." Every property
 * is a Compose [mutableStateOf] backed by `SharedPreferences` — reading one inside a `@Composable`
 * subscribes it to recomposition, so flipping a setting here is visible everywhere it's read on
 * the very next frame, with no process restart and no manual event bus (FR-ST-1's actual
 * requirement). Persistence is synchronous-looking (`apply()`, which is itself async-to-disk but
 * immediate in memory) so a setting survives the app being killed in the background.
 *
 * This holds no secret material (I2/I5 don't apply here) — just small enums/ints/booleans.
 *
 * Each property's backing state is a private, underscore-prefixed `var` with a public read-only
 * getter, rather than `var x by mutableStateOf(...) private set` — the latter also generates a
 * public `setX(...)` JavaBean accessor at the JVM level (Kotlin property setters follow that
 * naming convention regardless of Kotlin-level visibility), which collided with this class's own
 * explicitly-named `setX(value)` mutator functions below ("platform declaration clash", a compile
 * error, not a style choice).
 */
class SettingsRepository(context: Context, prefsName: String = PREFS_NAME) {

    private val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    private var _autoLockTiming: AutoLockTiming by mutableStateOf(
        runCatching { AutoLockTiming.valueOf(prefs.getString(KEY_AUTO_LOCK, null) ?: "") }
            .getOrDefault(AutoLockTiming.IMMEDIATELY),
    )
    val autoLockTiming: AutoLockTiming get() = _autoLockTiming

    /** FR-CD-3: codes hidden until their row is tapped. Default off (codes visible immediately). */
    private var _hideCodesUntilTapped: Boolean by mutableStateOf(prefs.getBoolean(KEY_HIDE_CODES, false))
    val hideCodesUntilTapped: Boolean get() = _hideCodesUntilTapped

    private var _clipboardClearSeconds: Int by mutableStateOf(prefs.getInt(KEY_CLIPBOARD_SECONDS, 60))
    val clipboardClearSeconds: Int get() = _clipboardClearSeconds

    private var _appearanceMode: AppearanceMode by mutableStateOf(
        runCatching { AppearanceMode.valueOf(prefs.getString(KEY_APPEARANCE, null) ?: "") }
            .getOrDefault(AppearanceMode.SYSTEM),
    )
    val appearanceMode: AppearanceMode get() = _appearanceMode

    /**
     * FR-EX-2: unix-seconds timestamp of the last *successful* [uniffi.ferrum_ffi.VaultHandle
     * .exportToPassphrase] call, or `null` if this device has never exported. The Export screen
     * sets this; the Code list's backup banner and the Settings "Export backup" row both read it
     * (the latter via `VaultHandle.hasChangedSince`, not stored here — this is purely "when did
     * export last succeed").
     */
    private var _lastExportTimestamp: Long? by mutableStateOf(
        prefs.getLong(KEY_LAST_EXPORT, NO_TIMESTAMP).takeIf { it != NO_TIMESTAMP },
    )
    val lastExportTimestamp: Long? get() = _lastExportTimestamp

    /**
     * FR-EX-2: unix-seconds timestamp of the last time the user dismissed the backup banner, or
     * `null` if never dismissed. [BackupBannerPolicy] is what actually decides "reappears after
     * 30 days" from this value — this property is just its persisted input.
     */
    private var _lastBannerDismissedTimestamp: Long? by mutableStateOf(
        prefs.getLong(KEY_LAST_BANNER_DISMISSED, NO_TIMESTAMP).takeIf { it != NO_TIMESTAMP },
    )
    val lastBannerDismissedTimestamp: Long? get() = _lastBannerDismissedTimestamp

    fun setAutoLockTiming(value: AutoLockTiming) {
        _autoLockTiming = value
        prefs.edit().putString(KEY_AUTO_LOCK, value.name).apply()
    }

    fun setHideCodesUntilTapped(value: Boolean) {
        _hideCodesUntilTapped = value
        prefs.edit().putBoolean(KEY_HIDE_CODES, value).apply()
    }

    fun setClipboardClearSeconds(value: Int) {
        _clipboardClearSeconds = value
        prefs.edit().putInt(KEY_CLIPBOARD_SECONDS, value).apply()
    }

    fun setAppearanceMode(value: AppearanceMode) {
        _appearanceMode = value
        prefs.edit().putString(KEY_APPEARANCE, value.name).apply()
    }

    fun setLastExportTimestamp(value: Long) {
        _lastExportTimestamp = value
        prefs.edit().putLong(KEY_LAST_EXPORT, value).apply()
    }

    fun setLastBannerDismissedTimestamp(value: Long) {
        _lastBannerDismissedTimestamp = value
        prefs.edit().putLong(KEY_LAST_BANNER_DISMISSED, value).apply()
    }

    /**
     * Forgets when a backup was last exported and when its reminder was last dismissed. Both
     * are facts about one particular vault; when that vault is erased, "backed up on …" would be
     * a false statement about whatever replaces it (FR-EX-2). Preferences proper — lock timing,
     * appearance, clipboard — are the user's, not the vault's, and stay.
     */
    fun clearBackupHistory() {
        _lastExportTimestamp = null
        _lastBannerDismissedTimestamp = null
        // Synchronous: the erase removes these before it removes the vault file, and "before"
        // has to mean on disk.
        prefs.edit().remove(KEY_LAST_EXPORT).remove(KEY_LAST_BANNER_DISMISSED).commit()
    }

    companion object {
        internal const val PREFS_NAME = "ferrum_settings_prefs"
        private const val KEY_AUTO_LOCK = "auto_lock_timing"
        private const val KEY_HIDE_CODES = "hide_codes_until_tapped"
        private const val KEY_CLIPBOARD_SECONDS = "clipboard_clear_seconds"
        private const val KEY_APPEARANCE = "appearance_mode"
        private const val KEY_LAST_EXPORT = "last_export_timestamp"
        private const val KEY_LAST_BANNER_DISMISSED = "last_banner_dismissed_timestamp"

        /** Sentinel for "never set" — `SharedPreferences.getLong` has no nullable form. */
        private const val NO_TIMESTAMP = -1L
    }
}
