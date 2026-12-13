package com.ferrumsec.authenticator

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * FR-LK-5 for export: **every export is authorised by its own authentication**, asked for at the
 * moment the user taps the export button and before anything is sealed, generated or written.
 *
 * The export screens used to authenticate once, when the screen opened. After that the button
 * could be tapped any number of times — including, inside a 1- or 5-minute auto-lock window, by
 * whoever had picked the phone up since. Asking on entry *and* per export would prompt twice
 * for the ordinary single export, so the on-entry prompt is gone: the screens themselves show
 * nothing secret (a passphrase form, a warning, a format choice), and what the requirement
 * protects is the act.
 *
 * Same shape as [EntryDetailActions]' delete and show-QR — "authenticate, then act" with the
 * authenticator injected — so the ordering is testable without a live
 * [androidx.biometric.BiometricPrompt]. Each function returns `null` when the authentication
 * was refused or cancelled, in which case the vault handle is never touched. The handle's own
 * work runs on [Dispatchers.IO]; nothing here interprets what it returns (I3).
 */
object ExportActions {

    /** Fixed text for an export that was not authorised (I2: no platform error string). */
    const val NOT_CONFIRMED_MESSAGE = "Your identity wasn't confirmed, so nothing was exported."

    /** FR-EX-1: the encrypted `.ferrumvault` backup, sealed under [passphrase]. */
    suspend fun sealEncrypted(
        handle: VaultHandleInterface,
        passphrase: String,
        authenticate: suspend () -> Boolean,
    ): ByteArray? {
        if (!authenticate()) return null
        return withContext(Dispatchers.IO) { handle.exportToPassphrase(passphrase) }
    }

    /** FR-EX-3: every account as an `otpauth://` line — every seed, in the clear. */
    suspend fun plainOtpauthList(handle: VaultHandleInterface, authenticate: suspend () -> Boolean): ByteArray? {
        if (!authenticate()) return null
        return withContext(Dispatchers.IO) { handle.exportOtpauthList() }.toByteArray(Charsets.UTF_8)
    }

    /** FR-EX-3: the Credential Exchange (CXF 1.0) file — likewise unprotected. */
    suspend fun plainCxf(handle: VaultHandleInterface, authenticate: suspend () -> Boolean): ByteArray? {
        if (!authenticate()) return null
        return withContext(Dispatchers.IO) { handle.exportCxf() }.data
    }
}
