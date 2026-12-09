package com.ferrum.authenticator

import uniffi.ferrum_ffi.FfiParseException

/**
 * Maps every [FfiParseException] variant to a distinct, specific, user-facing message (FR-AC-1:
 * "an unreadable or foreign QR shows a specific error and saves nothing" — not one generic
 * failure for every cause). Shared by the QR-scan path ([uniffi.ferrum_ffi.parseOtpauth]) and the
 * manual-entry path ([uniffi.ferrum_ffi.validateManualEntry]), since both throw this same type.
 *
 * Deliberately does **not** interpolate any exception's `v1` diagnostic payload into the returned
 * string, and this is a correctness requirement, not a style choice: those payloads can carry
 * fragments of the attempted URI or secret text (e.g. [FfiParseException.InvalidSecret]'s `v1` is
 * the very text the user typed or scanned as a secret) — surfacing them in UI text (which Android
 * can keep in view hierarchies, accessibility trees, or crash/ANR snapshots) or logging them would
 * risk invariant I2 ("seeds never leave via a path other than add/import/export/show-QR"). Every
 * message below is a fixed string per variant instead.
 */
object FfiErrorMessages {

    fun forParseError(error: FfiParseException): String = when (error) {
        is FfiParseException.Malformed ->
            "This QR code isn't a valid otpauth:// link."
        is FfiParseException.WrongScheme ->
            "This QR code uses a different link type Ferrum doesn't support."
        is FfiParseException.UnsupportedType ->
            "This account type isn't supported yet."
        is FfiParseException.MissingLabel ->
            "This code is missing an account name."
        is FfiParseException.MissingSecret ->
            "This code is missing its secret key."
        is FfiParseException.InvalidSecret ->
            "The secret key isn't valid Base32 text."
        is FfiParseException.EmptySecret ->
            "The secret key is empty."
        is FfiParseException.InvalidAlgorithm ->
            "This code uses an algorithm Ferrum doesn't support."
        is FfiParseException.InvalidDigitsValue ->
            "The number of digits isn't valid."
        is FfiParseException.DigitsOutOfRange ->
            "Codes must be 6 to 8 digits."
        is FfiParseException.InvalidPeriodValue ->
            "The time period isn't valid."
        is FfiParseException.PeriodOutOfRange ->
            "The time period is out of the supported range."
        is FfiParseException.MissingCounter ->
            "This HOTP code is missing its counter value."
        is FfiParseException.InvalidCounterValue ->
            "The counter value isn't valid."
    }
}
