package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiAlgorithm

/**
 * An algorithm as a person reads it — "SHA-1", "SHA-256", "SHA-512" — on every screen that
 * shows one: the manual-entry choice, Confirm entry, Entry detail's parameters, and the rows of
 * an import that asks. (The generated enum's own `name` is "SHA1", which two of them used to
 * show while the other two wrote the hyphen.)
 */
val FfiAlgorithm.displayName: String
    get() = when (this) {
        FfiAlgorithm.SHA1 -> "SHA-1"
        FfiAlgorithm.SHA256 -> "SHA-256"
        FfiAlgorithm.SHA512 -> "SHA-512"
    }
