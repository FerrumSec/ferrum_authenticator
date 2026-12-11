package com.ferrumsec.authenticator

import javax.crypto.AEADBadTagException
import uniffi.ferrum_ffi.FfiVaultException

/**
 * Why a vault that is on this phone can never be opened on it again.
 *
 * The vault file is encrypted under a random vault key; that key is stored only *wrapped* under
 * a key that lives in the Android Keystore and never leaves it (I5). Lose the Keystore key and
 * the wrapped blob is noise, and the vault with it — there is, by design, no other copy and no
 * recovery (the PRD: "export is the only backup"). The platform takes the Keystore key away in
 * two ordinary situations:
 *
 * - the phone's screen lock is removed (the key requires user authentication, so the platform
 *   destroys or invalidates it; setting a screen lock again does not bring it back);
 * - the app's data arrives on a phone it was not created on (a restore or phone-to-phone
 *   transfer copies files, never Keystore keys).
 *
 * The app used to answer both with "Unlock failed. Try again." for ever — and, when the key's
 * alias was simply missing, by silently generating a *new* key on the way to the prompt, so that
 * even the failure looked like a wrong fingerprint. Naming the state is what lets the Lock
 * screen tell the truth and offer the one thing that can still be done: erase and start over.
 *
 * **Being named here is what allows that erase, so the bar is deliberately high.** Each value
 * is a fact the platform or the core reported, not an inference from "it failed" — and not an
 * inference from a call that did not answer either. Which answers count as the platform
 * reporting something is spelled out where they are read: [DeviceVaultFacts] (three-valued
 * readings; an unknown one never yields a value from here), [KeystoreKeyReading] (what the
 * Keystore's `null` and its exceptions mean on each Android version) and
 * [VaultKeyManager.readWrappedKey] (what a preferences file that yields nothing means).
 */
enum class VaultUnopenable {
    /**
     * There is a vault on this phone but nothing that can unlock it: the platform reported that
     * the Keystore key does not exist, or the vault file is here and the wrapped key's file,
     * positively, is not.
     */
    KEY_MISSING,

    /** The platform reports the Keystore key permanently invalidated. */
    KEY_INVALIDATED,

    /**
     * The user authenticated and a Keystore key was used — and it is not the key this vault was
     * sealed with: the wrapped blob failed its authentication tag, or the core rejected the
     * unwrapped key against the vault file. Reached only *after* a successful authentication.
     */
    KEY_MISMATCH,
}

/**
 * Thrown on the unlock path when the vault is [VaultUnopenable]. Carries the reason and nothing
 * else — its message is fixed text and is never shown (I2).
 */
class VaultUnopenableException(val reason: VaultUnopenable) : Exception("The vault cannot be opened on this device.")

/**
 * What an *attempt* can prove, as plain functions, so the line between "permanent" and "try
 * again" can be tested without a Keystore or a prompt. (What can be seen without an attempt is
 * [DeviceVaultFacts.assessment].) Everything not named here stays "try again": a cancelled
 * prompt, a wrong finger, a lockout, a hardware error, an I/O error, a file from a newer
 * version of the app, and anything nobody anticipated. None of those may ever lead to an offer
 * to erase.
 */
object UnlockFailures {

    /**
     * A failure of the unwrap itself — `Cipher.doFinal` on the wrapped blob — which only runs
     * once the prompt has succeeded. A bad authentication tag means this Keystore key did not
     * produce this blob. Anything else (the platform reporting "user not authenticated", an
     * I/O-flavoured Keystore error) is not a statement about the key and stays "try again".
     */
    fun afterAuthenticatedUnwrap(failure: Exception): VaultUnopenable? =
        if (failure is AEADBadTagException) VaultUnopenable.KEY_MISMATCH else null

    /**
     * The core's verdict on opening the vault file with the unwrapped key. Only
     * [FfiVaultException.Tampered] — the file's authenticated decryption failed under this key —
     * is permanent. `Io` may pass; `UnsupportedVersion` is a vault a newer build of the app can
     * still open; `Malformed` and the rest say the file could not even be tried. None of those
     * is "this key will never open this vault".
     */
    fun afterOpeningWith(failure: FfiVaultException): VaultUnopenable? =
        if (failure is FfiVaultException.Tampered) VaultUnopenable.KEY_MISMATCH else null
}
