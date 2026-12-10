package com.ferrumsec.authenticator

import javax.crypto.Cipher

/**
 * The pure AES/GCM wrap/unwrap byte-math behind [VaultKeyManager]'s solution to "the key-bytes
 * problem": `core/ffi`'s `VaultHandle` needs 32 raw vault-key bytes, but the AndroidKeyStore key
 * in [VaultKeyStore] can never export its own raw bytes (I5) — only hand back an authenticated
 * [Cipher]. So a random 32-byte vault key is generated once, wrapped (AES/GCM-encrypted) under
 * that Keystore key, and only the ciphertext + IV are persisted; every later unlock unwraps them
 * back into the same 32 bytes.
 *
 * This is factored out, separate from anything that drives [androidx.biometric.BiometricPrompt],
 * specifically so it can be exercised in an instrumented test against a real, hardware-backed
 * `Cipher` without needing a live human tap or a virtual-fingerprint enrollment (the same
 * limitation `VaultKeyStoreInstrumentedTest` already documents) — see
 * `VaultKeyWrappingInstrumentedTest`, which authenticates the Keystore key via a device PIN
 * (`adb shell locksettings set-pin`, which Android's Gatekeeper treats as an authentication event
 * in its own right) and then calls these two functions directly against real `Cipher` instances.
 */
object VaultKeyWrapping {

    data class WrappedVaultKey(val iv: ByteArray, val ciphertext: ByteArray)

    /** `cipher` must already be `Cipher.ENCRYPT_MODE`-initialized (and authenticated, in production). */
    fun wrap(cipher: Cipher, keyBytes: ByteArray): WrappedVaultKey {
        val ciphertext = cipher.doFinal(keyBytes)
        // AES/GCM in ENCRYPT_MODE generates a fresh random IV at init() time; Cipher.getIV()
        // reports it back so it can be persisted alongside the ciphertext (DECRYPT_MODE needs
        // the exact same IV to unwrap later).
        return WrappedVaultKey(iv = cipher.iv, ciphertext = ciphertext)
    }

    /**
     * `cipher` must already be `Cipher.DECRYPT_MODE`-initialized with a `GCMParameterSpec` built
     * from `wrapped.iv` (and authenticated, in production). Returns the original 32 raw vault-key
     * bytes.
     */
    fun unwrap(cipher: Cipher, wrapped: WrappedVaultKey): ByteArray {
        return cipher.doFinal(wrapped.ciphertext)
    }
}
