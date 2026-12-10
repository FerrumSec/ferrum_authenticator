package com.ferrumsec.authenticator

import android.content.Context
import android.util.Base64
import androidx.fragment.app.FragmentActivity
import java.security.SecureRandom

/**
 * Solves "the key-bytes problem" from this sprint's brief: `core/ffi`'s `VaultHandle` constructor
 * wants 32 raw vault-key bytes, but [VaultKeyStore]'s AndroidKeyStore key can never give those up
 * directly (I5) — it only ever hands back an authenticated `Cipher` to wrap/unwrap something
 * else. This class is that "something else": it generates a random 32-byte vault key exactly
 * once, wraps it under the Keystore key via [VaultKeyStore.unlockVaultKey], and persists only the
 * resulting ciphertext + IV (never the plaintext key) in a small private `SharedPreferences` file.
 * Every later call unwraps those persisted bytes back into the same 32 raw bytes, in memory only
 * for the unlocked session — [wipeSession] (called on lock) clears [VaultKeyStore]'s cached
 * `Cipher` handle; it never touches the persisted wrapped bytes, which are safe to keep (they're
 * ciphertext, useless without the Keystore key).
 *
 * This mirrors the iOS shell's ECIES vault-key-wrapping pattern (S2) — same idea
 * ("wrap a random symmetric key under a hardware key"), AES/GCM instead of ECIES.
 */
class VaultKeyManager(
    context: Context,
    private val vaultKeyStore: VaultKeyStore,
) {

    companion object {
        private const val PREFS_NAME = "ferrum_vault_key_wrap"
        private const val KEY_IV = "iv"
        private const val KEY_CIPHERTEXT = "ciphertext"
        private const val VAULT_KEY_BYTES = 32
    }

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Whether a vault key has already been wrapped and persisted (returning user vs. first run). */
    fun hasWrappedKey(): Boolean = prefs.contains(KEY_IV) && prefs.contains(KEY_CIPHERTEXT)

    /**
     * Returns the 32-byte vault key for this session: generates + wraps a fresh one on the very
     * first call (new vault, no file on disk yet), or unwraps the persisted one on every later
     * call. Either path requires exactly one [VaultKeyStore] `BiometricPrompt` authentication.
     *
     * The caller is responsible for handing the returned bytes to `VaultHandle`'s constructor and
     * then overwriting them (e.g. `ByteArray.fill(0)`) — this class never caches the plaintext key
     * itself beyond the single return value (I2/I5: nothing secret outlives the call that needs it).
     */
    suspend fun getOrCreateVaultKey(
        activity: FragmentActivity,
        userRequestedPasscodeOnly: Boolean = false,
    ): ByteArray {
        return if (hasWrappedKey()) {
            unwrapExistingKey(activity, userRequestedPasscodeOnly)
        } else {
            wrapNewKey(activity)
        }
    }

    private suspend fun wrapNewKey(activity: FragmentActivity): ByteArray {
        val keyBytes = ByteArray(VAULT_KEY_BYTES)
        SecureRandom().nextBytes(keyBytes)

        val cipher = vaultKeyStore.unlockVaultKey(activity)
        val wrapped = VaultKeyWrapping.wrap(cipher, keyBytes)

        prefs.edit()
            .putString(KEY_IV, Base64.encodeToString(wrapped.iv, Base64.NO_WRAP))
            .putString(KEY_CIPHERTEXT, Base64.encodeToString(wrapped.ciphertext, Base64.NO_WRAP))
            .apply()

        return keyBytes
    }

    private suspend fun unwrapExistingKey(
        activity: FragmentActivity,
        userRequestedPasscodeOnly: Boolean,
    ): ByteArray {
        val iv = Base64.decode(prefs.getString(KEY_IV, null), Base64.NO_WRAP)
        val ciphertext = Base64.decode(prefs.getString(KEY_CIPHERTEXT, null), Base64.NO_WRAP)

        val cipher = vaultKeyStore.unwrapVaultKey(activity, iv, userRequestedPasscodeOnly)
        return VaultKeyWrapping.unwrap(cipher, VaultKeyWrapping.WrappedVaultKey(iv, ciphertext))
    }

    /**
     * Forgets this process's in-memory unlocked state (I2/I5: wipe on lock). The persisted
     * wrapped key file is left untouched — it's ciphertext, not the vault key, and is needed again
     * on the next unlock.
     */
    fun wipeSession() {
        vaultKeyStore.wipeVaultKey()
    }

    /** Deletes the persisted wrapped key (e.g. a future "reset app" flow) — not used by S3's UI. */
    fun deleteWrappedKey() {
        prefs.edit().clear().apply()
    }
}
