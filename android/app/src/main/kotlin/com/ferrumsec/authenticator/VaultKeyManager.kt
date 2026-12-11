package com.ferrumsec.authenticator

import android.content.Context
import android.util.Base64
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.io.IOException
import java.security.SecureRandom
import javax.crypto.Cipher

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
 *
 * ## Creating a key is first-time setup, and only that
 *
 * Whether this is a first run is read off the device, not remembered: it is one when there is
 * neither a wrapped key nor a vault file ([hasVaultOnDevice] is false). Only then does
 * [getOrCreateVaultKey] create anything. In every other state it either unwraps what is there
 * or reports, as a [VaultUnopenableException], that what is there can never be unwrapped — it
 * does not paper over a missing piece by making a new one, because a new key cannot open an
 * old vault and the only thing it would change is the error.
 *
 * [vaultFile] and [prefsName] are parameters so tests can use scratch ones.
 */
class VaultKeyManager(
    context: Context,
    private val vaultKeyStore: VaultKeyStore,
    private val vaultFile: File = VaultPaths.vaultFile(context),
    prefsName: String = PREFS_NAME,
) {

    companion object {
        internal const val PREFS_NAME = "ferrum_vault_key_wrap"
        private const val KEY_IV = "iv"
        private const val KEY_CIPHERTEXT = "ciphertext"
        private const val VAULT_KEY_BYTES = 32
    }

    private val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    /** Whether a vault key has already been wrapped and persisted (returning user vs. first run). */
    fun hasWrappedKey(): Boolean = prefs.contains(KEY_IV) && prefs.contains(KEY_CIPHERTEXT)

    /**
     * Whether there is a vault on this phone — anything that would have to be opened, or that
     * can no longer be: a wrapped key, or a vault file. `false` is the definition of a first run.
     */
    fun hasVaultOnDevice(): Boolean = hasWrappedKey() || vaultFile.exists()

    /**
     * What can be said about this phone's vault without prompting: `null` if nothing is visibly
     * wrong (including "there is no vault"), or why it can never be opened. See
     * [UnlockFailures.diagnose] for the rule and [VaultKeyStore.vaultKeyFault] for the one check
     * that needs the Keystore.
     */
    fun diagnose(): VaultUnopenable? {
        val wrappedKeyExists = hasWrappedKey()
        UnlockFailures.diagnose(
            vaultFileExists = vaultFile.exists(),
            wrappedKeyExists = wrappedKeyExists,
            keystoreKeyExists = vaultKeyStore.hasVaultKey(),
        )?.let { return it }
        if (!wrappedKeyExists) return null
        val iv = runCatching { Base64.decode(prefs.getString(KEY_IV, null), Base64.NO_WRAP) }.getOrNull() ?: return null
        return vaultKeyStore.vaultKeyFault(iv)
    }

    /**
     * Returns the 32-byte vault key for this session: generates + wraps a fresh one on a first
     * run (nothing on this phone yet), or unwraps the persisted one on every later call. Either
     * path requires exactly one [VaultKeyStore] `BiometricPrompt` authentication.
     *
     * The caller is responsible for handing the returned bytes to `VaultHandle`'s constructor and
     * then overwriting them (e.g. `ByteArray.fill(0)`) — this class never caches the plaintext key
     * itself beyond the single return value (I2/I5: nothing secret outlives the call that needs it).
     *
     * @throws VaultUnopenableException when there is a vault here that nothing can open — before
     *   any prompt if that is already evident, or after a successful one if the unwrap itself
     *   proves the Keystore key is not this vault's ([VaultUnopenable.KEY_MISMATCH]).
     */
    suspend fun getOrCreateVaultKey(
        activity: FragmentActivity,
        userRequestedPasscodeOnly: Boolean = false,
    ): ByteArray {
        return when {
            hasWrappedKey() -> unwrapExistingKey(activity, userRequestedPasscodeOnly)
            // A vault file with no wrapped key: there is nothing to unwrap, and a freshly made
            // key would not open it.
            vaultFile.exists() -> throw VaultUnopenableException(VaultUnopenable.KEY_MISSING)
            else -> wrapNewKey(activity)
        }
    }

    private suspend fun wrapNewKey(activity: FragmentActivity): ByteArray =
        createFirstKey(
            obtainCipher = { vaultKeyStore.unlockVaultKey(activity) },
            generate = { ByteArray(VAULT_KEY_BYTES).also { SecureRandom().nextBytes(it) } },
            store = ::persist,
        )

    /**
     * First-time setup, in the only order that leaves nothing behind when it fails:
     *
     * 1. the prompt ([obtainCipher]) — until the user has authenticated there is no vault key
     *    at all. It used to be generated first, so a cancelled or failed prompt left 32 bytes
     *    of key material in the heap for a key that was never going to exist;
     * 2. the key ([generate]);
     * 3. its wrapped copy on disk ([store]) — and only if that reports success is the key
     *    handed back. A key whose wrapped copy was not stored would open a vault once and never
     *    again.
     *
     * If anything after step 2 fails, the key's bytes are overwritten before the failure is
     * rethrown.
     *
     * `internal` with its three steps as parameters so the order can be tested without a live
     * `BiometricPrompt`.
     */
    internal suspend fun createFirstKey(
        obtainCipher: suspend () -> Cipher,
        generate: () -> ByteArray,
        store: (VaultKeyWrapping.WrappedVaultKey) -> Boolean,
    ): ByteArray {
        val cipher = obtainCipher()
        val keyBytes = generate()
        try {
            if (!store(VaultKeyWrapping.wrap(cipher, keyBytes))) {
                throw IOException("the wrapped vault key could not be stored")
            }
            return keyBytes
        } catch (e: Exception) {
            keyBytes.fill(0)
            throw e
        }
    }

    /**
     * Stores the wrapped key — synchronously. The vault file is written with a key that exists
     * nowhere else, so the wrapped copy has to be on disk *before* the vault can be: an
     * asynchronous `apply()` here left a window in which a killed process kept the vault file
     * and lost the only thing that opens it.
     *
     * Returns whether it was written: `false` means the wrapped key is not on disk, and the
     * caller must not go on to create a vault with that key.
     *
     * `internal` so tests can put a vault "on the device" without a live `BiometricPrompt`.
     */
    internal fun persist(wrapped: VaultKeyWrapping.WrappedVaultKey): Boolean =
        prefs.edit()
            .putString(KEY_IV, Base64.encodeToString(wrapped.iv, Base64.NO_WRAP))
            .putString(KEY_CIPHERTEXT, Base64.encodeToString(wrapped.ciphertext, Base64.NO_WRAP))
            .commit()

    private suspend fun unwrapExistingKey(
        activity: FragmentActivity,
        userRequestedPasscodeOnly: Boolean,
    ): ByteArray {
        val iv = Base64.decode(prefs.getString(KEY_IV, null), Base64.NO_WRAP)
        val ciphertext = Base64.decode(prefs.getString(KEY_CIPHERTEXT, null), Base64.NO_WRAP)

        val cipher = vaultKeyStore.unwrapVaultKey(activity, iv, userRequestedPasscodeOnly)
        return try {
            VaultKeyWrapping.unwrap(cipher, VaultKeyWrapping.WrappedVaultKey(iv, ciphertext))
        } catch (e: Exception) {
            // The prompt succeeded; the unwrap did not. Only a failed authentication tag says
            // "this is not the key that wrapped this blob" — everything else is rethrown as it
            // came and stays an ordinary, retryable failure.
            val permanent = UnlockFailures.afterAuthenticatedUnwrap(e) ?: throw e
            throw VaultUnopenableException(permanent)
        }
    }

    /**
     * Forgets this process's in-memory unlocked state (I2/I5: wipe on lock). The persisted
     * wrapped key file is left untouched — it's ciphertext, not the vault key, and is needed again
     * on the next unlock.
     */
    fun wipeSession() {
        vaultKeyStore.wipeVaultKey()
    }

    /** Deletes the persisted wrapped key — part of erasing a vault that can no longer be opened. */
    fun deleteWrappedKey() {
        prefs.edit().clear().commit()
    }
}
