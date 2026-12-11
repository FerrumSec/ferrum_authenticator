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
 * ## What is on this phone is read, three-valued, every time it matters
 *
 * [readFacts] is the one place the device is read: the vault file, the wrapped key and the
 * Keystore key, each as present, positively absent, or unknown ([DeviceVaultFacts]). Nothing is
 * remembered between calls — the Lock screen, an unlock and an erase each take their own
 * reading. Only a reading that says "first run" lets [getOrCreateVaultKey] create a key; only a
 * reading that says "unopenable" is reported as that; and a reading that could not be taken is
 * a [DeviceStateUnknownException], which every caller treats as "try again".
 *
 * ## The wrapped key is either verifiably on disk or not there at all
 *
 * `SharedPreferences` keeps its map in memory, updates that map *before* writing the file, and
 * loads an unreadable file as an empty one — so neither "the map has it" nor "the map lacks it"
 * says what is on disk. Here, therefore:
 * - the file itself is `lstat`ed: no file (and no backup file) is the only thing that reads as
 *   [Presence.ABSENT] — and even that is believed only if the platform's own view, re-synced
 *   with the disk, holds no wrapped key either. Where the platform keeps the file is not a
 *   public API; if this class ever looked in the wrong place, "no file there" must come out
 *   as unknown, not as a lost key;
 * - a file that is there but does not yield a well-formed wrapped key is [Presence.UNKNOWN] —
 *   it may be unreadable, unparseable or half-written, and none of those is "no key". Beside
 *   a vault file, that is where it stays: "could not check". With positively no vault file it
 *   is the debris of a first setup that was interrupted, guards nothing, and first-time setup
 *   writes over it ([DeviceVaultFacts.assessment]);
 * - [persist] counts as stored only once the two values have been read back out of the file,
 *   and a store that fails removes the file *and* the in-memory map, so a wrapped key that
 *   never reached the disk cannot go on being used for the rest of the process;
 * - removing the wrapped key ([deleteWrappedKey]) removes the file rather than emptying it, so
 *   "a file with nothing in it" is never a state this class leaves behind.
 *
 * [vaultFile] and [prefsName] are parameters so tests can use scratch ones.
 */
class VaultKeyManager(
    private val context: Context,
    private val vaultKeyStore: VaultKeyStore,
    private val vaultFile: File = VaultPaths.vaultFile(context),
    private val prefsName: String = PREFS_NAME,
    /**
     * Where the platform keeps a preferences file. `ContextImpl` has used exactly this path
     * since API 1, but offers no public way to ask; a parameter so a test can make this class
     * look in the wrong place and prove that the result is "unknown".
     */
    private val locatePrefsFile: (Context, String) -> File = { ctx, name -> File(ctx.dataDir, "shared_prefs/$name.xml") },
) {

    companion object {
        internal const val PREFS_NAME = "ferrum_vault_key_wrap"
        private const val KEY_IV = "iv"
        private const val KEY_CIPHERTEXT = "ciphertext"
        private const val VAULT_KEY_BYTES = 32
        private const val GCM_IV_BYTES = 12
        private const val WRAPPED_KEY_BYTES = VAULT_KEY_BYTES + VaultKeyStore.GCM_TAG_BITS / 8

        /** Far more than the file can legitimately hold; bounds the read-back. */
        private const val MAX_PREFS_FILE_BYTES = 64 * 1024
    }

    /** What reading the wrapped key from this phone gave. */
    internal sealed class WrappedKeyReading {
        class Present(val wrapped: VaultKeyWrapping.WrappedVaultKey, val ciphertextText: String) : WrappedKeyReading()
        object Absent : WrappedKeyReading()

        /**
         * The file is positively there, and what the platform read from it is not a wrapped
         * key: nothing, or values of the wrong shape. Still "unknown" as far as any verdict on
         * an existing vault goes ([presence]) — the file may be unreadable only for now. It is
         * told apart from [Unknown] for one purpose: with no vault file on the phone, a file
         * like this guards nothing, and first-time setup may write over it.
         */
        object HoldsNoKey : WrappedKeyReading()

        /** What is there could not be determined at all. */
        object Unknown : WrappedKeyReading()

        val presence: Presence
            get() = when (this) {
                is Present -> Presence.PRESENT
                Absent -> Presence.ABSENT
                HoldsNoKey, Unknown -> Presence.UNKNOWN
            }
    }

    /**
     * Never held across calls: [deleteWrappedKey] evicts the instance, and a held one would be
     * stale.
     *
     * `MODE_MULTI_PROCESS` is not here for a second process — there is none. It is the one
     * public way to make the platform compare its in-memory copy with the file on every access
     * and reload when they differ, which is what stops this class from acting on a copy the
     * disk no longer backs: a file that could not be read when it was first loaded (and is
     * readable now), or values a failed write left in memory only. The flag is deprecated for
     * its stated purpose; if a future platform ignores it, readings are merely as stale as any
     * `SharedPreferences`, and [persist]'s own read-back and clean-up still hold.
     */
    @Suppress("DEPRECATION")
    private fun prefs() = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE or Context.MODE_MULTI_PROCESS)

    /** Where the platform keeps the preferences file — which [persist]'s read-back also proves. */
    internal val prefsFile: File get() = locatePrefsFile(context, prefsName)
    private val prefsBackupFile: File get() = File(prefsFile.path + ".bak")

    /** See the class doc: absent means no file; a file without a well-formed key is unknown. */
    internal fun readWrappedKey(): WrappedKeyReading {
        val file = FilePresence.of(prefsFile)
        val backup = FilePresence.of(prefsBackupFile)
        if (file == Presence.UNKNOWN || backup == Presence.UNKNOWN) return WrappedKeyReading.Unknown
        if (file == Presence.ABSENT && backup == Presence.ABSENT) {
            // No file where the platform keeps it. Believed only if the platform, asked through
            // its own door, has no wrapped key either: if it does, then either this class is
            // looking in the wrong place or the platform has not caught up with the disk — and
            // neither is "the key is gone".
            return if (platformHoldsNoWrappedKey()) WrappedKeyReading.Absent else WrappedKeyReading.Unknown
        }

        // A file is there. From here on, "it does not give a wrapped key" is [HoldsNoKey]:
        // empty, unreadable, unparseable, or holding something else.
        val prefs = try {
            prefs()
        } catch (e: Exception) {
            return WrappedKeyReading.Unknown
        }
        val ivText: String?
        val ciphertextText: String?
        try {
            ivText = prefs.getString(KEY_IV, null)
            ciphertextText = prefs.getString(KEY_CIPHERTEXT, null)
        } catch (e: ClassCastException) {
            return WrappedKeyReading.HoldsNoKey // values under these names that are not text
        } catch (e: Exception) {
            return WrappedKeyReading.Unknown
        }
        if (ivText == null || ciphertextText == null) return WrappedKeyReading.HoldsNoKey
        return try {
            val iv = Base64.decode(ivText, Base64.NO_WRAP)
            val ciphertext = Base64.decode(ciphertextText, Base64.NO_WRAP)
            if (iv.size != GCM_IV_BYTES || ciphertext.size != WRAPPED_KEY_BYTES) {
                WrappedKeyReading.HoldsNoKey
            } else {
                WrappedKeyReading.Present(VaultKeyWrapping.WrappedVaultKey(iv, ciphertext), ciphertextText)
            }
        } catch (e: IllegalArgumentException) {
            WrappedKeyReading.HoldsNoKey
        }
    }

    private fun platformHoldsNoWrappedKey(): Boolean =
        try {
            val prefs = prefs()
            !prefs.contains(KEY_IV) && !prefs.contains(KEY_CIPHERTEXT)
        } catch (e: Exception) {
            false
        }

    /** Whether a well-formed wrapped key is, verifiably, on this phone. */
    fun hasWrappedKey(): Boolean = readWrappedKey() is WrappedKeyReading.Present

    /**
     * A fresh reading of the device — see [DeviceVaultFacts]. Prompts for nothing and changes
     * nothing. The Keystore is consulted only if there is a wrapped key for its key to unwrap.
     */
    fun readFacts(): DeviceVaultFacts = readFactsAndWrappedKey().first

    private fun readFactsAndWrappedKey(): Pair<DeviceVaultFacts, WrappedKeyReading> {
        val wrapped = readWrappedKey()
        val keystoreKey = (wrapped as? WrappedKeyReading.Present)?.let { vaultKeyStore.readVaultKey(it.wrapped.iv) }
        return DeviceVaultFacts(
            vaultFile = FilePresence.of(vaultFile),
            wrappedKey = wrapped.presence,
            keystoreKey = keystoreKey,
            wrappedKeyFileHoldsNoKey = wrapped is WrappedKeyReading.HoldsNoKey,
        ) to wrapped
    }

    /**
     * Which wrapped key and which vault file are on the phone right now, for
     * [MismatchProof] — or `null` if there is no well-formed wrapped key to speak of.
     */
    fun currentMismatchSubject(): MismatchProof? {
        val wrapped = readWrappedKey() as? WrappedKeyReading.Present ?: return null
        val vaultThere = FilePresence.of(vaultFile) == Presence.PRESENT
        return MismatchProof(
            wrappedKeyCiphertext = wrapped.ciphertextText,
            vaultFileLength = if (vaultThere) vaultFile.length() else -1L,
            vaultFileModifiedMillis = if (vaultThere) vaultFile.lastModified() else 0L,
        )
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
     *   any prompt if the device shows it, or after a successful one if the unwrap itself proves
     *   the Keystore key is not this vault's ([VaultUnopenable.KEY_MISMATCH]).
     * @throws DeviceStateUnknownException when the device could not be read well enough to know
     *   which of those cases this is. Nothing is created and nothing is concluded: try again.
     */
    suspend fun getOrCreateVaultKey(
        activity: FragmentActivity,
        userRequestedPasscodeOnly: Boolean = false,
    ): ByteArray {
        val (facts, wrapped) = readFactsAndWrappedKey()
        return when (val assessment = facts.assessment) {
            DeviceVaultAssessment.FirstRun -> wrapNewKey(activity)
            is DeviceVaultAssessment.Unopenable -> throw VaultUnopenableException(assessment.reason)
            // Not knowing whether there is a vault here is the one state in which making a new
            // key is unforgivable: it would be made over the top of one that works.
            DeviceVaultAssessment.Undetermined -> throw DeviceStateUnknownException()
            DeviceVaultAssessment.Openable ->
                unwrapExistingKey(activity, (wrapped as WrappedKeyReading.Present).wrapped, userRequestedPasscodeOnly)
        }
    }

    private suspend fun wrapNewKey(activity: FragmentActivity): ByteArray =
        createFirstKey(
            obtainCipher = { vaultKeyStore.unlockVaultKey(activity) },
            generate = { ByteArray(VAULT_KEY_BYTES).also { SecureRandom().nextBytes(it) } },
            store = ::persist,
            discardKeystoreKey = vaultKeyStore::deleteVaultKey,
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
     * If anything after step 2 fails, the key's bytes are overwritten and the Keystore key the
     * prompt was for is removed ([discardKeystoreKey]) before the failure is rethrown: nothing
     * was wrapped under it that still exists, and the next attempt starts from a clean first run.
     *
     * `internal` with its steps as parameters so the order can be tested without a live
     * `BiometricPrompt`.
     */
    internal suspend fun createFirstKey(
        obtainCipher: suspend () -> Cipher,
        generate: () -> ByteArray,
        store: (VaultKeyWrapping.WrappedVaultKey) -> Boolean,
        discardKeystoreKey: () -> Unit = {},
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
            discardKeystoreKey()
            throw e
        }
    }

    /**
     * Stores the wrapped key, and returns `true` only once it is **verifiably on disk**: the
     * synchronous `commit()` reported success *and* both values were then read back out of the
     * file itself.
     *
     * `commit()` alone is not that. It puts the values in the in-memory map first and only then
     * writes; when the write fails (a full disk at setup) it returns `false` but the map keeps
     * them, so the rest of the process saw a wrapped key that existed nowhere but in RAM, went
     * on to create a vault under it, and lost that vault when the process died. A failed store
     * therefore leaves no trace here: the file and the in-memory map are both removed
     * ([forgetWrappedKey]).
     *
     * The vault file is written with a key that exists nowhere else, so this has to be true
     * *before* the vault can be: hence synchronous, never `apply()`.
     *
     * `internal` so tests can put a vault "on the device" without a live `BiometricPrompt`.
     */
    internal fun persist(wrapped: VaultKeyWrapping.WrappedVaultKey): Boolean {
        val ivText = Base64.encodeToString(wrapped.iv, Base64.NO_WRAP)
        val ciphertextText = Base64.encodeToString(wrapped.ciphertext, Base64.NO_WRAP)
        val stored = try {
            prefs().edit()
                .putString(KEY_IV, ivText)
                .putString(KEY_CIPHERTEXT, ciphertextText)
                .commit() &&
                fileHolds(ivText, ciphertextText)
        } catch (e: Exception) {
            false
        }
        if (!stored) forgetWrappedKey()
        return stored
    }

    /**
     * Whether the preferences file, read from disk here and now, contains both values. Base64
     * text has no character XML escapes, so each appears in the file exactly as written; this
     * looks for them and interprets nothing else.
     */
    private fun fileHolds(ivText: String, ciphertextText: String): Boolean =
        try {
            val text = String(ImportSizeLimit.readBytes({ prefsFile.inputStream() }, MAX_PREFS_FILE_BYTES), Charsets.UTF_8)
            text.contains(ivText) && text.contains(ciphertextText)
        } catch (e: IOException) {
            false
        }

    /**
     * Removes the wrapped key's file and the platform's in-memory copy of it. `true` if nothing
     * of it is left on disk afterwards.
     */
    private fun forgetWrappedKey(): Boolean =
        try {
            context.deleteSharedPreferences(prefsName)
        } catch (e: Exception) {
            false
        }

    private suspend fun unwrapExistingKey(
        activity: FragmentActivity,
        wrapped: VaultKeyWrapping.WrappedVaultKey,
        userRequestedPasscodeOnly: Boolean,
    ): ByteArray {
        val cipher = vaultKeyStore.unwrapVaultKey(activity, wrapped.iv, userRequestedPasscodeOnly)
        return try {
            VaultKeyWrapping.unwrap(cipher, wrapped)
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

    /**
     * Deletes the persisted wrapped key — the first step of erasing a vault that can no longer
     * be opened. `true` only if a fresh reading then finds, positively, no wrapped key.
     */
    fun deleteWrappedKey(): Boolean {
        forgetWrappedKey()
        return readWrappedKey() is WrappedKeyReading.Absent
    }
}
