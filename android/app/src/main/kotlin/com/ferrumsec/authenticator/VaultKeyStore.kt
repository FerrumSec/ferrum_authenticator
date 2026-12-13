package com.ferrumsec.authenticator

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Wraps the Android Keystore's hardware-backed vault-wrapping key (invariant I5).
 *
 * This is the one Kotlin exception to "no crypto in the shell" (I3) — it talks to the platform
 * Keystore and `BiometricPrompt`, nothing more. It never implements AES-GCM/XChaCha20-Poly1305/
 * Argon2id itself; those stay entirely in `core/crypto` and `core/vault` (already implemented,
 * see `FORMAT.md`), reached only through the UniFFI `ffi` crate — which this class deliberately
 * does *not* call into yet, per this sprint's scope (S2 Android half only; wiring this into a real
 * vault open/seal flow is S3+ work once that call exists on the `ffi` surface).
 *
 * ## Why this exposes a `Cipher`, not raw key bytes
 *
 * An AES key generated inside `AndroidKeyStore` is, by design, non-exportable: there is no API
 * that returns its raw bytes, on any API level, with or without authentication — that is the
 * entire point of a hardware-backed key (I5). `KeyStore.getKey()` returns a `SecretKey` handle
 * whose actual key material never leaves the TEE/StrongBox; `Cipher.getInstance(...).init(...)`
 * with that handle, after a successful `BiometricPrompt` authentication tied to a
 * `BiometricPrompt.CryptoObject`, is the *only* thing this class can hand back.
 *
 * The eventual vault-key flow (not built in this sprint) therefore has to use this key as a
 * *wrapping* key, not the vault key itself: the 32-byte vault key `core::crypto::VaultKey`
 * generates is encrypted with the authenticated `Cipher` this class returns, and the resulting
 * ciphertext (not the Keystore key) is what gets stored on disk; decrypting it back on unlock
 * yields the vault key's plaintext bytes in app memory for that session only, without the
 * Keystore key itself ever being extracted. That wrap/unwrap step and its on-disk storage don't
 * exist yet — nothing in `core`'s `ffi` surface supports it yet, and wiring one up is explicitly
 * out of scope here — so [unlockVaultKey] stops at handing back the authenticated [Cipher]
 * handle, not a [ByteArray], which would require fabricating that missing step.
 *
 * ## S4: the two-key FR-LK-4 redesign
 *
 * [VAULT_KEY_ALIAS] above (S2, unchanged by this sprint) allows both `AUTH_BIOMETRIC_STRONG` and
 * `AUTH_DEVICE_CREDENTIAL` so FR-LK-1's passcode fallback keeps working — but that is exactly why
 * `KeyInfo.isInvalidatedByBiometricEnrollment()` reads back `false` on it (confirmed in S2 by both
 * the implementing agent and `security-invariant-reviewer`, see the `android-two-key-fr-lk4`
 * memory): once a device-credential path can always unlock a key, the platform doesn't need to —
 * and in practice doesn't — invalidate it just because a fingerprint was added or removed.
 *
 * [DETECTION_KEY_ALIAS] is the fix: a second, *biometric-only* key (`AUTH_BIOMETRIC_STRONG` alone,
 * no device-credential fallback) built with `setInvalidatedByBiometricEnrollment(true)`. It wraps
 * and decrypts nothing real — its only job is to throw [KeyPermanentlyInvalidatedException] the
 * first time [checkBiometricEnrollmentInvalidated] touches it after enrolled biometrics changed,
 * which is the one signal the platform *does* honor reliably for a biometric-only key. When that
 * happens, [unlockVaultKey]/[unwrapVaultKey] force the *next* prompt to accept only
 * `AUTH_DEVICE_CREDENTIAL` — satisfying FR-LK-4's "the app demands the device passcode once" —
 * and then regenerate [DETECTION_KEY_ALIAS] once that passcode re-auth succeeds, re-arming
 * detection against the next enrollment change. [VAULT_KEY_ALIAS] itself is never touched by any
 * of this; it keeps unlocking exactly as it did in S2/S3.
 *
 * ## S4 security fix: detection vs. permission-to-regenerate are tracked separately
 *
 * A closing `security-invariant-reviewer` review of this sprint found a sequencing bug: the
 * original code treated "the stale detector key was deleted" and "it's safe to regenerate it" as
 * the same moment. They are not. [checkBiometricEnrollmentInvalidated] must delete the stale key
 * the instant it detects invalidation (so a half-regenerated, bound-to-nothing key never lingers),
 * but *regenerating* [DETECTION_KEY_ALIAS] — which re-arms detection and silences the forced
 * passcode prompt — must only happen once a passcode [BiometricPrompt] has actually, successfully
 * completed for that specific event. Without that distinction, a cancelled or failed forced
 * prompt left no trace: the next call to [checkBiometricEnrollmentInvalidated] found no detector
 * key, found a (possibly attacker-controlled) biometric enrolled, regenerated the key against
 * *that* enrollment with zero memory that a passcode was ever required, and the probe against a
 * freshly-created key trivially succeeded — reporting "no change" and letting a normal biometric
 * prompt satisfy an attacker's own newly-enrolled fingerprint. No passcode ever required.
 *
 * [isEnrollmentChangePending] (persisted, not just an in-memory flag — a killed process must not
 * reset it for free) is the fix: set the moment invalidation is detected, cleared only by
 * [resolveEnrollmentChangePending], which [unlockVaultKey]/[unwrapVaultKey] call *after*
 * [authenticate] returns successfully for the forced passcode-only prompt. While the flag is set,
 * [checkBiometricEnrollmentInvalidated] reports "changed" unconditionally and
 * [ensureDetectionKeyExists] refuses to regenerate the key — a cancelled/failed attempt leaves the
 * system demanding the passcode on every subsequent try, exactly as before the first attempt; a
 * legitimate user who cancels by accident just retries and succeeds on their own passcode, which
 * is what actually clears it.
 */
class VaultKeyStore internal constructor(
    private val context: Context,
    /** The vault-wrapping key's Keystore alias. Production uses the default; tests use a scratch alias. */
    private val vaultKeyAlias: String = VAULT_KEY_ALIAS,
    /** The biometric-enrolment detector key's alias. Likewise. */
    private val detectionKeyAlias: String = DETECTION_KEY_ALIAS,
    prefsName: String = PREFS_NAME,
    /** Tests replace the Keystore calls a reading is made of, to make the Keystore fail to answer. */
    platformOverride: KeystorePlatform? = null,
) {

    /** The app's own Keystore, aliases and preferences. */
    constructor(context: Context) : this(context, VAULT_KEY_ALIAS, DETECTION_KEY_ALIAS, PREFS_NAME, null)

    companion object {
        const val VAULT_KEY_ALIAS = "ferrum_vault_key"

        /** S4: the biometric-only detector key — see the class doc's "two-key FR-LK-4 redesign". */
        const val DETECTION_KEY_ALIAS = "ferrum_biometric_enrollment_detector"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        // Not private: S3's VaultKeyWrapping instrumented test needs to build an identical
        // Cipher directly against the real Keystore entry (bypassing BiometricPrompt, using the
        // same "a device PIN counts as an authentication event" technique this file's own
        // instrumented test suite already relies on) to prove the wrap/unwrap round trip without
        // driving a live human-tap UI.
        const val TRANSFORMATION =
            "${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/" +
                KeyProperties.ENCRYPTION_PADDING_NONE
        const val GCM_TAG_BITS = 128

        // S4 security fix: persists [isEnrollmentChangePending] — not secret material (I2/I5 don't
        // apply), just a boolean, same pattern as SettingsRepository's own SharedPreferences use.
        internal const val PREFS_NAME = "ferrum_vault_keystore_prefs"
        private const val KEY_ENROLLMENT_CHANGE_PENDING = "enrollment_change_pending"
    }

    /** Outcome of [checkCredentialAvailability] — covers FR-LK-6. */
    sealed class CredentialAvailability {
        /** A biometric or device-credential (PIN/pattern/password) authenticator is usable. */
        object Available : CredentialAvailability()

        /**
         * No biometric is enrolled *and* no device credential (PIN/pattern/password) is set at
         * all. Per FR-LK-6, the vault key must never be generated or released in this state —
         * the caller is expected to surface this as "set a device passcode to use Ferrum", not
         * silently create an unusable key or store vault data unprotected.
         */
        object NoDeviceCredential : CredentialAvailability()

        /** No usable authenticator for a reason other than "nothing enrolled" (e.g. no hardware). */
        data class Unavailable(val biometricManagerResult: Int) : CredentialAvailability()
    }

    /** Thrown by [ensureVaultKeyExists]/[unlockVaultKey] when FR-LK-6 applies. */
    class NoDeviceCredentialException : Exception(
        "No device credential (PIN/pattern/password) or biometric is enrolled; refusing to " +
            "generate or release the vault key (FR-LK-6).",
    )

    /** Result of [ensureVaultKeyExists] — never carries key material, only diagnostics. */
    data class VaultKeyInfo(
        val freshlyGenerated: Boolean,
        val strongBoxBacked: Boolean,
    )

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    private val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    private val platform: KeystorePlatform =
        platformOverride ?: AndroidKeystorePlatform(keyStore, probeAlias = "${vaultKeyAlias}_keystore_probe")

    // The *only* in-memory state this wrapper itself holds: a handle to the last Cipher released
    // by a successful BiometricPrompt authentication, kept only for the unlocked session. This is
    // never the Keystore key's raw bytes (see class doc) and is cleared by wipeVaultKey() on lock
    // (I2/I5) — it is never put in rememberSaveable or any persisted Bundle.
    @Volatile
    private var cachedUnlockedCipher: Cipher? = null

    /**
     * S4/FR-LK-4: set (and left set) on the most recent [unlockVaultKey]/[unwrapVaultKey] call
     * that had to fall back to a passcode-only prompt because [checkBiometricEnrollmentInvalidated]
     * detected a biometric-enrollment change. The Lock screen reads this right after a successful
     * unlock to explain *why* it asked for the passcode instead of Face ID, once — it is reset to
     * `false` at the start of every call, so it never shows stale on a later, normal unlock.
     */
    @Volatile
    var lastUnlockForcedPasscode: Boolean = false
        private set

    /**
     * FR-LK-6 gate. Checks via [BiometricManager] whether *any* authenticator (class-3 biometric
     * or device credential) is currently usable. Must be checked before [ensureVaultKeyExists]
     * ever runs — this class does not generate a key on a device with nothing enrolled.
     */
    fun checkCredentialAvailability(): CredentialAvailability {
        val result = BiometricManager.from(context).canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL,
        )
        return when (result) {
            BiometricManager.BIOMETRIC_SUCCESS -> CredentialAvailability.Available
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> CredentialAvailability.NoDeviceCredential
            else -> CredentialAvailability.Unavailable(result)
        }
    }

    /**
     * `KeyStore.containsAlias` for the vault key. **Not evidence that a key is missing:** it is
     * `false` for a key that is not there and equally for a Keystore that failed to answer
     * (Android 12+: any error from the Keystore service; Android 11: any error, or a failed
     * binder call). First-time setup uses it to decide whether to generate — where a wrong
     * `false` only replaces a key nothing is wrapped under. Whether an *existing vault's* key
     * is gone is [readVaultKey]'s question, never this one's.
     */
    fun hasVaultKey(): Boolean = keyStore.containsAlias(vaultKeyAlias)

    /**
     * What the Keystore says about the vault key right now — without prompting, and without
     * creating or changing anything that outlives the call. See [KeystoreKeyReading] for what
     * counts as an answer.
     *
     * [iv] is the wrapped key's GCM nonce: preparing the very cipher an unlock would use is
     * what surfaces a key the platform has permanently invalidated.
     */
    fun readVaultKey(iv: ByteArray): KeystoreKeyState = readVaultKeyWithCipher(iv).first

    /** The liveness probe behind an Android 11 "absent" — see [KeystorePlatform.answersNow]. Visible for testing. */
    internal fun keystoreAnswersNow(): Boolean = platform.answersNow()

    private fun readVaultKeyWithCipher(iv: ByteArray): Pair<KeystoreKeyState, Cipher?> =
        KeystoreKeyReading.read(platform, vaultKeyAlias) { key ->
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        }

    /**
     * Generates the vault-wrapping key on first-ever use, or reports the existing one on every
     * later call — never regenerates a key that already exists (task requirement #6).
     *
     * Throws [NoDeviceCredentialException] (FR-LK-6) before touching the Keystore at all if
     * [checkCredentialAvailability] reports [CredentialAvailability.NoDeviceCredential].
     */
    fun ensureVaultKeyExists(): VaultKeyInfo {
        when (checkCredentialAvailability()) {
            is CredentialAvailability.NoDeviceCredential -> throw NoDeviceCredentialException()
            else -> Unit
        }

        if (hasVaultKey()) {
            return VaultKeyInfo(freshlyGenerated = false, strongBoxBacked = isStrongBoxBacked())
        }

        val strongBoxBacked = generateVaultKey()
        return VaultKeyInfo(freshlyGenerated = true, strongBoxBacked = strongBoxBacked)
    }

    /**
     * Generates the key, trying StrongBox first (I5: "StrongBox where present") and falling back
     * to a non-StrongBox hardware key on the specific [StrongBoxUnavailableException] the
     * platform throws when the device has no secure element — never a broad catch. Returns
     * whether the StrongBox attempt actually succeeded.
     */
    private fun generateVaultKey(): Boolean {
        return try {
            buildAndGenerate(useStrongBox = true)
            true
        } catch (e: StrongBoxUnavailableException) {
            buildAndGenerate(useStrongBox = false)
            false
        }
    }

    private fun buildAndGenerate(useStrongBox: Boolean) {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            vaultKeyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            // FR-LK-4: a newly enrolled biometric invalidates this key automatically; enforced by
            // the keystore itself, not tracked here. NOTE (observed on API 34 google_apis
            // x86_64, see VaultKeyStoreInstrumentedTest#generatedKey_recordsUserAuthenticationRequired):
            // KeyInfo.isInvalidatedByBiometricEnrollment() reads back false for a key generated
            // with both this flag and AUTH_DEVICE_CREDENTIAL among its allowed authenticators —
            // the platform appears not to enforce this invalidation once a device-credential
            // fallback is also permitted on the same key. This call is kept (it is literally what
            // this task specifies and is harmless/may be honored on other OS/device
            // combinations), but FR-LK-4 should not be considered verified by this flag alone on
            // every platform revision; flagged for security-invariant-reviewer rather than
            // silently assumed to work.
            .setInvalidatedByBiometricEnrollment(true)

        // Lets the keystore itself enforce the passcode fallback (FR-LK-1) instead of relying on
        // app logic: every use of the key needs a fresh strong-biometric or device-credential
        // authentication. API 30+, which is this app's minSdk — and the reason for it.
        builder.setUserAuthenticationParameters(
            0,
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
        )

        if (useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
    }

    // --- S4: two-key FR-LK-4 redesign (detection key) -------------------------------------------

    /** True if a Class-3 biometric is currently enrolled and usable (independent of any passcode). */
    fun biometricStrongAvailable(): Boolean =
        BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Real bug a direct user report found: the Lock screen's copy and icon were hardcoded to
     * "Face ID" — copied straight from the Quar design file's own artboard text, which is only
     * correct for iOS's actual API name. Android has no single biometric API name to echo back;
     * which modality is actually enrolled varies by device (this Samsung reports fingerprint, not
     * face), so the label has to be derived from [android.content.pm.PackageManager]'s hardware
     * feature flags instead of assumed. Fingerprint is checked first since it's by far the most
     * common Android biometric; face and iris are rarer but real on some devices.
     */
    fun biometricLabel(): String {
        val pm = context.packageManager
        return when {
            pm.hasSystemFeature(android.content.pm.PackageManager.FEATURE_FINGERPRINT) -> "Fingerprint"
            pm.hasSystemFeature(android.content.pm.PackageManager.FEATURE_FACE) -> "Face unlock"
            pm.hasSystemFeature(android.content.pm.PackageManager.FEATURE_IRIS) -> "Iris unlock"
            else -> "Biometric unlock"
        }
    }

    /** True if the detector key currently exists under [DETECTION_KEY_ALIAS]. */
    fun hasDetectionKey(): Boolean = keyStore.containsAlias(detectionKeyAlias)

    /**
     * Generates the detector key if a biometric is enrolled and it doesn't already exist; a no-op
     * if it already exists. Deliberately does **not** generate one when no Class-3 biometric is
     * currently enrolled ([biometricStrongAvailable] false) — with nothing biometric to protect
     * yet, there is nothing for FR-LK-4 to guard, and a key requiring `AUTH_BIOMETRIC_STRONG`
     * alone cannot usually even be generated on a device with no biometric enrolled.
     *
     * S4 security fix: also refuses to generate one while [isEnrollmentChangePending] is true —
     * regeneration is only ever allowed from [resolveEnrollmentChangePending], which runs after a
     * passcode re-auth actually succeeds for that event. Without this guard, merely *checking*
     * whether the detector key exists (e.g. the next [checkBiometricEnrollmentInvalidated] call
     * after a cancelled forced prompt) would silently regenerate it against whatever enrollment
     * happens to be current, with no memory that a passcode was ever required — exactly the
     * bypass this fix closes. See the class doc's "S4 security fix" section.
     *
     * Returns whether the detector key exists after this call (i.e. `true` unless no biometric is
     * enrolled at all, or an enrollment-change event is still unresolved).
     */
    fun ensureDetectionKeyExists(): Boolean {
        if (hasDetectionKey()) return true
        if (isEnrollmentChangePending()) return false
        if (!biometricStrongAvailable()) return false

        return try {
            buildAndGenerateDetectionKey(useStrongBox = true)
            true
        } catch (e: StrongBoxUnavailableException) {
            buildAndGenerateDetectionKey(useStrongBox = false)
            true
        }
    }

    private fun buildAndGenerateDetectionKey(useStrongBox: Boolean) {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            detectionKeyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            // The whole point of this key: biometric-only, no AUTH_DEVICE_CREDENTIAL fallback, so
            // the platform's enrollment-invalidation guarantee actually applies (see class doc).
            .setInvalidatedByBiometricEnrollment(true)

        builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        if (useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
    }

    /**
     * Visible for testing: the exact Keystore operation that throws
     * [KeyPermanentlyInvalidatedException] once enrolled biometrics have changed — isolated from
     * [checkBiometricEnrollmentInvalidated]'s try/catch so an instrumented test can inject a
     * fake probe that throws it directly, proving the recovery logic without needing a live
     * biometric-enrollment OS event (see `TwoKeyEnrollmentDetectorInstrumentedTest` for why that
     * event can't be driven on this emulator, and what was exercised instead).
     */
    internal fun probeDetectionKey() {
        val key = keyStore.getKey(detectionKeyAlias, null) as SecretKey
        Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, key)
    }

    /**
     * S4 security fix: true from the moment [checkBiometricEnrollmentInvalidated] catches a
     * [KeyPermanentlyInvalidatedException] until a passcode re-auth for *that specific event*
     * actually succeeds (see [resolveEnrollmentChangePending]). Persisted in `SharedPreferences`,
     * not just an in-memory field: the forced passcode [BiometricPrompt], and a user
     * cancelling/failing it, can span a process death, and an attacker killing the app in between
     * must not get this reset to "resolved" for free. Not secret material (I2/I5 don't apply to a
     * boolean flag) — see the class doc's "S4 security fix" section for the full bug this closes.
     */
    fun isEnrollmentChangePending(): Boolean = prefs.getBoolean(KEY_ENROLLMENT_CHANGE_PENDING, false)

    /**
     * Visible for testing: production's only caller is [checkBiometricEnrollmentInvalidated]'s
     * `onInvalidated` lambda, right after it deletes the stale [DETECTION_KEY_ALIAS] entry. Exposed
     * `internal` for the same reason [probeDetectionKey]/[runDetectionProbe] already are — a real
     * [KeyPermanentlyInvalidatedException] can't be driven on an emulator, so a test wires this in
     * as that lambda's real production side effect (not a reimplementation of it) to prove the
     * full state transition, not just the catch logic in isolation.
     */
    internal fun markEnrollmentChangePending() {
        prefs.edit().putBoolean(KEY_ENROLLMENT_CHANGE_PENDING, true).apply()
    }

    /**
     * Call only after a forced passcode-only [BiometricPrompt] has returned a successful
     * [BiometricPrompt.AuthenticationResult] for the event that set [isEnrollmentChangePending].
     * Clears the flag and regenerates [DETECTION_KEY_ALIAS] against whatever biometric enrollment
     * is current *now*, re-arming detection for the *next* change. This is the only code path
     * allowed to do either — see the class doc's "S4 security fix" section.
     *
     * Visible for testing: driving a real successful [BiometricPrompt] result needs a live human
     * tap, the same documented limitation as every other `BiometricPrompt`-adjacent call in this
     * class — a test calls this directly to simulate "the forced passcode prompt just succeeded"
     * and prove the recovery half of the S4 security fix.
     */
    internal fun resolveEnrollmentChangePending() {
        prefs.edit().putBoolean(KEY_ENROLLMENT_CHANGE_PENDING, false).apply()
        ensureDetectionKeyExists()
    }

    /**
     * FR-LK-4's actual check. Generates the detector key on first call (no-op if it already
     * exists, or if no biometric is enrolled at all — see [ensureDetectionKeyExists]), then runs
     * the real [probeDetectionKey] through [runDetectionProbe]. See that function's doc for why
     * the catch/recovery step is factored out separately.
     *
     * S4 security fix: while [isEnrollmentChangePending] is still true from an earlier,
     * unresolved detection, this reports "changed" unconditionally without even touching
     * [ensureDetectionKeyExists]/[probeDetectionKey] — a cancelled or failed forced prompt must
     * not let the *next* call silently see "no detector key, current enrollment looks fine" and
     * report "no change" again.
     */
    fun checkBiometricEnrollmentInvalidated(): Boolean {
        if (isEnrollmentChangePending()) {
            return true
        }
        if (!ensureDetectionKeyExists()) {
            // No biometric enrolled right now at all — nothing to detect a change against yet.
            return false
        }
        return runDetectionProbe(
            probe = { probeDetectionKey() },
            onInvalidated = {
                keyStore.deleteEntry(detectionKeyAlias)
                markEnrollmentChangePending()
            },
        )
    }

    /**
     * Visible for testing: the catch/recovery step alone, decoupled from whether a detector key
     * exists at all or from what the real [KeyStore] is doing. [probe] is called; a
     * [KeyPermanentlyInvalidatedException] — and *only* that exception, deliberately not a broad
     * catch (I5: don't mask an unrelated Keystore failure as "enrollment changed"; "that
     * exception" includes the bare `UnrecoverableKeyException` Android 11's `getKey` turns it
     * into) — means
     * [onInvalidated] runs (production: delete the stale [DETECTION_KEY_ALIAS] entry and mark the
     * change pending — see [markEnrollmentChangePending]/[isEnrollmentChangePending]; regeneration
     * only happens later, from [resolveEnrollmentChangePending], once a passcode re-auth actually
     * succeeds) and `true` is returned. This is the exact seam `TwoKeyEnrollmentDetectorInstrumentedTest` uses to prove
     * the catch/recovery logic with an injected probe, since a real
     * `KeyPermanentlyInvalidatedException` from an actual biometric-enrollment change can't be
     * driven on an emulator without a live human tap (see that test's class doc).
     */
    internal fun runDetectionProbe(probe: () -> Unit, onInvalidated: () -> Unit): Boolean {
        return try {
            probe()
            false
        } catch (e: Exception) {
            // Still only the platform reporting this key permanently invalidated — but in
            // either shape it does so ([KeystoreKeyReading.isInvalidation]): on Android 11 the
            // report comes from `KeyStore.getKey`, as an `UnrecoverableKeyException`, and a
            // catch that named only `KeyPermanentlyInvalidatedException` let it through as a
            // failed unlock. Anything else propagates, as before.
            if (!KeystoreKeyReading.isInvalidation(e)) throw e
            onInvalidated()
            true
        }
    }

    /**
     * Test/reset use: removes the detector key and clears [isEnrollmentChangePending], without
     * touching [VAULT_KEY_ALIAS]. A full reset of this key's state, not just the Keystore entry —
     * otherwise a prior unresolved enrollment-change event would survive this call and keep
     * demanding a passcode even after the detector key itself is gone.
     */
    fun deleteDetectionKey() {
        deleteQuietly(detectionKeyAlias)
        prefs.edit().putBoolean(KEY_ENROLLMENT_CHANGE_PENDING, false).apply()
    }

    /**
     * Whether the key currently stored under [VAULT_KEY_ALIAS] is actually StrongBox-backed, per
     * [KeyInfo.getSecurityLevel]. Diagnostic/test use — never shown in product UI.
     */
    fun isStrongBoxBacked(): Boolean {
        val key = try {
            keyStore.getKey(vaultKeyAlias, null) as? SecretKey
        } catch (e: Exception) {
            // A key that cannot be read (Android 11 throws here for an invalidated one) is not
            // one this can vouch for; whoever needs the key itself gets the real failure.
            null
        } ?: return false
        val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
        val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        // KeyInfo.getSecurityLevel()/SECURITY_LEVEL_STRONGBOX were added in API 31, one above
        // this app's minSdk (30, Android 11). On API 30 the only signal is the older
        // isInsideSecureHardware(), which can't tell StrongBox from the TEE — so there this
        // conservatively reports false rather than claim StrongBox it can't confirm.
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } else {
            false
        }
    }

    /**
     * **First-time setup only** — the one path on which a Keystore key may be created. The
     * caller ([VaultKeyManager]) takes it only when there is no vault on this phone yet: no
     * vault file and no wrapped key. Opening an existing vault goes through [unwrapVaultKey],
     * which never creates anything.
     *
     * Generates the key if needed, then drives a real [BiometricPrompt] (class-3 biometric or
     * device credential, matching [checkCredentialAvailability]'s gate) tied to a
     * [BiometricPrompt.CryptoObject] wrapping a [Cipher] initialized with the stored key.
     *
     * A key left under the alias by an earlier, unfinished setup may have been invalidated
     * since (the screen lock was removed in between). Nothing is wrapped under it — that is
     * what "first-time setup" means — so it is simply replaced, rather than failing setup for
     * ever on a key nobody can use.
     *
     * Returns the authenticated [Cipher] handle — see the class doc for why this is a [Cipher],
     * not raw key bytes: the Keystore key itself is never exportable. The returned [Cipher] is
     * also cached in-memory for [wipeVaultKey] to clear on lock.
     *
     * Throws [NoDeviceCredentialException] (FR-LK-6) without ever showing a prompt if no
     * authenticator is enrolled at all.
     *
     * [userRequestedPasscodeOnly] is the Lock screen's "Use device passcode" link (FR-LK-1's
     * fallback, chosen deliberately by the user) — distinct from [checkBiometricEnrollmentInvalidated]
     * forcing the same authenticator restriction automatically (FR-LK-4). Both narrow the prompt to
     * `AUTH_DEVICE_CREDENTIAL` alone, but only the FR-LK-4 case sets [lastUnlockForcedPasscode], so
     * the Lock screen only shows the "your biometrics changed" explanation when that's actually why.
     */
    suspend fun unlockVaultKey(activity: FragmentActivity, userRequestedPasscodeOnly: Boolean = false): Cipher {
        // Making sure the key exists is part of what is retried: on Android 11 even looking at
        // a leftover, invalidated key ([ensureVaultKeyExists] reads it) throws.
        val cipher = setupCipherReplacingInvalidated(
            prepare = {
                ensureVaultKeyExists() // throws NoDeviceCredentialException per FR-LK-6; no-op if key exists
                encryptCipherForSetup()
            },
            replaceKey = ::deleteVaultKey,
        )
        val enrollmentChanged = checkBiometricEnrollmentInvalidated()

        val authenticated = authenticate(activity, cipher, enrollmentChanged, userRequestedPasscodeOnly)
        if (enrollmentChanged) {
            // The forced passcode prompt above just succeeded (authenticate() would have thrown
            // otherwise) — only now is it safe to resolve the pending event and re-arm detection
            // against the enrollment that's current *now* (S4 security fix: see
            // resolveEnrollmentChangePending's doc for why this must not happen any earlier).
            resolveEnrollmentChangePending()
        }
        cachedUnlockedCipher = authenticated
        return authenticated
    }

    /**
     * First-time setup's cipher, replacing a leftover key the platform reports permanently
     * invalidated — in either shape it reports that ([KeystoreKeyReading.isInvalidation]): on
     * Android 12+ from `Cipher.init`, on Android 11 already from `KeyStore.getKey`, as an
     * `UnrecoverableKeyException`. The old catch named only the first, so on Android 11 a key
     * left by an unfinished setup, then invalidated, failed setup for ever.
     *
     * Any other failure propagates: a Keystore that did not answer is not a reason to delete
     * a key. `internal` so the rule is tested without a real invalidated key.
     */
    internal fun setupCipherReplacingInvalidated(prepare: () -> Cipher, replaceKey: () -> Unit): Cipher =
        try {
            prepare()
        } catch (e: Exception) {
            if (!KeystoreKeyReading.isInvalidation(e)) throw e
            replaceKey()
            prepare()
        }

    /**
     * S3 addition: the unwrap half of the wrap/unwrap vault-key pattern (see `VaultKeyManager`
     * and the `VaultKeyWrapping` helper it uses). [unlockVaultKey] above only ever builds an
     * `ENCRYPT_MODE` `Cipher` — that's enough to *wrap* a freshly generated 32-byte vault key
     * under this Keystore key, but unwrapping a previously-wrapped one back into raw bytes needs
     * a `DECRYPT_MODE` `Cipher` initialized with the exact GCM [iv] that was used to encrypt it
     * (AES/GCM decryption requires the original IV, unlike encryption which can generate a fresh
     * one). Same BiometricPrompt gate, same [NoDeviceCredentialException] (FR-LK-6) behavior,
     * same in-memory-only caching for [wipeVaultKey] to clear on lock.
     *
     * **This path never generates a key.** It used to begin with [ensureVaultKeyExists], so a
     * vault whose Keystore key had disappeared got a brand-new, unrelated key under the same
     * alias, a prompt that succeeded, and then a failed unwrap — for ever, with nothing to say
     * why. A missing or invalidated key is now reported as what it is,
     * [VaultUnopenableException], before any prompt is shown.
     *
     * @throws VaultUnopenableException if the platform reports the key missing
     *   ([VaultUnopenable.KEY_MISSING]) or permanently invalidated
     *   ([VaultUnopenable.KEY_INVALIDATED]).
     * @throws NoDeviceCredentialException if the phone has no screen lock to authenticate with
     *   and the key is not reported gone.
     * @throws DeviceStateUnknownException if the Keystore gave no answer that can be relied
     *   on. That is "try again", never a verdict.
     */
    suspend fun unwrapVaultKey(
        activity: FragmentActivity,
        iv: ByteArray,
        userRequestedPasscodeOnly: Boolean = false,
    ): Cipher {
        // The key's own state first: it is the more specific truth. A phone with no screen
        // lock normally has no usable key either, and "set a screen lock and come back" would
        // then be a promise the platform has already broken.
        val (state, prepared) = readVaultKeyWithCipher(iv)
        val noCredential = checkCredentialAvailability() is CredentialAvailability.NoDeviceCredential
        val cipher = when (state) {
            KeystoreKeyState.ABSENT -> throw VaultUnopenableException(VaultUnopenable.KEY_MISSING)
            KeystoreKeyState.INVALIDATED -> throw VaultUnopenableException(VaultUnopenable.KEY_INVALIDATED)
            // No answer. With no screen lock that is the likelier explanation (Android 11 reports
            // an authentication-bound key as unreadable while there is none), and it is the one
            // thing the user can do something about.
            KeystoreKeyState.UNKNOWN -> throw if (noCredential) NoDeviceCredentialException() else DeviceStateUnknownException()
            KeystoreKeyState.USABLE -> checkNotNull(prepared)
        }
        if (noCredential) throw NoDeviceCredentialException()
        val enrollmentChanged = checkBiometricEnrollmentInvalidated()

        val authenticated = authenticate(activity, cipher, enrollmentChanged, userRequestedPasscodeOnly)
        if (enrollmentChanged) {
            // Same S4 security fix as unlockVaultKey above: only resolve (and thus regenerate)
            // once the forced passcode prompt has actually succeeded.
            resolveEnrollmentChangePending()
        }
        cachedUnlockedCipher = authenticated
        return authenticated
    }

    /**
     * Drives the real [BiometricPrompt] tied to [cipher]'s [BiometricPrompt.CryptoObject].
     * [enrollmentChanged] (S4/FR-LK-4) and [userRequestedPasscodeOnly] (FR-LK-1's "Use device
     * passcode" link) both narrow the allowed authenticators to `AUTH_DEVICE_CREDENTIAL` alone —
     * the system prompt itself then demands the device passcode with no biometric option shown —
     * but only [enrollmentChanged] sets [lastUnlockForcedPasscode] and shows the "your biometrics
     * changed" copy, since only that case is the app *forcing* it rather than the user choosing it.
     */
    private suspend fun authenticate(
        activity: FragmentActivity,
        cipher: Cipher,
        enrollmentChanged: Boolean = false,
        userRequestedPasscodeOnly: Boolean = false,
    ): Cipher {
        lastUnlockForcedPasscode = enrollmentChanged
        val passcodeOnly = enrollmentChanged || userRequestedPasscodeOnly
        return suspendCancellableCoroutine { continuation: CancellableContinuation<Cipher> ->
            val executor = ContextCompat.getMainExecutor(activity)
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticatedCipher = result.cryptoObject?.cipher
                    if (authenticatedCipher != null) {
                        continuation.resume(authenticatedCipher)
                    } else {
                        continuation.resumeWithException(
                            IllegalStateException("BiometricPrompt succeeded without a CryptoObject"),
                        )
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    // Either way the attempt is over and nothing was authenticated: no cipher
                    // comes back, so nothing can be unwrapped or opened. What differs is only
                    // what the screen that asked may say about it — see [UnlockPrompt].
                    continuation.resumeWithException(
                        if (UnlockPrompt.wasDismissedByUser(errorCode)) {
                            UnlockDismissedException()
                        } else {
                            SecurityException("BiometricPrompt error $errorCode: $errString")
                        },
                    )
                }

                override fun onAuthenticationFailed() {
                    // A single failed attempt (e.g. unrecognized fingerprint); the prompt stays
                    // open and will call back again — not a terminal state, so the coroutine is
                    // left pending.
                }
            }

            val prompt = BiometricPrompt(activity, executor, callback)
            val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
                .setAllowedAuthenticators(
                    if (passcodeOnly) {
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    } else {
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    },
                )
            when {
                enrollmentChanged -> {
                    // FR-LK-4: demand the passcode once, with a plain-language reason, rather than
                    // silently narrowing the authenticator set.
                    promptInfoBuilder
                        .setTitle("Confirm your device passcode")
                        .setSubtitle("Your enrolled biometrics changed — enter your passcode to continue.")
                }
                userRequestedPasscodeOnly -> {
                    promptInfoBuilder.setTitle("Enter your device passcode")
                }
                else -> promptInfoBuilder.setTitle("Unlock Ferrum vault")
            }

            continuation.invokeOnCancellation { prompt.cancelAuthentication() }
            prompt.authenticate(promptInfoBuilder.build(), BiometricPrompt.CryptoObject(cipher))
        }
    }

    private fun encryptCipherForSetup(): Cipher {
        val key = keyStore.getKey(vaultKeyAlias, null) as SecretKey
        return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    /**
     * Clears this wrapper's own in-memory reference to the last authenticated [Cipher] on lock.
     * The Keystore-resident key itself is not "wiped" by this call — it stays in the Keystore,
     * untouched, ready for the next [unlockVaultKey]; only this process's transient handle to an
     * already-authenticated [Cipher] is dropped (I2/I5: nothing secret outlives the session).
     */
    fun wipeVaultKey() {
        cachedUnlockedCipher = null
    }

    /**
     * Deletes the vault key from the Android Keystore entirely (e.g. "reset app"/"delete vault"
     * flows, not the normal lock path). Distinct from [wipeVaultKey], which only clears this
     * wrapper's in-memory handle and leaves the Keystore-resident key alone.
     */
    fun deleteVaultKey() {
        // Not guarded by containsAlias: that is false for a Keystore that did not answer, and
        // the key would then be left behind. Deleting a key that is not there is not an error.
        deleteQuietly(vaultKeyAlias)
        deleteQuietly("${vaultKeyAlias}_keystore_probe")
        wipeVaultKey()
    }

    private fun deleteQuietly(alias: String) {
        try {
            keyStore.deleteEntry(alias)
        } catch (e: KeyStoreException) {
            // Best effort. A key left behind opens nothing once its wrapped blob is gone, and
            // first-time setup replaces it.
        }
    }
}

/**
 * The system's unlock prompt ended because the user put it away — and for no other reason.
 *
 * Nothing was authenticated: like every other way a prompt ends without a success, this leaves
 * the vault exactly as locked as it was. It has a type of its own only so that the Lock screen
 * does not call it a failure ("Unlock failed. Try again." used to stand on the Lock screen after
 * Back on the prompt, and after leaving the app with the prompt up) — see [UnlockPrompt].
 */
class UnlockDismissedException : Exception("the unlock prompt was dismissed without an answer")

/** What the system's unlock prompt reported when it ended without a success. */
object UnlockPrompt {

    /**
     * Whether [errorCode] — `BiometricPrompt.AuthenticationCallback.onAuthenticationError`'s —
     * says the user dismissed the prompt: `ERROR_USER_CANCELED` (Back on it; on Android 16 also
     * what arrives when the app is left with the prompt up) or `ERROR_NEGATIVE_BUTTON` (the
     * prompt's own Cancel, where it has one).
     *
     * Only those two. Everything else stays what it was, a failed attempt, with its message:
     * a lockout after too many attempts (`ERROR_LOCKOUT`, `ERROR_LOCKOUT_PERMANENT`), a sensor
     * that could not be used or timed out, no credential, and also `ERROR_CANCELED` — the
     * *system* withdrawing the prompt, which is documented as covering a sensor that is not
     * available. Which of the two a code is decides one line of text on the Lock screen and
     * nothing else: neither unlocks anything.
     */
    fun wasDismissedByUser(errorCode: Int): Boolean =
        errorCode == BiometricPrompt.ERROR_USER_CANCELED || errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON
}

/** The device could not be read well enough to act on. "Try again" — never a verdict on the vault. */
class DeviceStateUnknownException : Exception("The state of this device's vault could not be determined.")

/**
 * The Keystore calls a reading of the vault key is made of. A seam: tests substitute one that
 * fails the way a Keystore service that is not answering fails.
 */
internal interface KeystorePlatform {
    val sdkInt: Int

    /** `KeyStore.getKey(alias, null)`. May throw. */
    fun loadKey(alias: String): Key?

    /**
     * Whether the Keystore is demonstrably answering for this app right now. Only asked where a
     * `null` from [loadKey] is not by itself evidence that the key is missing (Android 11).
     */
    fun answersNow(): Boolean
}

private class AndroidKeystorePlatform(
    private val keyStore: KeyStore,
    private val probeAlias: String,
) : KeystorePlatform {
    override val sdkInt: Int get() = Build.VERSION.SDK_INT

    override fun loadKey(alias: String): Key? = keyStore.getKey(alias, null)

    /**
     * Makes a throwaway key — no authentication, wraps nothing, under its own alias — asks the
     * Keystore whether it is there, and deletes it. If the Keystore can create a key and report
     * it, the same question about the vault key's alias is being answered, not dropped.
     */
    override fun answersNow(): Boolean =
        try {
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(
                KeyGenParameterSpec.Builder(probeAlias, KeyProperties.PURPOSE_ENCRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            generator.generateKey()
            val seen = keyStore.containsAlias(probeAlias)
            try {
                keyStore.deleteEntry(probeAlias)
            } catch (e: KeyStoreException) {
                // Left behind, it is overwritten by the next probe and removed with the vault key.
            }
            seen
        } catch (e: Exception) {
            false
        }
}

/**
 * Turns what the Keystore did into one of four answers — and is strict about which of them
 * count as the platform *saying* something.
 *
 * What the platform does, by version (AOSP `AndroidKeyStoreSpi`, `AndroidKeyStoreProvider`,
 * `KeyStore2`, and Android 11's native `keystore`):
 *
 * - **Android 12 and later.** `getKey` returns `null` only when the Keystore service answered
 *   `KEY_NOT_FOUND`; every other failure, a lost connection included, is thrown as an
 *   `UnrecoverableKeyException`. So `null` is positive evidence. (`containsAlias` is not: it is
 *   `false` for any error.) Removing the screen lock deletes authentication-bound keys, which
 *   is why that case reads as [KeystoreKeyState.ABSENT] here.
 * - **Android 11.** `getKey` returns `null` whenever the old `contains` call did not come back
 *   with success — the key is missing, *or* the binder call failed. `null` alone is therefore
 *   not evidence, and is only believed if the Keystore shows it is answering at that moment
 *   ([KeystorePlatform.answersNow]) and then says `null` again. Removing the screen lock does
 *   *not* delete an authentication-bound key on Android 11: its blob is kept, encrypted under
 *   a master key that is destroyed. While there is no screen lock, reading it fails as
 *   "keystore uninitialized" (no answer: [KeystoreKeyState.UNKNOWN]); once a new one is set it
 *   fails as `KEY_PERMANENTLY_INVALIDATED`.
 * - **Both.** A permanently invalidated key surfaces from `getKey` as an
 *   `UnrecoverableKeyException` that carries the platform's message and **no cause**: the SPI
 *   catches the `KeyPermanentlyInvalidatedException` and rethrows
 *   `new UnrecoverableKeyException(e.getMessage())`. See [isInvalidation].
 */
internal object KeystoreKeyReading {

    /**
     * The message AOSP gives its `KeyPermanentlyInvalidatedException` on the `getKey` path, on
     * Android 11 (`AndroidKeyStoreProvider.getKeyCharacteristics`) and on 12+ alike.
     */
    const val PLATFORM_INVALIDATED_MESSAGE = "User changed or deleted their auth credentials"

    /**
     * Whether [failure] is the platform reporting a key permanently invalidated:
     *
     * - a [KeyPermanentlyInvalidatedException] anywhere in the cause chain (what `Cipher.init`
     *   throws, and what a platform that preserved the cause would give); or
     * - exactly the shape AOSP's `getKey` produces from one — an `UnrecoverableKeyException`
     *   itself, with no cause, whose message is [PLATFORM_INVALIDATED_MESSAGE]. The exception
     *   type is discarded by the platform before the app sees it, so on stock Android the
     *   message is the only thing that carries the fact.
     *
     * An `UnrecoverableKeyException` for any other reason — it has a cause (a Keystore error
     * code), or a different message — is not: that is a Keystore that could not read the key
     * just now.
     */
    fun isInvalidation(failure: Throwable): Boolean {
        var link: Throwable? = failure
        var depth = 0
        while (link != null && depth < 8) {
            if (link is KeyPermanentlyInvalidatedException) return true
            link = link.cause
            depth += 1
        }
        return failure.javaClass == UnrecoverableKeyException::class.java &&
            failure.cause == null &&
            failure.message == PLATFORM_INVALIDATED_MESSAGE
    }

    /**
     * Reads the key under [alias]. [initCipher] prepares the cipher an unlock would use; it is
     * returned alongside [KeystoreKeyState.USABLE] so the unlock does not have to do it twice.
     */
    fun read(
        platform: KeystorePlatform,
        alias: String,
        initCipher: (SecretKey) -> Cipher,
    ): Pair<KeystoreKeyState, Cipher?> {
        val key = try {
            platform.loadKey(alias)
        } catch (e: Exception) {
            return unusable(e)
        }
        if (key == null) {
            if (platform.sdkInt >= Build.VERSION_CODES.S) return KeystoreKeyState.ABSENT to null
            // Android 11: `null` may be a call that never arrived. Believe it only between two
            // demonstrations that the Keystore is answering: a probe that works, and the same
            // `null` again straight after it.
            // The probe failing — by answering "no", or by throwing, which the real one never
            // does but nothing here relies on — is not an answer about the key: unknown.
            val answering = try {
                platform.answersNow()
            } catch (e: Exception) {
                false
            }
            if (!answering) return KeystoreKeyState.UNKNOWN to null
            val again = try {
                platform.loadKey(alias)
            } catch (e: Exception) {
                return unusable(e)
            }
            return if (again == null) KeystoreKeyState.ABSENT to null else usable(again, initCipher)
        }
        return usable(key, initCipher)
    }

    private fun usable(key: Key, initCipher: (SecretKey) -> Cipher): Pair<KeystoreKeyState, Cipher?> {
        if (key !is SecretKey) return KeystoreKeyState.UNKNOWN to null
        return try {
            KeystoreKeyState.USABLE to initCipher(key)
        } catch (e: Exception) {
            unusable(e)
        }
    }

    private fun unusable(failure: Exception): Pair<KeystoreKeyState, Cipher?> =
        (if (isInvalidation(failure)) KeystoreKeyState.INVALIDATED else KeystoreKeyState.UNKNOWN) to null
}
