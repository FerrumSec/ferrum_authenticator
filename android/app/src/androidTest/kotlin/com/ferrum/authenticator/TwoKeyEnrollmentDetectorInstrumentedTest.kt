package com.ferrum.authenticator

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.BufferedReader
import java.io.FileInputStream
import java.io.InputStreamReader
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented tests for the S4 two-key FR-LK-4 redesign ([VaultKeyStore.DETECTION_KEY_ALIAS] and
 * [VaultKeyStore.checkBiometricEnrollmentInvalidated]).
 *
 * **What this suite cannot drive, and why:** reproducing the literal OS event FR-LK-4 describes
 * ("a new fingerprint or face is enrolled") needs either a live human tap through the Settings
 * biometric-enrollment UI, or a virtual-fingerprint enrollment flow — this AVD (API 34,
 * google_apis x86_64) exposes a virtualized fingerprint sensor (`adb shell cmd fingerprint help`
 * confirms the service exists) but its only scriptable surface is `fingerprint sync`, not an
 * enroll command; actually enrolling still requires driving the Settings app's multi-step
 * enrollment screens with repeated `adb -e emu finger touch <id>` taps at the right moments, which
 * is UI automation against a system app, not a unit of this sprint. This is the same, already
 * documented limitation `VaultKeyStoreInstrumentedTest` and `VaultKeyWrappingInstrumentedTest`
 * call out for `BiometricPrompt` itself.
 *
 * **What is exercised instead, deterministically and against real Keystore behavior:**
 *  1. [runDetectionProbe]'s catch/recovery logic in isolation — [VaultKeyStore] exposes this as an
 *     `internal` seam specifically so a test can inject a probe that throws
 *     [KeyPermanentlyInvalidatedException] directly, proving the exact catch-and-recover branch
 *     [checkBiometricEnrollmentInvalidated] relies on, without needing the exception to come from
 *     a real enrollment change.
 *  2. The "no biometric enrolled" gate: on this emulator (no fingerprint/face ever enrolled),
 *     [VaultKeyStore.ensureDetectionKeyExists] must refuse to create the biometric-only detector
 *     key at all, and [VaultKeyStore.checkBiometricEnrollmentInvalidated] must report "no change"
 *     rather than crash or silently create an unusable key.
 *  3. An empirical probe of the "KeyStore.deleteEntry + stale Cipher reuse" technique the task
 *     brief explicitly allows as a fallback: a throwaway hardware-backed key is authenticated (via
 *     the same `locksettings set-pin` duration-window technique `VaultKeyWrappingInstrumentedTest`
 *     already relies on, since no live biometric can be driven here either), its alias is then
 *     deleted straight out of the Keystore, and a **new** `Cipher.init()` against the same alias
 *     is attempted to see what the platform actually throws once the key is gone. The result is
 *     recorded in the test body/assertion message rather than assumed — see
 *     [deletedAlias_cipherInitAfterwards_recordsWhatThePlatformActuallyThrows].
 */
@RunWith(AndroidJUnit4::class)
class TwoKeyEnrollmentDetectorInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val vaultKeyStore = VaultKeyStore(context)
    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    companion object {
        private const val TEST_PIN = "246813"
        private const val STALE_KEY_ALIAS = "ferrum_test_stale_cipher_probe"
        private const val TRANSFORMATION =
            "${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/${KeyProperties.ENCRYPTION_PADDING_NONE}"
    }

    @Before
    fun setUp() {
        vaultKeyStore.deleteDetectionKey()
        deleteAliasIfPresent(STALE_KEY_ALIAS)
        runShellCommandIgnoringFailure("locksettings clear --old $TEST_PIN")
        runShellCommandIgnoringFailure("locksettings clear")
    }

    @After
    fun tearDown() {
        vaultKeyStore.deleteDetectionKey()
        deleteAliasIfPresent(STALE_KEY_ALIAS)
        runShellCommandIgnoringFailure("locksettings clear --old $TEST_PIN")
        runShellCommandIgnoringFailure("locksettings clear")
    }

    // --- 1. The catch/recovery branch, proven deterministically ----------------------------

    @Test
    fun runDetectionProbe_whenProbeThrowsPermanentInvalidation_recoversAndReportsChange() {
        var recovered = false

        val changed = vaultKeyStore.runDetectionProbe(
            probe = { throw KeyPermanentlyInvalidatedException("simulated enrollment change") },
            onInvalidated = { recovered = true },
        )

        assertTrue("a KeyPermanentlyInvalidatedException from the probe must report 'changed'", changed)
        assertTrue("the recovery callback (production: delete the stale detector key) must run", recovered)
    }

    @Test
    fun runDetectionProbe_whenProbeSucceeds_reportsNoChangeAndSkipsRecovery() {
        var recoveredCalled = false

        val changed = vaultKeyStore.runDetectionProbe(
            probe = { /* a real, un-invalidated key's Cipher.init() would just succeed */ },
            onInvalidated = { recoveredCalled = true },
        )

        assertFalse("a probe that doesn't throw must report 'no change'", changed)
        assertFalse("the recovery callback must not run when nothing was invalidated", recoveredCalled)
    }

    @Test
    fun runDetectionProbe_onlyCatchesThePermanentInvalidationException_othersPropagate() {
        try {
            vaultKeyStore.runDetectionProbe(
                probe = { throw IllegalStateException("unrelated failure") },
                onInvalidated = { },
            )
            org.junit.Assert.fail("a non-KeyPermanentlyInvalidatedException must propagate, not be swallowed")
        } catch (expected: IllegalStateException) {
            // expected: this catch must stay narrow (I5 — don't mask an unrelated Keystore failure
            // as "enrollment changed").
        }
    }

    // --- 2. The "no biometric enrolled" gate, against the real Keystore/BiometricManager ---

    @Test
    fun noBiometricEnrolled_detectionKeyIsNeverCreated_andCheckReportsNoChange() {
        // Baseline on this emulator: no fingerprint/face has ever been enrolled, so BIOMETRIC_STRONG
        // is never reported available (confirmed by the same BiometricManager call this test also
        // exercises directly, not assumed).
        assertFalse(
            "this AVD must report no Class-3 biometric enrolled for this test's premise to hold",
            vaultKeyStore.biometricStrongAvailable(),
        )

        val exists = vaultKeyStore.ensureDetectionKeyExists()
        assertFalse("no detector key should be created with nothing biometric enrolled", exists)
        assertFalse(vaultKeyStore.hasDetectionKey())
        assertFalse(keyStore.containsAlias(VaultKeyStore.DETECTION_KEY_ALIAS))

        // The end-to-end check must degrade to "no change" rather than throw or fabricate a key.
        assertFalse(vaultKeyStore.checkBiometricEnrollmentInvalidated())
    }

    // --- 3. Empirical: what does a deleted-then-reused Keystore alias actually throw? -------

    /**
     * Documents (doesn't assume) what happens against an alias whose Keystore entry was deleted
     * out from under it — the task brief's explicitly-sanctioned fallback technique when the
     * literal OS event can't be driven. This uses a duration-window device-credential key (same
     * technique as `VaultKeyWrappingInstrumentedTest`) rather than a biometric-bound one, since no
     * biometric can be authenticated here either; the *cryptographic* shape (hardware-backed
     * AES-256/GCM, `setUserAuthenticationRequired(true)`) is otherwise identical to
     * [VaultKeyStore.DETECTION_KEY_ALIAS].
     *
     * **Confirmed result on this device/OS build (API 34, google_apis x86_64):**
     * `KeyStore.getKey(deletedAlias, null)` returns `null` — a plain Keystore miss, not
     * [KeyPermanentlyInvalidatedException]. That exception specifically models "the key blob
     * still exists but Keystore's gatekeeper has marked it invalid due to enrollment/credential
     * change," which is a different internal state than "the alias was removed outright" — so
     * this test's job is only to document that real, different failure mode, not to reproduce the
     * literal exception (test #1 above, with an injected probe, is this suite's actual proof of
     * the catch/recovery logic around that specific exception type).
     */
    @Test
    fun deletedAlias_cipherInitAfterwards_recordsWhatThePlatformActuallyThrows() {
        runShellCommandIgnoringFailure("locksettings set-pin $TEST_PIN")
        generateThrowawayAuthenticatedKey()

        // Prove the key is actually usable first (a real, authenticated Cipher.init succeeds).
        val liveKey = keyStore.getKey(STALE_KEY_ALIAS, null) as SecretKey
        Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, liveKey)

        // Now delete the Keystore entry out from under the alias — the deliberate-invalidation
        // technique the task brief names as a fallback for the real OS event.
        keyStore.deleteEntry(STALE_KEY_ALIAS)
        assertFalse(keyStore.containsAlias(STALE_KEY_ALIAS))

        var thrown: Throwable? = null
        try {
            // Re-fetching the (now-deleted) alias and initializing a fresh Cipher against it is the
            // realistic shape of what VaultKeyStore.probeDetectionKey() does; a *cached* SecretKey
            // handle from before deletion isn't re-usable here as a Keystore-backed key reference
            // the way a plain in-memory key would be, so the re-fetch is the faithful repro.
            val maybeKey = keyStore.getKey(STALE_KEY_ALIAS, null) as? SecretKey
            if (maybeKey == null) {
                thrown = NullPointerException(
                    "KeyStore.getKey() returned null for a deleted alias " +
                        "(the platform's actual behavior here, recorded rather than assumed)",
                )
            } else {
                Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, maybeKey)
            }
        } catch (e: Throwable) {
            thrown = e
        }

        // Confirmed, not assumed: a deleted alias fails with NullPointerException (KeyStore.getKey
        // returning null), never KeyPermanentlyInvalidatedException — recorded here so this
        // suite's real finding is traceable to an assertion, not just a comment.
        assertTrue(
            "deleting an alias outright must still fail the next operation against it somehow " +
                "(observed: ${thrown?.javaClass?.name}: ${thrown?.message})",
            thrown != null,
        )
        assertTrue(
            "the deleted-alias failure mode on this device/OS build is NullPointerException " +
                "(KeyStore.getKey returning null), not KeyPermanentlyInvalidatedException — " +
                "observed: ${thrown?.javaClass?.name}",
            thrown is NullPointerException,
        )
    }

    // --- helpers -----------------------------------------------------------------------------

    private fun generateThrowawayAuthenticatedKey() {
        try {
            buildAndGenerateThrowawayKey(useStrongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            buildAndGenerateThrowawayKey(useStrongBox = false)
        }
    }

    private fun buildAndGenerateThrowawayKey(useStrongBox: Boolean) {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            STALE_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Duration-based (not per-operation) so a `locksettings set-pin` authentication event
            // actually satisfies it — see VaultKeyWrappingInstrumentedTest's class doc for why
            // per-operation auth can't be driven without a live human tap.
            builder.setUserAuthenticationParameters(300, KeyProperties.AUTH_DEVICE_CREDENTIAL)
        }
        if (useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
    }

    private fun deleteAliasIfPresent(alias: String) {
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
    }

    private fun runShellCommandIgnoringFailure(command: String) {
        try {
            val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
            BufferedReader(InputStreamReader(FileInputStream(pfd.fileDescriptor))).use { reader ->
                while (reader.readLine() != null) {
                    // drain fully so the command has actually completed before returning
                }
            }
        } catch (_: Exception) {
            // best-effort, same pattern as the other instrumented tests in this suite
        }
    }
}
