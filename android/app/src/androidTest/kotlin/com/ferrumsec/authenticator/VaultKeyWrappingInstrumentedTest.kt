package com.ferrumsec.authenticator

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.BufferedReader
import java.io.FileInputStream
import java.io.InputStreamReader
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented test proving the S3 "key-bytes problem" solution actually round-trips: a random
 * 32-byte vault key, wrapped (AES/GCM-encrypted) under a real `AndroidKeyStore`-resident key,
 * unwraps back to the exact same 32 bytes.
 *
 * This exercises [VaultKeyWrapping.wrap]/[VaultKeyWrapping.unwrap] (the pure byte-math half of
 * [VaultKeyManager]) against real `Cipher` instances backed by a real hardware-backed Keystore
 * key — not mocks, not a fake in-memory cipher.
 *
 * **Why this builds its own throwaway key rather than reusing `VaultKeyStore.VAULT_KEY_ALIAS`:**
 * an earlier version of this test used the production alias directly and consistently hit
 * `IllegalBlockSizeException` from `Cipher.doFinal()` (both directions), even after a
 * `locksettings set-pin` — a real, reproducible finding, not a flake. The production key is built
 * with `setUserAuthenticationParameters(0, ...)` (S2/`VaultKeyStore`'s "per-operation"
 * authentication, timeout `0`), which Android's Gatekeeper binds to the *specific* operation's
 * challenge — only a live `BiometricPrompt.CryptoObject` confirmation produces an auth token valid
 * for that exact `doFinal()` call. Setting the device PIN via `adb shell locksettings` is a real
 * authentication event (confirmed elsewhere in this suite, see `VaultKeyStoreInstrumentedTest`),
 * but it is not bound to this specific Cipher operation's challenge, so per-operation-auth
 * `doFinal()` still fails without a live human tap or an enrolled virtual fingerprint — the same
 * documented UI limitation every test in this suite works around, just surfacing at a different
 * API call than `VaultKeyStoreInstrumentedTest` happened to probe.
 *
 * This test's throwaway key instead uses a **duration-based** auth window
 * (`setUserAuthenticationParameters(300, AUTH_DEVICE_CREDENTIAL)` — "authenticated at some point in
 * the last 5 minutes," not "authenticated for this exact operation"), which a `locksettings
 * set-pin` genuinely satisfies. This is a different authentication *policy* than production's, but
 * the exact same **cryptographic** primitive (hardware-backed `AndroidKeyStore` AES-256/GCM key,
 * same transformation, same StrongBox-or-TEE residency) — so it proves what this test is actually
 * responsible for proving: that [VaultKeyWrapping]'s AES/GCM wrap/unwrap byte-math round-trips
 * correctly against a real Keystore-resident key. Whether the *production* key's per-operation
 * policy is correctly configured is `VaultKeyStoreInstrumentedTest`'s job (and is already covered
 * there via `KeyInfo`), not re-tested here.
 */
@RunWith(AndroidJUnit4::class)
class VaultKeyWrappingInstrumentedTest {

    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    companion object {
        private const val TEST_PIN = "135797"
        private const val TEST_ALIAS = "ferrum_test_wrap_unwrap_probe"
        private const val TRANSFORMATION =
            "${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/${KeyProperties.ENCRYPTION_PADDING_NONE}"
    }

    @Before
    fun setUp() {
        deleteAliasIfPresent()
        runShellCommandIgnoringFailure("locksettings clear --old $TEST_PIN")
        runShellCommandIgnoringFailure("locksettings clear")
        runShellCommandIgnoringFailure("locksettings set-pin $TEST_PIN")
        generateThrowawayKey()
    }

    @After
    fun tearDown() {
        deleteAliasIfPresent()
        runShellCommandIgnoringFailure("locksettings clear --old $TEST_PIN")
        runShellCommandIgnoringFailure("locksettings clear")
    }

    @Test
    fun wrapThenUnwrap_recoversTheExactSameThirtyTwoBytes() {
        val key = keyStore.getKey(TEST_ALIAS, null) as SecretKey

        val originalKeyBytes = ByteArray(32)
        SecureRandom().nextBytes(originalKeyBytes)

        // --- wrap: ENCRYPT_MODE cipher against the real Keystore key ---
        val encryptCipher = Cipher.getInstance(TRANSFORMATION)
        encryptCipher.init(Cipher.ENCRYPT_MODE, key)
        val wrapped = VaultKeyWrapping.wrap(encryptCipher, originalKeyBytes)

        // The wrapped ciphertext must not just be the plaintext key sitting there unencrypted.
        assertNotEquals(
            "wrapped ciphertext must differ from the plaintext vault key",
            originalKeyBytes.toList(),
            wrapped.ciphertext.toList(),
        )

        // --- unwrap: DECRYPT_MODE cipher, same key, same IV ---
        val decryptCipher = Cipher.getInstance(TRANSFORMATION)
        decryptCipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(VaultKeyStore.GCM_TAG_BITS, wrapped.iv),
        )
        val recovered = VaultKeyWrapping.unwrap(decryptCipher, wrapped)

        assertArrayEquals(
            "unwrap must recover the exact original 32-byte vault key",
            originalKeyBytes,
            recovered,
        )
    }

    @Test
    fun eachWrap_usesAFreshIv() {
        val key = keyStore.getKey(TEST_ALIAS, null) as SecretKey
        val keyBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }

        val firstCipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        val first = VaultKeyWrapping.wrap(firstCipher, keyBytes)

        val secondCipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        val second = VaultKeyWrapping.wrap(secondCipher, keyBytes)

        assertFalse(
            "every wrap must use a fresh nonce/IV, even for the same plaintext key",
            first.iv.contentEquals(second.iv),
        )
    }

    /**
     * Same shape as [VaultKeyStore]'s own key (AES-256/GCM, hardware-backed, StrongBox where
     * available, user-authentication-required) except for a duration-based rather than
     * per-operation auth window — see the class doc for why.
     */
    private fun generateThrowawayKey() {
        try {
            buildAndGenerate(useStrongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            buildAndGenerate(useStrongBox = false)
        }
    }

    private fun buildAndGenerate(useStrongBox: Boolean) {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            TEST_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(300, KeyProperties.AUTH_DEVICE_CREDENTIAL)
        }
        if (useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
    }

    private fun deleteAliasIfPresent() {
        if (keyStore.containsAlias(TEST_ALIAS)) {
            keyStore.deleteEntry(TEST_ALIAS)
        }
    }

    private fun runShellCommandIgnoringFailure(command: String) {
        try {
            val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
            BufferedReader(InputStreamReader(FileInputStream(pfd.fileDescriptor))).use { reader ->
                while (reader.readLine() != null) {
                    // drain fully
                }
            }
        } catch (_: Exception) {
            // best-effort, same as VaultKeyStoreInstrumentedTest
        }
    }
}
