package com.ferrumsec.authenticator

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * Everything a test needs to stand in for "this phone's vault" without touching the real one:
 * a scratch vault file, scratch preference files and scratch Keystore aliases, all named after
 * [tag], and real [AppViewModel]s built over them.
 *
 * Nothing here ever uses `VaultPaths.vaultFile`, the app's own preference files or the
 * production Keystore aliases, so these tests are safe on a phone that holds a real vault.
 * Call [tearDown] from the test's `@After`.
 *
 * The Keystore key a test can plant ([plantKeystoreKey]) is a real `AndroidKeyStore` AES/GCM
 * key, but one that does not require user authentication — a test has no way to answer a
 * `BiometricPrompt`. That is enough for everything decided *about* the key (is it there, does
 * it accept this blob); the prompt itself is outside what these tests can drive.
 */
internal class ScratchVault(private val tag: String) {

    val app: Application = ApplicationProvider.getApplicationContext()

    val vaultFile = File(app.cacheDir, "scratch-$tag.ferrumvault")
    val vaultKey: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
    var clock = 0L

    private val appPrefsName = "ferrum_scratch_${tag}_app"
    private val wrapPrefsName = "ferrum_scratch_${tag}_wrap"
    private val keystorePrefsName = "ferrum_scratch_${tag}_keystore"
    private val settingsPrefsName = "ferrum_scratch_${tag}_settings"
    val vaultKeyAlias = "ferrum_scratch_${tag}_vault_key"
    val detectionKeyAlias = "ferrum_scratch_${tag}_detector"

    private val androidKeyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val created = mutableListOf<AppViewModel>()

    init {
        reset()
    }

    fun onMain(block: () -> Unit) {
        InstrumentationRegistry.getInstrumentation().runOnMainSync(block)
    }

    fun appPrefs(): SharedPreferences = app.getSharedPreferences(appPrefsName, Context.MODE_PRIVATE)
    fun wrapPrefs(): SharedPreferences = app.getSharedPreferences(wrapPrefsName, Context.MODE_PRIVATE)
    fun settings(): SettingsRepository = SettingsRepository(app, settingsPrefsName)
    fun keyStore(): VaultKeyStore = VaultKeyStore(app, vaultKeyAlias, detectionKeyAlias, keystorePrefsName)
    fun keyManager(keyStore: VaultKeyStore = keyStore()): VaultKeyManager =
        VaultKeyManager(app, keyStore, vaultFile, wrapPrefsName)

    // --- What is "on the device" -----------------------------------------------------------------

    fun setOnboardingFlag(complete: Boolean) {
        appPrefs().edit().putBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, complete).commit()
    }

    /** A wrapped-key record, as first-time setup leaves one. The bytes are arbitrary. */
    fun plantWrappedKey(iv: ByteArray = ByteArray(12) { 7 }, ciphertext: ByteArray = ByteArray(48) { 9 }) {
        keyManager().persist(VaultKeyWrapping.WrappedVaultKey(iv, ciphertext))
    }

    /** A real Keystore key under the scratch vault-key alias (no user authentication required). */
    fun plantKeystoreKey(): SecretKey = generateKey(vaultKeyAlias)

    fun plantDetectionKey(): SecretKey = generateKey(detectionKeyAlias)

    private fun generateKey(alias: String): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    fun hasKeystoreKey(): Boolean = androidKeyStore.containsAlias(vaultKeyAlias)
    fun hasDetectionKey(): Boolean = androidKeyStore.containsAlias(detectionKeyAlias)

    /** Wraps [vaultKey] under the planted Keystore key and stores it — a complete, openable setup. */
    fun plantWrappedKeyUnder(key: SecretKey) {
        val cipher = Cipher.getInstance(VaultKeyStore.TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        keyManager().persist(VaultKeyWrapping.wrap(cipher, vaultKey))
    }

    fun decryptCipher(key: SecretKey, iv: ByteArray): Cipher =
        Cipher.getInstance(VaultKeyStore.TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(VaultKeyStore.GCM_TAG_BITS, iv))
        }

    /** A real vault file sealed under [key], holding one account. */
    fun writeVaultFile(key: ByteArray = vaultKey) {
        VaultHandle(vaultFile.absolutePath, key).use { handle ->
            handle.addEntry(
                validateManualEntry(
                    otpType = FfiOtpType.TOTP,
                    issuer = "Example",
                    account = "alice@example.com",
                    secretBase32 = "JBSWY3DPEHPK3PXP",
                    algorithm = FfiAlgorithm.SHA1,
                    digits = 6u,
                    periodSecs = 30UL,
                    counter = null,
                ),
            )
        }
    }

    // --- ViewModels ----------------------------------------------------------------------------------

    /**
     * A new `AppViewModel` over this scratch state — what a new process, or an Activity
     * re-created without its retained ViewModel, gets. Built on the main thread, as
     * `by viewModels()` would (it registers on `ProcessLifecycleOwner`).
     */
    fun newViewModel(): AppViewModel {
        lateinit var viewModel: AppViewModel
        onMain {
            val keyStore = keyStore()
            viewModel = AppViewModel(
                application = app,
                vaultRepository = VaultRepository(vaultFile),
                appPrefs = appPrefs(),
                autoLockPolicy = AutoLockPolicy(now = { clock }),
                vaultKeyStore = keyStore,
                vaultKeyManager = keyManager(keyStore),
                settingsRepository = settings(),
            )
        }
        created += viewModel
        return viewModel
    }

    /** The ordinary returning user: onboarding done, a vault set up on this phone, app just started. */
    fun returningUserViewModel(): AppViewModel {
        setOnboardingFlag(true)
        plantWrappedKeyUnder(plantKeystoreKey())
        return newViewModel()
    }

    // --- Housekeeping --------------------------------------------------------------------------------

    private fun reset() {
        vaultFile.delete()
        File(vaultFile.path + ".tmp").delete()
        listOf(appPrefsName, wrapPrefsName, keystorePrefsName, settingsPrefsName).forEach {
            app.getSharedPreferences(it, Context.MODE_PRIVATE).edit().clear().commit()
        }
        listOf(vaultKeyAlias, detectionKeyAlias).forEach {
            if (androidKeyStore.containsAlias(it)) androidKeyStore.deleteEntry(it)
        }
    }

    fun tearDown() {
        onMain {
            created.forEach { viewModel ->
                viewModel.lockVault()
                ProcessLifecycleOwner.get().lifecycle.removeObserver(viewModel)
            }
        }
        created.clear()
        reset()
        listOf(appPrefsName, wrapPrefsName, keystorePrefsName, settingsPrefsName).forEach {
            app.deleteSharedPreferences(it)
        }
    }
}
