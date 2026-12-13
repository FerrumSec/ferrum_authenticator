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
 * production Keystore aliases: what these tests read and write is theirs alone.
 *
 * **That is not permission to run them on a phone that holds a real vault.** Running any
 * instrumented test means installing the test build, and Gradle's `connected…AndroidTest` task
 * uninstalls the app from every attached device when it finishes — which deletes that phone's
 * vault, whatever the tests themselves touched. Emulator only, pinned to its serial.
 *
 * Call [tearDown] from the test's `@After`.
 *
 * **Every instance has names of its own** — its vault directory, its four preference files, its
 * two Keystore aliases all carry the tag *and a serial number*. Until 2026-12-13 they carried the
 * tag alone, so every test of a class used the same names and "started clean" by deleting what
 * was under them. That is not the same as nobody writing there any more:
 *
 * - `SharedPreferences.apply()` — which is how the app writes every setting — changes the value
 *   in memory at once and writes the file about 100 ms later. Deleting the file in between does
 *   not cancel that write; it finds no file and writes one. So what a test's view model recorded
 *   in its last 100 ms was put back *after* the next test's clean start, and read by it. A full
 *   run failed that way once (`ScratchVaultIsolationInstrumentedTest` has the history).
 * - A straggler — a view model still being told of an import when its test ended, a handle still
 *   inside a save — writes whenever it gets there.
 *
 * Under names of its own, neither can reach a later test: nothing reads what is written under a
 * finished test's names. And [tearDown] first makes the platform finish every write the app
 * queued for this instance's files, so that deleting them is the end of them and nothing is
 * left on the device.
 *
 * The Keystore key a test can plant ([plantKeystoreKey]) is a real `AndroidKeyStore` AES/GCM
 * key, but one that does not require user authentication — a test has no way to answer a
 * `BiometricPrompt`. That is enough for everything decided *about* the key (is it there, does
 * it accept this blob); the prompt itself is outside what these tests can drive.
 */
internal class ScratchVault(private val tag: String) {

    val app: Application = ApplicationProvider.getApplicationContext()

    /** What everything of this instance is named after: its tag, and a number no other instance in this process has. */
    private val own = "${tag}_${serial.incrementAndGet()}"

    /** Its own directory, so a test can make the vault file unreachable or undeletable. */
    val vaultDir = File(app.cacheDir, "scratch-$own").apply { mkdirs() }
    val vaultFile = File(vaultDir, "scratch-$tag.ferrumvault")
    val vaultKey: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
    var clock = 0L

    /**
     * What the ViewModels built here are told about the phone's screen lock. The emulator has
     * none (the suite starts that way on purpose), so the real check would lock every open
     * vault the moment a test brought the app "to the foreground".
     */
    var secureScreenLock = true

    private val appPrefsName = "ferrum_scratch_${own}_app"
    val wrapPrefsName = "ferrum_scratch_${own}_wrap"
    private val keystorePrefsName = "ferrum_scratch_${own}_keystore"
    private val settingsPrefsName = "ferrum_scratch_${own}_settings"
    val vaultKeyAlias = "ferrum_scratch_${own}_vault_key"
    val detectionKeyAlias = "ferrum_scratch_${own}_detector"

    /** The preference files the app writes with `apply()`; the wrapped key's is only ever written with `commit()`. */
    private val prefsWrittenLate get() = listOf(appPrefsName, keystorePrefsName, settingsPrefsName)

    private val androidKeyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val created = mutableListOf<AppViewModel>()

    init {
        sweepWhatEarlierInstancesLeft()
        reset()
    }

    fun onMain(block: () -> Unit) {
        InstrumentationRegistry.getInstrumentation().runOnMainSync(block)
    }

    fun appPrefs(): SharedPreferences = app.getSharedPreferences(appPrefsName, Context.MODE_PRIVATE)
    fun wrapPrefs(): SharedPreferences = app.getSharedPreferences(wrapPrefsName, Context.MODE_PRIVATE)
    fun settings(): SettingsRepository = SettingsRepository(app, settingsPrefsName)
    /** [platform] replaces the Keystore calls a reading is made of — to make the Keystore fail to answer. */
    fun keyStore(platform: KeystorePlatform? = null): VaultKeyStore =
        VaultKeyStore(app, vaultKeyAlias, detectionKeyAlias, keystorePrefsName, platform)
    fun keyManager(keyStore: VaultKeyStore = keyStore()): VaultKeyManager =
        VaultKeyManager(app, keyStore, vaultFile, wrapPrefsName)

    /** The wrapped key's preferences file, where the platform keeps it. */
    val wrapPrefsFile: File get() = File(app.dataDir, "shared_prefs/$wrapPrefsName.xml")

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
    fun newViewModel(
        platform: KeystorePlatform? = null,
        repository: VaultRepository = VaultRepository(vaultFile),
    ): AppViewModel {
        lateinit var viewModel: AppViewModel
        onMain {
            val keyStore = keyStore(platform)
            viewModel = AppViewModel(
                application = app,
                vaultRepository = repository,
                appPrefs = appPrefs(),
                autoLockPolicy = AutoLockPolicy(now = { clock }),
                vaultKeyStore = keyStore,
                vaultKeyManager = keyManager(keyStore),
                settingsRepository = settings(),
                hasSecureScreenLock = { secureScreenLock },
            )
        }
        created += viewModel
        return viewModel
    }

    /**
     * As [newViewModel], but asking the phone itself whether it has a secure screen lock — the
     * app's own check, for the one test that changes the emulator's screen lock to see it.
     */
    fun newViewModelAskingThePhoneAboutItsScreenLock(): AppViewModel {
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
        // A test may have taken permissions away to make something unreachable.
        vaultDir.setReadable(true)
        vaultDir.setWritable(true)
        vaultDir.setExecutable(true)
        vaultDir.mkdirs()
        vaultFile.delete()
        File(vaultFile.path + ".tmp").delete()
        listOf(wrapPrefsFile, File(wrapPrefsFile.path + ".bak")).forEach {
            it.setReadable(true)
            if (it.isDirectory) it.deleteRecursively()
        }
        // Deleted, not emptied: an empty preferences file is not "no wrapped key" — it is a
        // file that should hold one and does not, which the app reads as "unknown".
        listOf(appPrefsName, wrapPrefsName, keystorePrefsName, settingsPrefsName).forEach {
            app.deleteSharedPreferences(it)
        }
        listOf(vaultKeyAlias, detectionKeyAlias, "${vaultKeyAlias}_keystore_probe").forEach {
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
        finishQueuedWrites()
        reset()
        vaultDir.deleteRecursively()
    }

    /**
     * Makes the platform carry out, now, every write the app has queued with `apply()` for this
     * instance's preference files — so that the delete that follows is not undone 100 ms later
     * by a write that finds no file and makes one.
     *
     * A `commit()` on the same preferences object does that: with a write of that object still
     * queued it cannot run ahead of it, so it has the queue run — in order — and waits. An
     * empty one changes nothing.
     */
    private fun finishQueuedWrites() {
        prefsWrittenLate.forEach { name ->
            app.getSharedPreferences(name, Context.MODE_PRIVATE).edit().commit()
        }
    }

    /**
     * Removes what instances before this one, with this tag, left on the device: a file a
     * straggler wrote after its test was torn down, or everything of a run that was killed
     * half-way. Nothing reads any of it — each instance has names of its own — so this is
     * tidiness, not isolation. (Also what builds before 2026-12-13 left, under the tag alone.)
     */
    private fun sweepWhatEarlierInstancesLeft() {
        val earlier = Regex("${Regex.escape(tag)}(_\\d+)?")
        val prefs = Regex("ferrum_scratch_${earlier.pattern}_(app|wrap|keystore|settings)")
        File(app.dataDir, "shared_prefs").listFiles().orEmpty().forEach { file ->
            val name = file.name.removeSuffix(".bak").removeSuffix(".xml")
            if (prefs.matches(name)) {
                file.setReadable(true)
                if (file.isDirectory) file.deleteRecursively()
                app.deleteSharedPreferences(name)
            }
        }
        val directory = Regex("scratch-${earlier.pattern}")
        app.cacheDir.listFiles().orEmpty().filter { it.isDirectory && directory.matches(it.name) && it != vaultDir }.forEach {
            it.setReadable(true)
            it.setWritable(true)
            it.setExecutable(true)
            it.deleteRecursively()
        }
        val alias = Regex("ferrum_scratch_${earlier.pattern}_(vault_key|detector)(_keystore_probe)?")
        androidKeyStore.aliases().toList().filter { alias.matches(it) }.forEach { androidKeyStore.deleteEntry(it) }
    }

    private companion object {
        /** One number per instance, for the life of the test process. */
        val serial = java.util.concurrent.atomic.AtomicInteger()
    }
}
