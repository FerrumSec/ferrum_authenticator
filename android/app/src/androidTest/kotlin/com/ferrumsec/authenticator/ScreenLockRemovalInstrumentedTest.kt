package com.ferrumsec.authenticator

import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What the platform really does to the vault's Keystore key when the screen lock is removed and
 * set again — the ordinary way a vault becomes unopenable — and that the app reads it as the
 * platform *saying* so, not as "unknown" and not by inference.
 *
 * This is the one test that changes the device's own screen lock (an emulator's, through
 * `locksettings`, as the other Keystore tests do) and uses the production key parameters: a
 * key that requires authentication for every use, under a scratch alias.
 *
 * The answer differs by Android version, and each is asserted where it applies:
 *
 * - **Android 12 and later** delete an authentication-bound key when the screen lock is
 *   removed. `KeyStore.getKey` then returns `null` because the Keystore answered "not found":
 *   [KeystoreKeyState.ABSENT], with no screen lock and with a new one.
 * - **Android 11** keeps the key's blob, encrypted under a master key it destroys. With no
 *   screen lock the Keystore cannot read it ("uninitialized": [KeystoreKeyState.UNKNOWN] — and
 *   the app says "set a screen lock"); once a new one is set, the platform reports it
 *   permanently invalidated ([KeystoreKeyState.INVALIDATED]) — from `KeyStore.getKey`, as an
 *   `UnrecoverableKeyException` carrying only the message. That branch is this project's
 *   reading of AOSP 11 and has not been run: there is no Android 11 image on the build machine.
 *   **Run this class on one.**
 */
@RunWith(AndroidJUnit4::class)
class ScreenLockRemovalInstrumentedTest {

    private companion object {
        const val TEST_PIN = "135797"
    }

    private val scratch = ScratchVault("lockremoval")

    @Before
    fun setUp() {
        shell("locksettings clear --old $TEST_PIN")
        shell("locksettings clear")
        shell("locksettings set-pin $TEST_PIN")
    }

    @After
    fun tearDown() {
        scratch.tearDown()
        shell("locksettings clear --old $TEST_PIN")
        shell("locksettings clear")
    }

    @Test
    fun removingTheScreenLock_andSettingOneAgain_isReadAsWhatThePlatformSays() {
        val keyStore = scratch.keyStore()
        assumeTrue(
            "needs a screen lock the test could set",
            keyStore.checkCredentialAvailability() is VaultKeyStore.CredentialAvailability.Available,
        )
        keyStore.ensureVaultKeyExists() // the production key: authentication for every use
        val iv = ByteArray(12) { 1 }
        assertEquals("a key just made, under a screen lock", KeystoreKeyState.USABLE, keyStore.readVaultKey(iv))

        shell("locksettings clear --old $TEST_PIN")
        val withNoScreenLock = readOnceItIsNot(KeystoreKeyState.USABLE, keyStore, iv)

        shell("locksettings set-pin $TEST_PIN")
        val withANewScreenLock = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            keyStore.readVaultKey(iv)
        } else {
            readOnceItIsNot(KeystoreKeyState.UNKNOWN, keyStore, iv)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            assertEquals("API ${Build.VERSION.SDK_INT}, no screen lock", KeystoreKeyState.ABSENT, withNoScreenLock)
            assertEquals("API ${Build.VERSION.SDK_INT}, a new screen lock", KeystoreKeyState.ABSENT, withANewScreenLock)
        } else {
            assertEquals("API ${Build.VERSION.SDK_INT}, no screen lock", KeystoreKeyState.UNKNOWN, withNoScreenLock)
            assertEquals("API ${Build.VERSION.SDK_INT}, a new screen lock", KeystoreKeyState.INVALIDATED, withANewScreenLock)
        }
        // Whichever it was, reading it made nothing.
        assertFalse(
            java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                .aliases().toList().contains("${scratch.vaultKeyAlias}_keystore_probe"),
        )
    }

    @Test
    fun anOpenVault_locksOnReturn_onceThePhonesScreenLockIsReallyGone() {
        // The app's own check, against the emulator's real screen lock: set (by setUp), then
        // removed while the app is "in the background".
        scratch.writeVaultFile()
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        val viewModel = scratch.newViewModelAskingThePhoneAboutItsScreenLock()
        scratch.onMain {
            viewModel.settingsRepository.setAutoLockTiming(AutoLockTiming.FIVE_MINUTES)
            viewModel.openVault(scratch.vaultKey.copyOf())
            viewModel.onStop(androidx.lifecycle.ProcessLifecycleOwner.get())
            viewModel.onStart(androidx.lifecycle.ProcessLifecycleOwner.get())
        }
        assertFalse("the phone has a screen lock: back within the idle window, still open", viewModel.isLocked)

        scratch.onMain { viewModel.onStop(androidx.lifecycle.ProcessLifecycleOwner.get()) }
        shell("locksettings clear --old $TEST_PIN")
        awaitNoSecureScreenLock()
        scratch.onMain { viewModel.onStart(androidx.lifecycle.ProcessLifecycleOwner.get()) }

        assertTrue("no screen lock any more: locked, whatever the idle window says", viewModel.isLocked)
        assertFalse(viewModel.vaultRepository.isOpen())
    }

    private fun awaitNoSecureScreenLock() {
        val keyStore = scratch.keyStore()
        var waited = 0
        while (keyStore.checkCredentialAvailability() !is VaultKeyStore.CredentialAvailability.NoDeviceCredential && waited < 10_000) {
            Thread.sleep(250)
            waited += 250
        }
    }

    /** The platform acts on a lock change a moment after `locksettings` returns. */
    private fun readOnceItIsNot(still: KeystoreKeyState, keyStore: VaultKeyStore, iv: ByteArray): KeystoreKeyState {
        var state = keyStore.readVaultKey(iv)
        var waited = 0
        while (state == still && waited < 10_000) {
            Thread.sleep(250)
            waited += 250
            state = keyStore.readVaultKey(iv)
        }
        return state
    }

    private fun shell(command: String) {
        try {
            val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
            ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes() }
        } catch (e: Exception) {
            // As the other Keystore tests: "no such credential to clear" is not a failure.
        }
    }
}
