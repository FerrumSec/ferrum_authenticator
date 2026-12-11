package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.IOException
import javax.crypto.Cipher
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * First-time setup creates the vault key in an order that leaves nothing behind when it fails
 * ([VaultKeyManager.createFirstKey]): the prompt, then the key, then its wrapped copy on disk.
 *
 * The key used to be generated before the prompt, so a cancelled prompt left key material in
 * the heap for a key that never came to exist; and a wrapped copy that failed to store was not
 * noticed, so a vault could be created under a key nothing would ever unwrap again.
 *
 * Scratch Keystore alias and scratch preferences only ([ScratchVault]).
 */
@RunWith(AndroidJUnit4::class)
class FirstVaultKeyInstrumentedTest {

    private val scratch = ScratchVault("firstkey")

    @After
    fun tearDown() = scratch.tearDown()

    private fun encryptCipher(): Cipher =
        Cipher.getInstance(VaultKeyStore.TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, scratch.plantKeystoreKey()) }

    private fun knownKey(): ByteArray = ByteArray(32) { (it + 1).toByte() }

    @Test
    fun aPromptThatFails_meansNoKeyWasEverMade_andNothingStored() {
        val manager = scratch.keyManager()
        var generated = 0
        var stored = 0

        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                manager.createFirstKey(
                    obtainCipher = { throw IllegalStateException("the prompt was cancelled") },
                    generate = { generated += 1; knownKey() },
                    store = { stored += 1; true },
                )
            }
        }

        assertEquals("no key may exist before the user has authenticated", 0, generated)
        assertEquals(0, stored)
        assertFalse(manager.hasWrappedKey())
    }

    @Test
    fun theKey_isMadeAfterThePrompt_storedWrapped_andHandedBack() = runBlocking {
        val manager = scratch.keyManager()
        val steps = mutableListOf<String>()
        val cipher = encryptCipher()
        val made = knownKey()

        val key = manager.createFirstKey(
            obtainCipher = { steps += "prompt"; cipher },
            generate = { steps += "generate"; made },
            store = { wrapped -> steps += "store"; manager.persist(wrapped) },
        )

        assertEquals(listOf("prompt", "generate", "store"), steps)
        assertArrayEquals(knownKey(), key)
        assertTrue(manager.hasWrappedKey())

        // What was stored really is that key, wrapped under the Keystore key.
        val prefs = scratch.wrapPrefs()
        val iv = android.util.Base64.decode(prefs.getString("iv", null), android.util.Base64.NO_WRAP)
        val ciphertext = android.util.Base64.decode(prefs.getString("ciphertext", null), android.util.Base64.NO_WRAP)
        val androidKeyStore = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val keystoreKey = androidKeyStore.getKey(scratch.vaultKeyAlias, null) as javax.crypto.SecretKey
        val unwrapped = VaultKeyWrapping.unwrap(
            scratch.decryptCipher(keystoreKey, iv),
            VaultKeyWrapping.WrappedVaultKey(iv, ciphertext),
        )
        assertArrayEquals(knownKey(), unwrapped)
    }

    @Test
    fun aWrappedKeyThatCouldNotBeStored_isAFailure_andTheKeyIsWiped() {
        val manager = scratch.keyManager()
        val cipher = encryptCipher()
        val made = knownKey()

        assertThrows(IOException::class.java) {
            runBlocking {
                manager.createFirstKey(obtainCipher = { cipher }, generate = { made }, store = { false })
            }
        }

        assertArrayEquals("the key must not survive a failed setup", ByteArray(32), made)
        assertFalse(manager.hasWrappedKey())
    }

    @Test
    fun aWrapThatFails_wipesTheKeyToo() {
        val manager = scratch.keyManager()
        // Never initialised, so using it throws.
        val unusable = Cipher.getInstance(VaultKeyStore.TRANSFORMATION)
        val made = knownKey()
        var stored = 0

        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                manager.createFirstKey(obtainCipher = { unusable }, generate = { made }, store = { stored += 1; true })
            }
        }

        assertArrayEquals(ByteArray(32), made)
        assertEquals(0, stored)
    }

    @Test
    fun storing_reportsThatItWasWritten() {
        val manager = scratch.keyManager()

        val written = manager.persist(VaultKeyWrapping.WrappedVaultKey(ByteArray(12) { 1 }, ByteArray(48) { 2 }))

        assertTrue(written)
        assertTrue(manager.hasWrappedKey())
    }
}
