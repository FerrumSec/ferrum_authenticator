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

        var discarded = 0

        assertThrows(IOException::class.java) {
            runBlocking {
                manager.createFirstKey(
                    obtainCipher = { cipher },
                    generate = { made },
                    store = { false },
                    discardKeystoreKey = { discarded += 1 },
                )
            }
        }

        assertArrayEquals("the key must not survive a failed setup", ByteArray(32), made)
        assertEquals("nor the Keystore key the prompt was for", 1, discarded)
        assertFalse(manager.hasWrappedKey())
    }

    // --- A store that fails for real: the disk, not a stand-in --------------------------------------

    /**
     * Makes the scratch wrapped-key preferences file impossible to write: a non-empty directory
     * where the file goes, and another where its backup goes. `SharedPreferences.commit()` then
     * does what it does on a full disk — updates its in-memory map, fails the write, and
     * returns `false`.
     */
    private fun makeThePreferencesFileUnwritable() {
        for (path in listOf(scratch.wrapPrefsFile, java.io.File(scratch.wrapPrefsFile.path + ".bak"))) {
            path.parentFile!!.mkdirs()
            assertTrue(path.mkdir())
            java.io.File(path, "in-the-way").writeText("x")
        }
    }

    @Test
    fun aStoreThatDoesNotReachTheDisk_isNotStored_andLeavesNoWrappedKeyInMemoryEither() {
        makeThePreferencesFileUnwritable()
        val manager = scratch.keyManager()

        val stored = manager.persist(VaultKeyWrapping.WrappedVaultKey(ByteArray(12) { 1 }, ByteArray(48) { 2 }))

        assertFalse("commit() failed: this is not stored", stored)
        // What the review found: commit() had already put both values in the in-memory map, so
        // for the rest of the process there "was" a wrapped key — one that existed only in RAM.
        // Looked at first, before anything else has a chance to make the platform reload: the
        // failed store itself must have removed it.
        assertFalse("SharedPreferences' own in-memory copy", scratch.wrapPrefs().contains("iv"))
        assertFalse(scratch.wrapPrefs().contains("ciphertext"))
        assertFalse(manager.hasWrappedKey())
        assertFalse("a second look, as the Lock screen takes one", scratch.keyManager().hasWrappedKey())
    }

    @Test
    fun aSetupWhoseStoreFailsOnDisk_endsWithNoKeyAnywhere_andTheAppIsNotLocked() {
        makeThePreferencesFileUnwritable()
        val keyStore = scratch.keyStore()
        val manager = scratch.keyManager(keyStore)
        val cipher = encryptCipher() // plants the scratch Keystore key, as the prompt's key
        val made = knownKey()
        assertTrue(scratch.hasKeystoreKey())

        assertThrows(IOException::class.java) {
            runBlocking {
                manager.createFirstKey(
                    obtainCipher = { cipher },
                    generate = { made },
                    store = manager::persist,
                    discardKeystoreKey = keyStore::deleteVaultKey,
                )
            }
        }

        assertArrayEquals(ByteArray(32), made)
        assertFalse(manager.hasWrappedKey())
        assertFalse("the Keystore key made for this setup is removed", scratch.hasKeystoreKey())
        // And the app does not then show a Lock screen over a vault that does not exist — which
        // is how the first saved account came to be written under a key held only in memory.
        val viewModel = scratch.newViewModel()
        assertFalse(viewModel.isLocked)
        assertEquals(LockState.EntryScreen.ONBOARDING, viewModel.entryScreen)
    }

    @Test
    fun stored_meansTheFileOnDiskHoldsIt() {
        val manager = scratch.keyManager()
        val wrapped = VaultKeyWrapping.WrappedVaultKey(ByteArray(12) { 6 }, ByteArray(48) { 7 })

        assertTrue(manager.persist(wrapped))

        val onDisk = scratch.wrapPrefsFile.readText()
        assertTrue(onDisk.contains(android.util.Base64.encodeToString(wrapped.iv, android.util.Base64.NO_WRAP)))
        assertTrue(onDisk.contains(android.util.Base64.encodeToString(wrapped.ciphertext, android.util.Base64.NO_WRAP)))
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
