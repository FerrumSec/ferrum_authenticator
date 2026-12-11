package com.ferrumsec.authenticator

import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.system.ErrnoException
import android.system.OsConstants
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.io.IOException
import java.security.Key
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * "The key is missing" has to be something the phone said.
 *
 * The verdict that a vault can never be opened is what allows it to be erased. It used to be
 * inferred from calls that answer `false` or "empty" when they merely fail —
 * `KeyStore.containsAlias`, `SharedPreferences`, `File.exists` — and, once reached, it was
 * remembered: shown with no retry, never re-read, and trusted by the erase. A Keystore service
 * that did not answer once at start-up was enough to offer, and carry out, the erasure of an
 * intact vault.
 *
 * These tests pin what replaced that:
 *
 * 1. every reading has three answers, and "unknown" never becomes a verdict ([DeviceVaultFacts]);
 * 2. what counts as the platform *saying* a file, a wrapped key or a Keystore key is not there
 *    ([FilePresence], [VaultKeyManager.readWrappedKey], [KeystoreKeyReading]);
 * 3. the erase takes its own reading at the moment it runs and refuses on anything but a
 *    permanent verdict — with the four cases the review named each ending in "try again" and
 *    nothing deleted;
 * 4. the verdict is re-read when the app returns to the foreground;
 * 5. nothing on the unlock path creates a key.
 *
 * Scratch aliases, scratch files ([ScratchVault]); the "Keystore did not answer" cases use a
 * scripted [FakeKeystorePlatform] in place of the Keystore calls, everything else is the real
 * platform.
 */
@RunWith(AndroidJUnit4::class)
class DeviceVaultStateInstrumentedTest {

    private val scratch = ScratchVault("devicestate")

    @After
    fun tearDown() = scratch.tearDown()

    private fun onMain(block: () -> Unit) = scratch.onMain(block)

    private val missing = DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_MISSING)
    private val invalidated = DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_INVALIDATED)

    // --- 1. Three answers, and what follows from them -----------------------------------------------

    @Test
    fun anUnknownReading_neverYieldsAVerdict() {
        val keyStates = listOf(null) + KeystoreKeyState.values().toList()
        for (vaultFile in Presence.values()) for (wrappedKey in Presence.values()) for (key in keyStates) {
            val facts = DeviceVaultFacts(vaultFile, wrappedKey, key)
            val dependsOnAnUnknown = vaultFile == Presence.UNKNOWN ||
                wrappedKey == Presence.UNKNOWN ||
                (wrappedKey == Presence.PRESENT && (key == null || key == KeystoreKeyState.UNKNOWN))

            if (dependsOnAnUnknown) {
                assertEquals("$facts", DeviceVaultAssessment.Undetermined, facts.assessment)
                assertFalse("$facts: nothing may be erased on an unknown", EraseGuard.mayErase(facts, mismatchProofHolds = false))
                assertFalse("$facts: not even with a proof in hand", EraseGuard.mayErase(facts, mismatchProofHolds = true))
                assertNull(LockState.unopenable(facts.assessment, mismatchProofHolds = true))
            } else {
                assertFalse("$facts", facts.assessment == DeviceVaultAssessment.Undetermined)
            }
        }
    }

    @Test
    fun aWrappedKeyFileThatHoldsNoKey_isAFirstRun_onlyWhereThereIsPositivelyNoVaultFile() {
        val keyStates = listOf(null) + KeystoreKeyState.values().toList()
        for (vaultFile in Presence.values()) for (wrappedKey in Presence.values()) for (key in keyStates) {
            val plain = DeviceVaultFacts(vaultFile, wrappedKey, key)
            val debris = plain.copy(wrappedKeyFileHoldsNoKey = true)

            if (vaultFile == Presence.ABSENT && wrappedKey == Presence.UNKNOWN) {
                assertEquals("$debris", DeviceVaultAssessment.FirstRun, debris.assessment)
            } else {
                // Everywhere else the refinement changes nothing: in particular, beside a vault
                // file, or where the vault file's own presence is unknown, it stays what it was.
                assertEquals("$debris", plain.assessment, debris.assessment)
            }
            // And it is never a way to an erase, with or without a proof in hand.
            if (wrappedKey == Presence.UNKNOWN) {
                assertFalse("$debris", EraseGuard.mayErase(debris, mismatchProofHolds = false))
                assertFalse("$debris", EraseGuard.mayErase(debris, mismatchProofHolds = true))
                assertNull(LockState.unopenable(debris.assessment, mismatchProofHolds = true))
            }
        }
    }

    @Test
    fun theVerdicts_followFromPositiveReadingsOnly() {
        // Nothing here: a first run — whatever a stray Keystore key says.
        assertEquals(DeviceVaultAssessment.FirstRun, DeviceVaultFacts(Presence.ABSENT, Presence.ABSENT, null).assessment)
        assertEquals(
            DeviceVaultAssessment.FirstRun,
            DeviceVaultFacts(Presence.ABSENT, Presence.ABSENT, KeystoreKeyState.UNKNOWN).assessment,
        )

        // A vault file and, positively, no wrapped key: the vault key is gone.
        assertEquals(missing, DeviceVaultFacts(Presence.PRESENT, Presence.ABSENT, null).assessment)

        // A wrapped key: everything turns on the Keystore key.
        for (vaultFile in listOf(Presence.PRESENT, Presence.ABSENT)) {
            assertEquals(DeviceVaultAssessment.Openable, DeviceVaultFacts(vaultFile, Presence.PRESENT, KeystoreKeyState.USABLE).assessment)
            assertEquals(missing, DeviceVaultFacts(vaultFile, Presence.PRESENT, KeystoreKeyState.ABSENT).assessment)
            assertEquals(invalidated, DeviceVaultFacts(vaultFile, Presence.PRESENT, KeystoreKeyState.INVALIDATED).assessment)
        }
    }

    @Test
    fun theLockScreen_standsInFrontOfAVault_andOfAnUnreadableOneOnlyIfOnboardingWasFinished() {
        for (flag in listOf(true, false)) {
            assertFalse(LockState.vaultOnDevice(DeviceVaultAssessment.FirstRun, onboardingComplete = flag))
            assertTrue(LockState.vaultOnDevice(DeviceVaultAssessment.Openable, onboardingComplete = flag))
            assertTrue(LockState.vaultOnDevice(missing, onboardingComplete = flag))
        }
        assertTrue(LockState.vaultOnDevice(DeviceVaultAssessment.Undetermined, onboardingComplete = true))
        assertFalse(LockState.vaultOnDevice(DeviceVaultAssessment.Undetermined, onboardingComplete = false))
    }

    @Test
    fun theEraseGuard_wantsAVerdictFromTheReadingItself_orAProofAboutTheseVeryPieces() {
        val allThere = DeviceVaultFacts(Presence.PRESENT, Presence.PRESENT, KeystoreKeyState.USABLE)
        val keyGone = DeviceVaultFacts(Presence.PRESENT, Presence.PRESENT, KeystoreKeyState.ABSENT)
        val firstRun = DeviceVaultFacts(Presence.ABSENT, Presence.ABSENT, null)

        assertTrue(EraseGuard.mayErase(keyGone, mismatchProofHolds = false))
        assertFalse("every piece is there and nothing was proved", EraseGuard.mayErase(allThere, mismatchProofHolds = false))
        assertTrue("every piece is there, and an unlock proved they do not fit", EraseGuard.mayErase(allThere, mismatchProofHolds = true))
        assertFalse("nothing to erase", EraseGuard.mayErase(firstRun, mismatchProofHolds = true))
    }

    // --- 2a. A file ------------------------------------------------------------------------------------

    @Test
    fun aFile_isAbsentOnlyWhenTheFileSystemSaysSo() {
        val file = File(scratch.vaultDir, "presence-probe")
        assertEquals(Presence.ABSENT, FilePresence.of(file))

        file.writeBytes(byteArrayOf(1))
        assertEquals(Presence.PRESENT, FilePresence.of(file))

        // A real failure that is not "no such file": the directory can no longer be searched.
        assertTrue(scratch.vaultDir.setExecutable(false))
        try {
            assertFalse("the old check: File.exists() cannot tell this from a missing file", file.exists())
            assertEquals(Presence.UNKNOWN, FilePresence.of(file))
        } finally {
            scratch.vaultDir.setExecutable(true)
        }
        assertEquals(Presence.PRESENT, FilePresence.of(file))
    }

    @Test
    fun aStatThatFails_forAnyOtherReason_isUnknown() {
        assertEquals(Presence.ABSENT, FilePresence.of { throw ErrnoException("lstat", OsConstants.ENOENT) })
        assertEquals(Presence.ABSENT, FilePresence.of { throw ErrnoException("lstat", OsConstants.ENOTDIR) })
        assertEquals(Presence.UNKNOWN, FilePresence.of { throw ErrnoException("lstat", OsConstants.EIO) })
        assertEquals(Presence.UNKNOWN, FilePresence.of { throw ErrnoException("lstat", OsConstants.EACCES) })
        assertEquals(Presence.UNKNOWN, FilePresence.of { throw SecurityException("denied") })
    }

    // --- 2b. The wrapped key -----------------------------------------------------------------------

    @Test
    fun noPreferencesFile_isTheOnlyThingThatReadsAsNoWrappedKey() {
        assertFalse(scratch.wrapPrefsFile.exists())

        assertSame(VaultKeyManager.WrappedKeyReading.Absent, scratch.keyManager().readWrappedKey())
    }

    @Test
    fun aStoredWrappedKey_readsAsPresent_withTheBytesThatWereStored() {
        val iv = ByteArray(12) { 3 }
        val ciphertext = ByteArray(48) { 4 }
        assertTrue(scratch.keyManager().persist(VaultKeyWrapping.WrappedVaultKey(iv, ciphertext)))

        val reading = scratch.keyManager().readWrappedKey()

        assertTrue(reading is VaultKeyManager.WrappedKeyReading.Present)
        reading as VaultKeyManager.WrappedKeyReading.Present
        assertTrue(reading.wrapped.iv.contentEquals(iv))
        assertTrue(reading.wrapped.ciphertext.contentEquals(ciphertext))
    }

    @Test
    fun anUnparseablePreferencesFile_isUnknown_notAbsent() {
        // SharedPreferences loads a file it cannot parse as an empty one, without a word.
        scratch.wrapPrefsFile.parentFile!!.mkdirs()
        scratch.wrapPrefsFile.writeText("<map><string name=\"iv\">AAAA")

        val reading = scratch.keyManager().readWrappedKey()
        assertSame(VaultKeyManager.WrappedKeyReading.HoldsNoKey, reading)
        assertEquals("which, for any verdict on a vault, is unknown — never absent", Presence.UNKNOWN, reading.presence)
        assertFalse(scratch.keyManager().hasWrappedKey())
    }

    @Test
    fun anUnreadablePreferencesFile_isUnknown_notAbsent() {
        scratch.plantWrappedKey()
        scratch.app.deleteSharedPreferencesCacheOnly(scratch)
        assertTrue(scratch.wrapPrefsFile.setReadable(false))
        try {
            val reading = scratch.keyManager().readWrappedKey()
            assertSame(VaultKeyManager.WrappedKeyReading.HoldsNoKey, reading)
            assertEquals(Presence.UNKNOWN, reading.presence)
        } finally {
            scratch.wrapPrefsFile.setReadable(true)
        }
    }

    @Test
    fun aPreferencesFileThatHoldsSomethingElse_orAKeyOfTheWrongShape_isUnknown() {
        val holdsNoKey = VaultKeyManager.WrappedKeyReading.HoldsNoKey
        assertEquals(Presence.UNKNOWN, holdsNoKey.presence)

        scratch.wrapPrefs().edit().putString("something", "else").commit()
        assertSame(holdsNoKey, scratch.keyManager().readWrappedKey())

        scratch.wrapPrefs().edit().putString("iv", "AAAA").putString("ciphertext", "AAAA").commit()
        assertSame("too short to be a wrapped key", holdsNoKey, scratch.keyManager().readWrappedKey())

        scratch.wrapPrefs().edit().putString("iv", "not base64 !!").putString("ciphertext", "***").commit()
        assertSame(holdsNoKey, scratch.keyManager().readWrappedKey())

        scratch.wrapPrefs().edit().clear().putInt("iv", 7).putInt("ciphertext", 9).commit()
        assertSame("values that are not even text", holdsNoKey, scratch.keyManager().readWrappedKey())
    }

    @Test
    fun aWrappedKeyWhoseFileIsGone_isNotThere_whateverIsStillInMemory() {
        scratch.plantWrappedKey()
        assertTrue(scratch.keyManager().hasWrappedKey())

        // Behind SharedPreferences' back: its in-memory map still has both values.
        assertTrue(scratch.wrapPrefsFile.delete())

        assertSame(VaultKeyManager.WrappedKeyReading.Absent, scratch.keyManager().readWrappedKey())
    }

    @Test
    fun aWrappedKeyThePlatformHolds_whereThisAppDoesNotFindItsFile_isUnknown_neverAbsent() {
        // Where the platform keeps a preferences file is not a public API. If the path this
        // app checks were ever wrong, "no file there" would read as "no wrapped key" — over a
        // key that is in fact stored — and, with a vault file present, as a vault to erase.
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        scratch.writeVaultFile()
        val lookingInTheWrongPlace = VaultKeyManager(
            scratch.app,
            scratch.keyStore(),
            scratch.vaultFile,
            scratch.wrapPrefsName,
            locatePrefsFile = { _, name -> File(scratch.vaultDir, "not-where-it-is/$name.xml") },
        )

        assertSame(VaultKeyManager.WrappedKeyReading.Unknown, lookingInTheWrongPlace.readWrappedKey())
        assertEquals(DeviceVaultAssessment.Undetermined, lookingInTheWrongPlace.readFacts().assessment)
        assertFalse(EraseGuard.mayErase(lookingInTheWrongPlace.readFacts(), mismatchProofHolds = false))

        // And with no vault file either, this is still not a first run: a key is stored
        // somewhere, so this is not "a file that holds no key" — it is not knowing.
        scratch.vaultFile.delete()
        assertEquals(DeviceVaultAssessment.Undetermined, lookingInTheWrongPlace.readFacts().assessment)
    }

    // --- 2c. The Keystore key --------------------------------------------------------------------------

    private val anyCipher: (SecretKey) -> Cipher = { Cipher.getInstance(VaultKeyStore.TRANSFORMATION) }

    private fun read(platform: FakeKeystorePlatform, initCipher: (SecretKey) -> Cipher = anyCipher): KeystoreKeyState =
        KeystoreKeyReading.read(platform, "alias", initCipher).first

    /** `UnrecoverableKeyException`, as the platform throws it for a Keystore error: with a cause. */
    private fun keystoreError(): UnrecoverableKeyException =
        UnrecoverableKeyException("Failed to obtain information about key").apply {
            initCause(KeyStoreException("Keystore not initialized"))
        }

    /** The shape AOSP's `getKey` gives an invalidated key: the message alone, no cause. */
    private fun invalidatedAsGetKeyThrowsIt(): UnrecoverableKeyException =
        UnrecoverableKeyException(KeystoreKeyReading.PLATFORM_INVALIDATED_MESSAGE)

    @Test
    fun aKeystoreThatThrows_isUnknown_whateverItThrows() {
        for (failure in listOf<Exception>(
            keystoreError(),
            UnrecoverableKeyException("Key algorithm unknown"),
            KeyStoreException("Uninitialized keystore"),
            ProviderException("Keystore operation failed"),
            IllegalStateException("anything else"),
            RuntimeException(android.os.DeadObjectException()),
        )) {
            for (sdk in listOf(30, 33, 36)) {
                assertEquals("$failure on API $sdk", KeystoreKeyState.UNKNOWN, read(FakeKeystorePlatform(sdkInt = sdk) { throw failure }))
            }
        }
    }

    @Test
    fun onAndroid12AndLater_aNullKey_isThePlatformSayingNotFound() {
        val platform = FakeKeystorePlatform(sdkInt = 31) { null }

        assertEquals(KeystoreKeyState.ABSENT, read(platform))
        assertEquals("no probe is needed where null is itself the evidence", 0, platform.probeCalls)
    }

    @Test
    fun onAndroid11_aNullKey_isBelievedOnlyIfTheKeystoreShowsItIsAnswering() {
        // Android 11's getKey returns null when the key is missing — and when the call failed.
        val notAnswering = FakeKeystorePlatform(sdkInt = 30, answers = false) { null }
        assertEquals(KeystoreKeyState.UNKNOWN, read(notAnswering))
        assertEquals(1, notAnswering.probeCalls)

        val answering = FakeKeystorePlatform(sdkInt = 30, answers = true) { null }
        assertEquals(KeystoreKeyState.ABSENT, read(answering))
        assertEquals("asked again after the probe", 2, answering.loadKeyCalls)
    }

    @Test
    fun onAndroid11_aProbeThatItselfFails_isUnknown_neverACrash_neverAbsent() {
        // The probe makes a throwaway Keystore key; anything about that can fail.
        for (failure in listOf<Exception>(
            ProviderException("Keystore key generation failed"),
            KeyStoreException("Uninitialized keystore"),
            IllegalStateException("anything"),
            RuntimeException(android.os.DeadObjectException()),
        )) {
            val platform = FakeKeystorePlatform(sdkInt = 30) { null }
            platform.onProbe = { throw failure }

            assertEquals("$failure", KeystoreKeyState.UNKNOWN, read(platform))
            assertEquals("and the key is not asked about again", 1, platform.loadKeyCalls)
        }
    }

    @Test
    fun onAndroid11_aBrandNewInstall_isAFirstRun_withoutTheKeystoreBeingAskedAnything() {
        // First run is "no vault file and no wrapped key" — two readings of the file system.
        // The Keystore has no say in it: it is not read, and the probe is not run. So even a
        // Keystore that fails every call cannot keep a new install out of first-time setup.
        val platform = FakeKeystorePlatform(sdkInt = 30) { throw keystoreError() }
        platform.onProbe = { throw ProviderException("Keystore key generation failed") }
        val manager = scratch.keyManager(scratch.keyStore(platform))

        val facts = manager.readFacts()

        assertEquals(DeviceVaultFacts(Presence.ABSENT, Presence.ABSENT, keystoreKey = null), facts)
        assertEquals(DeviceVaultAssessment.FirstRun, facts.assessment)
        assertEquals(0, platform.loadKeyCalls)
        assertEquals(0, platform.probeCalls)

        // And the unlock path takes it as one: it goes on into first-time setup. Here that
        // stops at the next thing setup needs — this emulator has no screen lock to
        // authenticate with — which is setup's own, ordinary refusal, not "could not check".
        val thrown = assertThrows(Exception::class.java) {
            runBlocking { manager.getOrCreateVaultKey(unattachedActivity()) }
        }
        assertFalse("first-time setup was reached, got ${thrown.javaClass.simpleName}", thrown is DeviceStateUnknownException)
        assertFalse(thrown is VaultUnopenableException)
        assertEquals("still nothing asked of the Keystore's reading", 0, platform.loadKeyCalls + platform.probeCalls)
    }

    @Test
    fun aNewViewModel_onAPhoneWithNothingOfAVault_isNotLocked_whateverTheKeystoreDoes() {
        val platform = FakeKeystorePlatform(sdkInt = 30) { throw keystoreError() }
        platform.onProbe = { throw ProviderException("x") }

        val viewModel = scratch.newViewModel(platform)

        assertFalse(viewModel.isLocked)
        assertFalse(viewModel.deviceStateUnknown)
        assertEquals(LockState.EntryScreen.ONBOARDING, viewModel.entryScreen)
    }

    @Test
    fun onAndroid11_aKeyThatAppearsOnTheSecondAsking_wasNeverMissing() {
        val key = scratch.plantKeystoreKey()
        var calls = 0
        val platform = FakeKeystorePlatform(sdkInt = 30, answers = true) { if (calls++ == 0) null else key }

        assertEquals(KeystoreKeyState.USABLE, read(platform))
    }

    @Test
    fun onAndroid11_aSecondAskingThatFails_isUnknown() {
        var calls = 0
        val platform = FakeKeystorePlatform(sdkInt = 30, answers = true) { if (calls++ == 0) null else throw keystoreError() }

        assertEquals(KeystoreKeyState.UNKNOWN, read(platform))
    }

    @Test
    fun aPermanentlyInvalidatedKey_isRecognisedInBothShapesThePlatformReportsIt() {
        // From Cipher.init (Android 12+): the exception itself.
        assertTrue(KeystoreKeyReading.isInvalidation(KeyPermanentlyInvalidatedException()))
        // Wherever a platform preserves it as a cause.
        assertTrue(KeystoreKeyReading.isInvalidation(UnrecoverableKeyException("x").apply { initCause(KeyPermanentlyInvalidatedException()) }))
        assertTrue(KeystoreKeyReading.isInvalidation(RuntimeException(IllegalStateException(KeyPermanentlyInvalidatedException()))))
        // From KeyStore.getKey (Android 11 and later): AOSP rethrows it as a bare
        // UnrecoverableKeyException carrying only the message.
        assertTrue(KeystoreKeyReading.isInvalidation(invalidatedAsGetKeyThrowsIt()))
    }

    @Test
    fun anUnrecoverableKeyException_forAnyOtherReason_isNotAnInvalidation() {
        assertFalse("a Keystore error code: it has a cause", KeystoreKeyReading.isInvalidation(keystoreError()))
        assertFalse(KeystoreKeyReading.isInvalidation(UnrecoverableKeyException("Key algorithm unknown")))
        assertFalse(KeystoreKeyReading.isInvalidation(UnrecoverableKeyException(null)))
        assertFalse(
            "the message, but with a cause that is something else: not the shape the platform produces",
            KeystoreKeyReading.isInvalidation(
                UnrecoverableKeyException(KeystoreKeyReading.PLATFORM_INVALIDATED_MESSAGE).apply { initCause(IOException("x")) },
            ),
        )
        assertFalse(
            "the message on some other exception type",
            KeystoreKeyReading.isInvalidation(IllegalStateException(KeystoreKeyReading.PLATFORM_INVALIDATED_MESSAGE)),
        )
        assertFalse(KeystoreKeyReading.isInvalidation(KeyStoreException("Uninitialized keystore")))
    }

    @Test
    fun aKeyTheKeystoreReportsInvalidated_readsAsInvalidated_fromGetKeyOrFromTheCipher() {
        val key = scratch.plantKeystoreKey()

        // Android 11: KeyStore.getKey itself throws.
        assertEquals(KeystoreKeyState.INVALIDATED, read(FakeKeystorePlatform(sdkInt = 30) { throw invalidatedAsGetKeyThrowsIt() }))
        // Android 12+: the key loads; preparing the cipher throws.
        assertEquals(
            KeystoreKeyState.INVALIDATED,
            read(FakeKeystorePlatform(sdkInt = 33) { key }) { throw KeyPermanentlyInvalidatedException() },
        )
        // A cipher that fails for any other reason is no verdict.
        assertEquals(
            KeystoreKeyState.UNKNOWN,
            read(FakeKeystorePlatform(sdkInt = 33) { key }) { throw java.security.InvalidKeyException("Keystore operation failed") },
        )
    }

    @Test
    fun somethingThatIsNotASecretKey_isUnknown() {
        val notASecretKey = object : Key {
            override fun getAlgorithm() = "RSA"
            override fun getFormat(): String? = null
            override fun getEncoded(): ByteArray? = null
        }

        assertEquals(KeystoreKeyState.UNKNOWN, read(FakeKeystorePlatform { notASecretKey }))
    }

    @Test
    fun theRealKeystore_onThisDevice_readsAPresentKeyAsUsable_andAMissingOneAsAbsent() {
        val keyStore = scratch.keyStore()
        assertEquals(KeystoreKeyState.ABSENT, keyStore.readVaultKey(ByteArray(12) { 5 }))
        assertFalse("reading creates nothing under the vault key's alias", scratch.hasKeystoreKey())

        scratch.plantKeystoreKey()
        assertEquals(KeystoreKeyState.USABLE, scratch.keyStore().readVaultKey(ByteArray(12) { 5 }))
    }

    // --- 3. The erase reads the device itself, at that moment ------------------------------------------

    /** A complete, working vault: file, wrapped key, Keystore key, onboarding done. */
    private fun intactVault(platform: KeystorePlatform? = null): AppViewModel {
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        scratch.writeVaultFile()
        return scratch.newViewModel(platform)
    }

    private fun assertNothingWasDeleted() {
        assertTrue("the vault file", scratch.vaultFile.exists())
        assertTrue("the wrapped key's file", scratch.wrapPrefsFile.exists())
        assertTrue("the Keystore key", scratch.hasKeystoreKey())
        assertTrue("the onboarding flag", scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false))
        // And it is in fact still a vault that opens.
        VaultRepository(scratch.vaultFile).apply {
            open(scratch.vaultKey)
            assertEquals(1, requireHandle().listEntries().size)
            lock()
        }
    }

    private fun erase(viewModel: AppViewModel): AppViewModel.EraseOutcome {
        lateinit var outcome: AppViewModel.EraseOutcome
        onMain { outcome = viewModel.eraseUnopenableVault() }
        return outcome
    }

    @Test
    fun aKeystoreThatErrors_isTryAgain_andErasesNothing() {
        // The finding itself: containsAlias answered false because the Keystore service failed.
        val platform = FakeKeystorePlatform(sdkInt = 33) { throw keystoreError() }
        val viewModel = intactVault(platform)

        assertTrue(viewModel.isLocked)
        assertNull("no verdict from a Keystore that did not answer", viewModel.vaultUnopenable)
        assertTrue(viewModel.deviceStateUnknown)

        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))
        assertNothingWasDeleted()
    }

    @Test
    fun onAndroid11_aKeystoreCallThatNeverArrived_isTryAgain_andErasesNothing() {
        val platform = FakeKeystorePlatform(sdkInt = 30, answers = false) { null }
        val viewModel = intactVault(platform)

        assertNull(viewModel.vaultUnopenable)
        assertTrue(viewModel.deviceStateUnknown)
        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))
        assertNothingWasDeleted()
    }

    @Test
    fun anUnreadableWrappedKey_isTryAgain_andErasesNothing() {
        // The vault file is there; the preferences file cannot be read, so SharedPreferences
        // would have shown it as empty — which used to read as "no wrapped key": KEY_MISSING.
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        scratch.writeVaultFile()
        scratch.app.deleteSharedPreferencesCacheOnly(scratch)
        assertTrue(scratch.wrapPrefsFile.setReadable(false))
        try {
            val viewModel = scratch.newViewModel()

            assertTrue("a vault may well be here: the Lock screen, not onboarding", viewModel.isLocked)
            assertNull(viewModel.vaultUnopenable)
            assertTrue(viewModel.deviceStateUnknown)
            assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))
        } finally {
            scratch.wrapPrefsFile.setReadable(true)
        }
        assertNothingWasDeleted()
    }

    @Test
    fun aStaleVerdict_overAKeyThatIsActuallyFine_erasesNothing() {
        // At start-up the Keystore said "no such key". The Lock screen is showing the
        // explanation and its Erase button.
        val key = scratch.plantKeystoreKey()
        val platform = FakeKeystorePlatform(sdkInt = 33) { null }
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(key)
        scratch.writeVaultFile()
        val viewModel = scratch.newViewModel(platform)
        assertEquals(VaultUnopenable.KEY_MISSING, viewModel.vaultUnopenable)

        // By the time Erase is tapped the Keystore answers — and the key is there.
        platform.onLoadKey = { key }

        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))
        assertNothingWasDeleted()
        assertNull("and the screen no longer shows a verdict", viewModel.vaultUnopenable)
        assertTrue(viewModel.isLocked)
    }

    @Test
    fun aVerdictThatIsGoneByTheTimeEraseIsTapped_erasesNothing() {
        // A vault file with, positively, no wrapped key: KEY_MISSING, correctly.
        scratch.setOnboardingFlag(true)
        scratch.writeVaultFile()
        val key = scratch.plantKeystoreKey()
        val viewModel = scratch.newViewModel()
        assertEquals(VaultUnopenable.KEY_MISSING, viewModel.vaultUnopenable)

        // The wrapped key is there after all by the time the button is pressed.
        scratch.plantWrappedKeyUnder(key)

        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))
        assertNothingWasDeleted()
    }

    @Test
    fun aProvedMismatch_isVoid_onceItIsNoLongerAboutTheWrappedKeyOnThePhone() {
        val viewModel = intactVault()
        onMain { runCatching { viewModel.openAfterAuthentication(ByteArray(32) { 0x11 }) } }
        assertEquals(VaultUnopenable.KEY_MISMATCH, viewModel.vaultUnopenable)

        // A different wrapped key is on the phone now. What was proved was about the old one.
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())

        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))
        assertNull(viewModel.vaultUnopenable)
        assertTrue(scratch.vaultFile.exists())
        assertTrue(scratch.keyManager().hasWrappedKey())
    }

    @Test
    fun aProvedMismatch_stillAboutThesePieces_mayBeErased() {
        val viewModel = intactVault()
        onMain { runCatching { viewModel.openAfterAuthentication(ByteArray(32) { 0x11 }) } }

        assertEquals(AppViewModel.EraseOutcome.ERASED, erase(viewModel))
        assertFalse(scratch.vaultFile.exists())
    }

    @Test
    fun aMismatchProof_doesNotSurviveAKeystoreThatStopsAnswering() {
        val key = scratch.plantKeystoreKey()
        val platform = FakeKeystorePlatform(sdkInt = 33) { key }
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(key)
        scratch.writeVaultFile()
        val viewModel = scratch.newViewModel(platform)
        onMain { runCatching { viewModel.openAfterAuthentication(ByteArray(32) { 0x11 }) } }
        assertEquals(VaultUnopenable.KEY_MISMATCH, viewModel.vaultUnopenable)

        platform.onLoadKey = { throw keystoreError() }

        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))
        assertNothingWasDeleted()
    }

    // --- 4. Re-read when it could have changed -------------------------------------------------------

    @Test
    fun returningToTheForeground_reReadsTheDevice_withoutBeingAsked() {
        val key = scratch.plantKeystoreKey()
        val platform = FakeKeystorePlatform(sdkInt = 33) { null }
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(key)
        scratch.writeVaultFile()
        val viewModel = scratch.newViewModel(platform)
        assertEquals(VaultUnopenable.KEY_MISSING, viewModel.vaultUnopenable)

        platform.onLoadKey = { key }
        onMain { viewModel.onStart(ProcessLifecycleOwner.get()) }

        assertNull("the explanation, and its Erase button, are gone", viewModel.vaultUnopenable)
        assertFalse(viewModel.deviceStateUnknown)
        assertTrue(viewModel.isLocked)
    }

    @Test
    fun checkingAgain_canClearAVerdict_andCanConfirmOne() {
        val key = scratch.plantKeystoreKey()
        val platform = FakeKeystorePlatform(sdkInt = 33) { null }
        scratch.setOnboardingFlag(true)
        scratch.plantWrappedKeyUnder(key)
        scratch.writeVaultFile()
        val viewModel = scratch.newViewModel(platform)

        var found: VaultUnopenable? = null
        onMain { found = viewModel.diagnoseVault() }
        assertEquals("still what the Keystore says", VaultUnopenable.KEY_MISSING, found)

        platform.onLoadKey = { throw keystoreError() }
        onMain { found = viewModel.diagnoseVault() }
        assertNull("a Keystore that stops answering takes the verdict with it", found)
        assertTrue(viewModel.deviceStateUnknown)

        platform.onLoadKey = { key }
        onMain { found = viewModel.diagnoseVault() }
        assertNull(found)
        assertFalse(viewModel.deviceStateUnknown)
    }

    // --- 5. Nothing on the unlock path creates a key ---------------------------------------------------

    /** Never attached to anything: good only for a call that must fail before it needs one. */
    private fun unattachedActivity(): FragmentActivity {
        lateinit var activity: FragmentActivity
        onMain { activity = FragmentActivity() }
        return activity
    }

    @Test
    fun unwrapping_whenTheKeyIsNotThere_saysSo_andMakesNoKey() {
        // The dead end's disguise was a key generated right here, on the way to the prompt:
        // unwrapVaultKey began with ensureVaultKeyExists(). Put that line back and this fails —
        // with a screen lock set, a key appears under the alias; without one, the call throws
        // "no device credential" instead of naming the vault unopenable.
        val keyStore = scratch.keyStore()
        assertFalse(scratch.hasKeystoreKey())

        val thrown = assertThrows(VaultUnopenableException::class.java) {
            runBlocking { keyStore.unwrapVaultKey(unattachedActivity(), ByteArray(12) { 9 }) }
        }

        assertEquals(VaultUnopenable.KEY_MISSING, thrown.reason)
        assertFalse("the unlock path must never create the vault key", scratch.hasKeystoreKey())
    }

    @Test
    fun unlockingAVaultWhoseKeyIsGone_saysSo_andMakesNoKey() {
        scratch.plantWrappedKey()
        scratch.writeVaultFile()
        val manager = scratch.keyManager()

        val thrown = assertThrows(VaultUnopenableException::class.java) {
            runBlocking { manager.getOrCreateVaultKey(unattachedActivity()) }
        }

        assertEquals(VaultUnopenable.KEY_MISSING, thrown.reason)
        assertFalse(scratch.hasKeystoreKey())
    }

    @Test
    fun whenTheDeviceCannotBeRead_nothingIsCreated_andNothingIsConcluded() {
        // The one state in which making a new key would be unforgivable: there may be a vault.
        scratch.plantWrappedKeyUnder(scratch.plantKeystoreKey())
        scratch.writeVaultFile()
        val manager = scratch.keyManager(scratch.keyStore(FakeKeystorePlatform(sdkInt = 33) { throw keystoreError() }))
        val wrappedBefore = scratch.wrapPrefsFile.readText()

        assertThrows(DeviceStateUnknownException::class.java) {
            runBlocking { manager.getOrCreateVaultKey(unattachedActivity()) }
        }

        assertEquals("the wrapped key was not replaced", wrappedBefore, scratch.wrapPrefsFile.readText())
        assertTrue(scratch.vaultFile.exists())
    }

    // --- An interrupted first setup ------------------------------------------------------------------

    /** What the very first `commit()` leaves if the process dies in the middle of it. */
    private fun leaveAZeroLengthWrappedKeyFile() {
        scratch.wrapPrefsFile.parentFile!!.mkdirs()
        scratch.wrapPrefsFile.writeBytes(ByteArray(0))
        assertEquals(0L, scratch.wrapPrefsFile.length())
    }

    @Test
    fun theDebrisOfAnInterruptedFirstSetup_withNoVaultFile_isAFirstRun_andSetupReplacesIt() {
        // It used to read as "could not check" for ever: setup refused, and only clearing the
        // app's data got out — with no vault at stake.
        leaveAZeroLengthWrappedKeyFile()
        val keyStore = scratch.keyStore()
        val manager = scratch.keyManager(keyStore)

        val facts = manager.readFacts()
        assertEquals(Presence.ABSENT, facts.vaultFile)
        assertEquals(Presence.UNKNOWN, facts.wrappedKey)
        assertTrue(facts.wrappedKeyFileHoldsNoKey)
        assertEquals(DeviceVaultAssessment.FirstRun, facts.assessment)

        val viewModel = scratch.newViewModel()
        assertFalse("onboarding, not a Lock screen that can only say 'try again'", viewModel.isLocked)
        assertFalse(viewModel.deviceStateUnknown)
        assertEquals(LockState.EntryScreen.ONBOARDING, viewModel.entryScreen)

        // The unlock path takes it as a first run: it goes on into setup (which, on this
        // emulator with no screen lock, stops at its own ordinary refusal — not "could not check").
        val thrown = assertThrows(Exception::class.java) {
            runBlocking { manager.getOrCreateVaultKey(unattachedActivity()) }
        }
        assertFalse("got ${thrown.javaClass.simpleName}", thrown is DeviceStateUnknownException)

        // And setup's own store, the real one, writes over the debris and can read it back.
        val cipher = Cipher.getInstance(VaultKeyStore.TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, scratch.plantKeystoreKey()) }
        val key = runBlocking {
            manager.createFirstKey(obtainCipher = { cipher }, generate = { ByteArray(32) { 5 } }, store = manager::persist)
        }
        assertEquals(32, key.size)
        assertTrue(manager.hasWrappedKey())
        assertEquals(DeviceVaultAssessment.Openable, manager.readFacts().assessment)
    }

    @Test
    fun theSameDebris_besideAVaultFile_isStillCouldNotCheck_andNothingTouchesIt() {
        // Here the wrapped key is the only way into a vault. Nothing is concluded about it:
        // not "first run" (setup would write a new key over the place the old one belongs),
        // and not "unopenable" (no erase).
        scratch.setOnboardingFlag(true)
        scratch.writeVaultFile()
        leaveAZeroLengthWrappedKeyFile()
        val manager = scratch.keyManager()
        val vaultBefore = scratch.vaultFile.readBytes()

        assertEquals(DeviceVaultAssessment.Undetermined, manager.readFacts().assessment)
        assertThrows(DeviceStateUnknownException::class.java) {
            runBlocking { manager.getOrCreateVaultKey(unattachedActivity()) }
        }
        val viewModel = scratch.newViewModel()
        assertTrue(viewModel.isLocked)
        assertTrue(viewModel.deviceStateUnknown)
        assertNull(viewModel.vaultUnopenable)
        assertEquals(AppViewModel.EraseOutcome.NOT_CONFIRMED, erase(viewModel))

        assertEquals("the wrapped-key file was not written to", 0L, scratch.wrapPrefsFile.length())
        assertTrue(vaultBefore.contentEquals(scratch.vaultFile.readBytes()))
        assertTrue(scratch.appPrefs().getBoolean(AppViewModel.KEY_ONBOARDING_COMPLETE, false))
    }

    @Test
    fun theSameDebris_whereTheVaultFileCannotBeLookedFor_isStillCouldNotCheck() {
        scratch.writeVaultFile()
        leaveAZeroLengthWrappedKeyFile()
        assertTrue(scratch.vaultDir.setExecutable(false)) // the vault file's presence: unknown
        try {
            val manager = scratch.keyManager()
            assertEquals(Presence.UNKNOWN, manager.readFacts().vaultFile)
            assertEquals(DeviceVaultAssessment.Undetermined, manager.readFacts().assessment)
            assertThrows(DeviceStateUnknownException::class.java) {
                runBlocking { manager.getOrCreateVaultKey(unattachedActivity()) }
            }
        } finally {
            scratch.vaultDir.setExecutable(true)
        }
        assertEquals(0L, scratch.wrapPrefsFile.length())
        assertTrue(scratch.vaultFile.exists())
    }

    // --- First-time setup's own invalidated-key case (Android 11's shape included) ---------------------

    @Test
    fun setup_replacesALeftoverInvalidatedKey_inEitherShape_andNothingElse() {
        val keyStore = scratch.keyStore()
        val cipher = Cipher.getInstance(VaultKeyStore.TRANSFORMATION)

        for (invalidation in listOf<Exception>(KeyPermanentlyInvalidatedException(), invalidatedAsGetKeyThrowsIt())) {
            var prepared = 0
            var replaced = 0
            val result = keyStore.setupCipherReplacingInvalidated(
                prepare = { if (prepared++ == 0) throw invalidation else cipher },
                replaceKey = { replaced += 1 },
            )
            assertSame(cipher, result)
            assertEquals("$invalidation", 1, replaced)
            assertEquals(2, prepared)
        }

        // A Keystore that did not answer is not a reason to delete a key.
        var replaced = 0
        val unrelated = keystoreError()
        val thrown = assertThrows(UnrecoverableKeyException::class.java) {
            keyStore.setupCipherReplacingInvalidated(prepare = { throw unrelated }, replaceKey = { replaced += 1 })
        }
        assertSame(unrelated, thrown)
        assertEquals(0, replaced)
    }

    @Test
    fun theEnrolmentDetector_recognisesAnInvalidatedKey_inEitherShape_andNothingElse() {
        // Same platform quirk, second key: on Android 11 the detector key's invalidation also
        // arrives from getKey as a bare UnrecoverableKeyException.
        val keyStore = scratch.keyStore()

        for (invalidation in listOf<Exception>(KeyPermanentlyInvalidatedException(), invalidatedAsGetKeyThrowsIt())) {
            var handled = 0
            assertTrue(keyStore.runDetectionProbe(probe = { throw invalidation }, onInvalidated = { handled += 1 }))
            assertEquals(1, handled)
        }

        var handled = 0
        assertFalse(keyStore.runDetectionProbe(probe = { }, onInvalidated = { handled += 1 }))
        val unrelated = keystoreError()
        val thrown = assertThrows(UnrecoverableKeyException::class.java) {
            keyStore.runDetectionProbe(probe = { throw unrelated }, onInvalidated = { handled += 1 })
        }
        assertSame("a Keystore that could not read the key is not an enrolment change", unrelated, thrown)
        assertEquals(0, handled)
    }

    @Test
    fun theRealProbe_showsTheKeystoreAnswering_andLeavesNothingBehind() {
        // Only consulted on Android 11, but it is the same Keystore calls on every version:
        // a throwaway key is made, seen, and removed.
        val keyStore = scratch.keyStore()

        assertTrue("API ${Build.VERSION.SDK_INT}", keyStore.keystoreAnswersNow())

        val aliases = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.aliases().toList()
        assertFalse(aliases.any { it == "${scratch.vaultKeyAlias}_keystore_probe" })
        assertFalse("and it is not the vault key", scratch.hasKeystoreKey())
    }
}

/**
 * Makes the platform forget its in-memory copy of the scratch wrapped-key preferences without
 * touching the file — so the next reading has to load it from disk, as a new process would.
 * (`deleteSharedPreferences` is the only public way to evict it, and it deletes the file; so
 * the file's bytes are put back afterwards.)
 */
private fun android.app.Application.deleteSharedPreferencesCacheOnly(scratch: ScratchVault) {
    val bytes = scratch.wrapPrefsFile.readBytes()
    deleteSharedPreferences(scratch.wrapPrefsName)
    scratch.wrapPrefsFile.parentFile!!.mkdirs()
    scratch.wrapPrefsFile.writeBytes(bytes)
}
