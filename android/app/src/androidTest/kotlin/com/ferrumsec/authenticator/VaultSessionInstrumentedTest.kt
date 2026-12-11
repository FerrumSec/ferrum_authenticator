package com.ferrumsec.authenticator

import androidx.lifecycle.ProcessLifecycleOwner
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * Locking, against the real core.
 *
 * Until the core had `VaultHandle.lock()`, "locking" on Android dropped a reference: the vault
 * key and every seed stayed in native memory until the collector got round to the handle, and
 * work that was using the vault when the lock landed either crashed on a closed handle or went
 * on to publish what it had. These tests pin what locking is now:
 *
 * 1. the lock reaches the core: every call on the old handle, of every kind, ends in
 *    [FfiVaultException.Locked], and the vault file is byte for byte what it was;
 * 2. "locked" reaches a caller as that one exception, wherever it was
 *    ([VaultRepository.requireHandle], [VaultRepository.read], [VaultRepository.inSession]);
 * 3. a result that arrives after its session has ended is discarded — after a lock, and after a
 *    lock and an unlock, which is a different session;
 * 4. an import in flight across a lock writes nothing and publishes nothing;
 * 5. an open vault on a phone that has lost its secure screen lock locks on return.
 */
@RunWith(AndroidJUnit4::class)
class VaultSessionInstrumentedTest {

    private val scratch = ScratchVault("session")
    private val exportFile = File(scratch.app.cacheDir, "scratch-session-source.ferrumvault")
    private val passphrase = "correct horse battery staple"

    @After
    fun tearDown() {
        scratch.tearDown()
        exportFile.delete()
    }

    private fun onMain(block: () -> Unit) = scratch.onMain(block)

    private fun draft(account: String = "alice@example.com"): FfiEntryDraft = validateManualEntry(
        otpType = FfiOtpType.TOTP,
        issuer = "Example",
        account = account,
        secretBase32 = "JBSWY3DPEHPK3PXP",
        algorithm = FfiAlgorithm.SHA1,
        digits = 6u,
        periodSecs = 30UL,
        counter = null,
    )

    /** An open repository over a vault that holds one account. */
    private fun openRepository(): VaultRepository {
        scratch.writeVaultFile()
        return VaultRepository(scratch.vaultFile).also { it.open(scratch.vaultKey.copyOf()) }
    }

    private fun assertLocked(what: String, call: () -> Any?) {
        try {
            call()
        } catch (e: FfiVaultException.Locked) {
            return
        } catch (e: Exception) {
            throw AssertionError("$what: expected Locked, got ${e.javaClass.name}", e)
        }
        throw AssertionError("$what: expected Locked, but the call went through")
    }

    // --- 1. The lock reaches the core ----------------------------------------------------------------

    @Test
    fun afterALock_everyCallOnTheHandle_endsInLocked_andTheVaultFileIsUntouched() {
        val repository = openRepository()
        val handle = repository.requireHandle()
        val entryId = handle.listEntries().single().id
        val before = scratch.vaultFile.readBytes()

        repository.lock()
        assertTrue("the core's wipe finished", repository.lastEndedSession!!.awaitWiped(5_000))

        val anyDraft = draft("bob@example.com")
        // The five that could not fail before:
        assertLocked("listEntries") { handle.listEntries() }
        assertLocked("findDuplicate") { handle.findDuplicate(anyDraft) }
        assertLocked("exportOtpauthList") { handle.exportOtpauthList() }
        assertLocked("exportCxf") { handle.exportCxf() }
        assertLocked("hasChangedSince") { handle.hasChangedSince(0L) }
        // Reads:
        assertLocked("currentCode") { handle.currentCode(entryId) }
        assertLocked("nextCode") { handle.nextCode(entryId) }
        assertLocked("entryOtpauthUri") { handle.entryOtpauthUri(entryId) }
        // Changes — each of which would have rewritten the file:
        assertLocked("addEntry") { handle.addEntry(anyDraft) }
        assertLocked("updateEntry") { handle.updateEntry(entryId, "Other", "carol@example.com", null) }
        assertLocked("setFavorite") { handle.setFavorite(entryId, true) }
        assertLocked("reorder") { handle.reorder(listOf(entryId)) }
        assertLocked("generateHotpCode") { handle.generateHotpCode(entryId) }
        assertLocked("deleteEntry") { handle.deleteEntry(entryId) }
        // Exports and imports:
        assertLocked("exportToPassphrase") { handle.exportToPassphrase(passphrase) }
        assertLocked("importPlainOtpauthList") { handle.importPlainOtpauthList("otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP") }
        assertLocked("importEnte") { handle.importEnte("otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP") }
        assertLocked("importCxf") { handle.importCxf("{}") }
        assertLocked("importAegis") { handle.importAegis("{}") }
        assertLocked("importTwofas") { handle.importTwofas("{}") }
        assertLocked("importProton") { handle.importProton("{}") }
        assertLocked("importGoogleMigration") { handle.importGoogleMigration("otpauth-migration://offline?data=AA") }
        assertLocked("importFerrumvault") { handle.importFerrumvault(byteArrayOf(1, 2, 3), passphrase) }

        // Locking again does nothing, and nothing above wrote anything.
        handle.lock()
        assertArrayEquals("the vault file, byte for byte", before, scratch.vaultFile.readBytes())
        assertFalse("no temporary file was left beside it", File(scratch.vaultFile.path + ".tmp").exists())

        // And it is still the vault it was: one account, under the same key.
        VaultHandle(scratch.vaultFile.absolutePath, scratch.vaultKey.copyOf()).use { fresh ->
            assertEquals(listOf("alice@example.com"), fresh.listEntries().map { it.account })
        }
    }

    // --- 2. One way of saying "locked" ---------------------------------------------------------------

    @Test
    fun aLockedRepository_saysLocked_theSameWayEverywhere() {
        val repository = openRepository()
        repository.lock()
        var workRan = false

        assertFalse(repository.isOpen())
        assertThrows(FfiVaultException.Locked::class.java) { repository.requireHandle() }
        assertEquals("a read gets its stand-in", emptyList<Any>(), repository.read(whenLocked = emptyList()) { it.listEntries() })
        assertEquals(0, repository.read(whenLocked = 0) { it.listEntries().size })
        assertThrows(FfiVaultException.Locked::class.java) {
            runBlocking { repository.inSession { workRan = true } }
        }
        assertFalse("work is not even started against a vault that is not open", workRan)
    }

    @Test
    fun aRepositoryThatWasNeverOpened_saysLockedToo_notAnIllegalState() {
        // The old answer was an IllegalStateException — which several screens did not catch.
        val repository = VaultRepository(scratch.vaultFile)

        assertThrows(FfiVaultException.Locked::class.java) { repository.requireHandle() }
        repository.lock() // and locking it is not an error either
    }

    @Test
    fun aRead_whoseVaultLocksUnderIt_getsItsStandIn_andAnyOtherErrorPropagates() {
        val repository = openRepository()

        assertEquals(-1, repository.read(whenLocked = -1) { throw FfiVaultException.Locked() })
        assertThrows(FfiVaultException.Io::class.java) {
            repository.read(whenLocked = -1) { throw FfiVaultException.Io("disk") }
        }
    }

    // --- 3. A result that arrives late is discarded --------------------------------------------------

    @Test
    fun inSession_handsBackItsResult_whileTheSessionIsStillTheOpenOne() = runBlocking {
        val repository = openRepository()

        val accounts = repository.inSession { handle -> withContext(Dispatchers.IO) { handle.listEntries().map { it.account } } }

        assertEquals(listOf("alice@example.com"), accounts)
    }

    @Test
    fun aResultThatArrivesJustAfterTheLock_isDiscarded() {
        // The call got into the vault a moment before the lock and its value comes back a
        // moment after: the core's own documentation says this can happen.
        val repository = openRepository()
        val exported = ByteArray(64) { 0x5A }

        assertThrows(FfiVaultException.Locked::class.java) {
            runBlocking {
                repository.inSession<ByteArray> {
                    repository.lock()
                    exported
                }
            }
        }

        assertArrayEquals("late bytes are an export: overwritten, not merely dropped", ByteArray(64), exported)
    }

    @Test
    fun aResultThatArrivesInALaterSession_isDiscardedToo() {
        // Locked and unlocked again while the work was away: the vault is open, but it is not
        // the session this result belongs to.
        val repository = openRepository()
        val exported = ByteArray(64) { 0x5A }

        assertThrows(FfiVaultException.Locked::class.java) {
            runBlocking {
                repository.inSession<ByteArray> {
                    repository.lock()
                    repository.open(scratch.vaultKey.copyOf())
                    exported
                }
            }
        }

        assertArrayEquals(ByteArray(64), exported)
        assertTrue("the new session is unaffected", repository.isOpen())
        assertEquals(1, repository.requireHandle().listEntries().size)
    }

    @Test
    fun aRealVaultError_insideASession_isNotMistakenForALock() {
        val repository = openRepository()

        assertThrows(FfiVaultException.EntryNotFound::class.java) {
            runBlocking { repository.inSession { handle -> handle.deleteEntry("no-such-id") } }
        }
        assertTrue(repository.isOpen())
    }

    // --- 4. An import in flight across a lock -----------------------------------------------------

    /** A `.ferrumvault` export holding one other account — importing it derives a key, which takes a while. */
    private fun exportFromAnotherVault(): ByteArray {
        exportFile.delete()
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return VaultHandle(exportFile.absolutePath, key).use { source ->
            source.addEntry(draft("imported@example.com"))
            source.exportToPassphrase(passphrase)
        }
    }

    @Test
    fun anImportInFlightAcrossALock_writesNothing_andPublishesNothing() {
        val export = exportFromAnotherVault()
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        val before = scratch.vaultFile.readBytes()
        var published = false

        val failure = runBlocking {
            val importing = async(Dispatchers.Default) {
                runCatching {
                    // What ImportScreen does: the import in its session, then publish.
                    val report = viewModel.vaultRepository.inSession { handle ->
                        withContext(Dispatchers.IO) { handle.importFerrumvault(export, passphrase) }
                    }
                    published = true
                    viewModel.recordImportOutcome(ImportOutcome.FerrumVault(report))
                }.exceptionOrNull()
            }
            delay(60) // the import is deriving its key (Argon2id, 64 MiB): the lock lands now
            withContext(Dispatchers.Main) { viewModel.lockVault() }
            importing.await()
        }

        assertTrue("the import ended in Locked, got $failure", failure is FfiVaultException.Locked)
        assertFalse("nothing after the import ran", published)
        assertNull(viewModel.lastImportOutcome)
        assertTrue(viewModel.isLocked)
        assertTrue(viewModel.vaultRepository.lastEndedSession!!.awaitWiped(10_000))
        assertArrayEquals("the vault file, byte for byte", before, scratch.vaultFile.readBytes())
        VaultHandle(scratch.vaultFile.absolutePath, scratch.vaultKey.copyOf()).use { fresh ->
            assertEquals("nothing was imported", listOf("alice@example.com"), fresh.listEntries().map { it.account })
        }
    }

    @Test
    fun theSameImport_withNoLock_goesThrough() = runBlocking {
        // The control for the test above: it is the lock that stops it, not the fixture.
        val export = exportFromAnotherVault()
        val repository = openRepository()

        val report = repository.inSession { handle -> withContext(Dispatchers.IO) { handle.importFerrumvault(export, passphrase) } }

        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), report)
        assertEquals(2, repository.requireHandle().listEntries().size)
    }

    // --- The app's one lock point ---------------------------------------------------------------------

    @Test
    fun lockVault_locksTheCore_notJustTheScreen() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        val handle = viewModel.vaultRepository.requireHandle()
        assertEquals(1, handle.listEntries().size)

        onMain { viewModel.lockVault() }

        assertTrue(viewModel.isLocked)
        assertTrue(viewModel.vaultRepository.lastEndedSession!!.awaitWiped(5_000))
        assertLocked("a call on the handle the session held") { handle.listEntries() }
    }

    @Test
    fun unlockingAgain_isANewSession_overANewHandle() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        val first = viewModel.vaultRepository.requireHandle()

        onMain {
            viewModel.lockVault()
            viewModel.openVault(scratch.vaultKey.copyOf())
        }

        val second = viewModel.vaultRepository.requireHandle()
        assertFalse(first === second)
        assertLocked("the first session's handle stays locked for good") { first.listEntries() }
        assertEquals(1, second.listEntries().size)
    }

    // --- 5. An open vault on a phone whose screen lock has gone ---------------------------------------

    @Test
    fun returningToAPhoneWithNoSecureScreenLock_locksAnOpenVaultAtOnce() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        onMain {
            viewModel.settingsRepository.setAutoLockTiming(AutoLockTiming.FIVE_MINUTES)
            viewModel.openVault(scratch.vaultKey.copyOf())
            viewModel.onStop(ProcessLifecycleOwner.get())
        }
        assertFalse("a five-minute window: the vault stays open in the background", viewModel.isLocked)

        // While the app was away, the screen lock was removed in Settings.
        scratch.secureScreenLock = false
        scratch.clock += 1_000
        onMain { viewModel.onStart(ProcessLifecycleOwner.get()) }

        assertTrue("whatever the idle window says", viewModel.isLocked)
        assertFalse(viewModel.vaultRepository.isOpen())
    }

    @Test
    fun returningToAPhoneThatStillHasItsScreenLock_keepsTheVaultOpen_withinTheIdleWindow() {
        scratch.writeVaultFile()
        val viewModel = scratch.returningUserViewModel()
        onMain {
            viewModel.settingsRepository.setAutoLockTiming(AutoLockTiming.FIVE_MINUTES)
            viewModel.openVault(scratch.vaultKey.copyOf())
            viewModel.onStop(ProcessLifecycleOwner.get())
        }
        scratch.clock += 1_000
        onMain { viewModel.onStart(ProcessLifecycleOwner.get()) }

        assertFalse(viewModel.isLocked)
        assertSame(viewModel.vaultRepository.requireHandle(), viewModel.vaultRepository.requireHandle())
    }
}
