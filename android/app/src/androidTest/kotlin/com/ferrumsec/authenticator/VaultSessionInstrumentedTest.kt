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
 * 5. an open vault on a phone that has lost its secure screen lock locks on return;
 * 6. an unlock waits for the last session's save, and then for the Activity to be in front,
 *    before it asks for the key — a prompt asked for from anywhere else is never answered.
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
        // An import that was waiting for choices went with the lock; so does any answer to it:
        assertLocked("resolveImport") { handle.resolveImport(1uL, emptyList()) }
        assertLocked("cancelImport") { handle.cancelImport(1uL) }
        assertLocked("entriesBlockingExport") { handle.entriesBlockingExport() }

        // Locking again does nothing, and nothing above wrote anything. (On the core's own
        // handle: the one the app is given refuses to be locked from a screen at all.)
        repository.lastEndedSession!!.handle.lock()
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
        assertEquals("a read gets its stand-in", emptyList<Any>(), repository.read(whenLocked = emptyList(), whenBrokenOff = { emptyList() }) { it.listEntries() })
        assertEquals(0, repository.read(whenLocked = 0, whenBrokenOff = { 0 }) { it.listEntries().size })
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

        assertEquals(-1, repository.read(whenLocked = -1, whenBrokenOff = { -1 }) { throw FfiVaultException.Locked() })
        assertThrows(FfiVaultException.Io::class.java) {
            repository.read(whenLocked = -1, whenBrokenOff = { -1 }) { throw FfiVaultException.Io("disk") }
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
                    val result = viewModel.vaultRepository.inSession { handle ->
                        withContext(Dispatchers.IO) { handle.importFerrumvault(export, passphrase) }
                    }
                    published = true
                    viewModel.recordImportOutcome(
                        ImportOutcome.FerrumVault(result.outcome.imported, result.total, result.skipped),
                    )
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

        val report = repository.inSession { handle ->
            withContext(Dispatchers.IO) { handle.importFerrumvault(export, passphrase) }
        }.outcome.imported

        assertEquals(FfiMergeReport(added = 1u, updated = 0u, skipped = 0u), report)
        assertEquals(2, repository.requireHandle().listEntries().size)
    }

    // --- An unlock waits for the last session to stop writing -----------------------------------------

    /** Every wipe a test holds open, so that a test that fails half-way cannot leave one held. */
    private val heldWipes = mutableListOf<java.util.concurrent.CountDownLatch>()

    @After
    fun releaseEveryHeldWipe() {
        heldWipes.forEach { it.countDown() }
    }

    /**
     * A repository whose core wipe is held open until [release] is counted down — which is how
     * a session looks while a save of its own is still inside the vault: the core's `lock()`
     * has been called and has not returned. [handlesOpened] counts every handle made.
     */
    private inner class HeldWipe(scratch: ScratchVault) {
        val release = java.util.concurrent.CountDownLatch(1).also { heldWipes += it }
        val handlesOpened = java.util.concurrent.atomic.AtomicInteger(0)
        val repository = VaultRepository(
            scratch.vaultFile,
            openHandle = { path, key ->
                handlesOpened.incrementAndGet()
                VaultHandle(path, key)
            },
            lockHandle = { handle ->
                release.await()
                handle.lock()
            },
        )
    }

    @Test
    fun anUnlock_makesNoNewHandle_untilThePreviousSessionsWipeHasFinished() {
        // The lost update: a handle reads the file once and writes back what it holds. A new
        // one opened while the old one's save is still landing reads the file from before that
        // save — and its own next save then undoes it.
        scratch.writeVaultFile()
        val held = HeldWipe(scratch)
        held.repository.open(scratch.vaultKey.copyOf())
        assertEquals(1, held.handlesOpened.get())

        held.repository.lock() // returns after its short wait; the wipe is still "in its save"
        assertFalse(held.repository.isOpen())
        assertTrue(held.repository.isPreviousSessionStillEnding)

        val unlocking = kotlin.concurrent.thread { held.repository.open(scratch.vaultKey.copyOf()) }
        Thread.sleep(600)
        assertEquals("no second handle beside one that can still write", 1, held.handlesOpened.get())
        assertFalse(held.repository.isOpen())
        assertTrue(unlocking.isAlive)

        held.release.countDown() // the old save lets go; the core's lock() returns
        unlocking.join(10_000)

        assertFalse(unlocking.isAlive)
        assertEquals(2, held.handlesOpened.get())
        assertTrue(held.repository.isOpen())
        assertFalse(held.repository.isPreviousSessionStillEnding)
        assertEquals(1, held.repository.requireHandle().listEntries().size)
        held.repository.lock()
    }

    @Test
    fun aNewRepositoryOnTheSameFile_waitsForASessionAnotherOneEnded() = runBlocking {
        // An Activity that is finished and started again: the old view model's repository locks
        // the vault on its way out, and a new view model — with a new repository, which has
        // never had a session of its own — unlocks it.
        scratch.writeVaultFile()
        val outgoing = HeldWipe(scratch)
        outgoing.repository.open(scratch.vaultKey.copyOf())
        outgoing.repository.lock()

        val handlesOpened = java.util.concurrent.atomic.AtomicInteger(0)
        val incoming = VaultRepository(
            scratch.vaultFile,
            openHandle = { path, key ->
                handlesOpened.incrementAndGet()
                VaultHandle(path, key)
            },
        )
        assertTrue(incoming.isPreviousSessionStillEnding)
        assertNull(kotlinx.coroutines.withTimeoutOrNull(400) { incoming.awaitPreviousSessionEnded() })
        val unlocking = kotlin.concurrent.thread { incoming.open(scratch.vaultKey.copyOf()) }
        Thread.sleep(600)
        assertEquals("no handle beside the other repository's, which can still write", 0, handlesOpened.get())

        // A repository on a different file is not held up by any of this.
        val elsewhere = VaultRepository(File(scratch.vaultDir, "another.ferrumvault"))
        assertFalse(elsewhere.isPreviousSessionStillEnding)
        kotlinx.coroutines.withTimeout(2_000) { elsewhere.awaitPreviousSessionEnded() }

        outgoing.release.countDown()
        unlocking.join(10_000)
        assertEquals(1, handlesOpened.get())
        assertTrue(incoming.isOpen())
        assertFalse(incoming.isPreviousSessionStillEnding)
        incoming.lock()
    }

    @Test
    fun theAppsUnlock_waitsOffTheMainThread_andAsksForNoKey_whileTheLastSessionIsStillSaving() = runBlocking {
        // No wrapped key is on this scratch phone, so an unlock that gets as far as asking for
        // the key is refused at once ("can't be opened"). That refusal is the marker here for
        // "it got past the wait" — no prompt is needed to see it.
        scratch.writeVaultFile()
        val held = HeldWipe(scratch)
        val viewModel = scratch.newViewModel(repository = held.repository)
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        onMain { viewModel.lockVault() }
        assertTrue(viewModel.isLocked)
        assertTrue(viewModel.vaultRepository.isPreviousSessionStillEnding)
        lateinit var activity: androidx.fragment.app.FragmentActivity
        onMain { activity = androidx.fragment.app.FragmentActivity() }

        // The Activity counts as in front throughout (this test is about the other wait; the
        // tests below are about that one). The key is asked for exactly as the app asks.
        val unlocking = async(Dispatchers.Main) {
            runCatching {
                viewModel.unlockVault(
                    awaitHostResumed = {},
                    obtainKey = { viewModel.vaultKeyManager.getOrCreateVaultKey(activity) },
                )
            }
        }
        delay(600)

        assertFalse("still waiting: it has not gone on to the key", unlocking.isCompleted)
        assertEquals("and no handle beside the one that can still write", 1, held.handlesOpened.get())
        var mainThreadAnswered = false
        onMain { mainThreadAnswered = true } // the wait is not on the main thread
        assertTrue(mainThreadAnswered)

        held.release.countDown()
        val outcome = kotlinx.coroutines.withTimeout(10_000) { unlocking.await() }
        assertTrue("got ${outcome.exceptionOrNull()}", outcome.exceptionOrNull() is VaultUnopenableException)
        assertEquals(1, held.handlesOpened.get())
    }

    // --- ...and then for the Activity to be in front, before it asks for the key ----------------------

    /**
     * The lifecycle of the Activity an unlock's prompt would be shown from, moved by the test
     * the way the system moves a real one. A real `LifecycleRegistry`, so that the app's own
     * [awaitResumed] is what waits on it.
     */
    private inner class HostActivity : androidx.lifecycle.LifecycleOwner {
        private lateinit var registry: androidx.lifecycle.LifecycleRegistry
        override val lifecycle: androidx.lifecycle.Lifecycle get() = registry

        init {
            onMain { registry = androidx.lifecycle.LifecycleRegistry(this) }
        }

        val state: androidx.lifecycle.Lifecycle.State get() = registry.currentState

        /** How many observers are registered; asked on the main thread, as the registry insists. */
        val observers: Int
            get() {
                var count = -1
                onMain { count = registry.observerCount }
                return count
            }

        /** In front: created, started, resumed. */
        fun comesToTheFront() = onMain { registry.currentState = androidx.lifecycle.Lifecycle.State.RESUMED }

        /** On screen but not in front — started, not resumed: where a returning Activity is just before ON_RESUME. */
        fun isOnlyVisible() = onMain { registry.currentState = androidx.lifecycle.Lifecycle.State.STARTED }

        /** The user leaves the app: paused, then stopped. */
        fun isLeft() = onMain { registry.currentState = androidx.lifecycle.Lifecycle.State.CREATED }
    }

    /** A vault that was just locked with a save still inside it: the next unlock has to wait. */
    private fun lockedWithASaveStillInFlight(): Pair<HeldWipe, AppViewModel> {
        scratch.writeVaultFile()
        val held = HeldWipe(scratch)
        val viewModel = scratch.newViewModel(repository = held.repository)
        onMain { viewModel.openVault(scratch.vaultKey.copyOf()) }
        onMain { viewModel.lockVault() }
        assertTrue(viewModel.isLocked)
        assertTrue(viewModel.vaultRepository.isPreviousSessionStillEnding)
        return held to viewModel
    }

    @Test
    fun anUnlockThatWaitedForASave_asksForTheKey_onlyOnceTheActivityIsInFrontAgain() = runBlocking {
        // The third review's finding. The Lock screen says "Finishing a save from before Ferrum
        // locked…"; the user leaves the app; the save lands while they are away. The prompt
        // used to be asked for right then — of a stopped Activity, which drops the request
        // without a word — and the Lock screen, still waiting for an answer, stayed disabled
        // until the Activity was re-created.
        val (held, viewModel) = lockedWithASaveStillInFlight()
        val host = HostActivity()
        host.comesToTheFront() // the Lock screen is up and Unlock is tapped
        val hostStateWhenTheKeyWasAskedFor = java.util.concurrent.CopyOnWriteArrayList<androidx.lifecycle.Lifecycle.State>()

        val unlocking = async(Dispatchers.Main) {
            viewModel.unlockVault(
                awaitHostResumed = { host.lifecycle.awaitResumed() },
                obtainKey = {
                    // Where the app shows the prompt. A prompt can only be answered if this is
                    // RESUMED at this very moment.
                    hostStateWhenTheKeyWasAskedFor += host.state
                    scratch.vaultKey.copyOf()
                },
            )
        }
        delay(300)
        assertFalse("waiting for the save", unlocking.isCompleted)

        host.isLeft()
        held.release.countDown() // the save lands while the app is in the background
        kotlinx.coroutines.withTimeout(10_000) { held.repository.awaitPreviousSessionEnded() }
        delay(700) // long enough for an unlock that nothing holds back to have gone on

        assertEquals(
            "no prompt may be asked for while the Activity is not in front",
            emptyList<androidx.lifecycle.Lifecycle.State>(),
            hostStateWhenTheKeyWasAskedFor.toList(),
        )
        assertFalse(unlocking.isCompleted)
        assertTrue(viewModel.isLocked)

        host.comesToTheFront() // the user is back
        kotlinx.coroutines.withTimeout(10_000) { unlocking.await() }

        assertEquals(listOf(androidx.lifecycle.Lifecycle.State.RESUMED), hostStateWhenTheKeyWasAskedFor.toList())
        assertFalse("and the unlock goes through", viewModel.isLocked)
        assertEquals(1, viewModel.vaultRepository.requireHandle().listEntries().size)
        assertEquals("nothing is left watching the Activity", 0, host.observers)
    }

    @Test
    fun anUnlockFromAnActivityThatStaysInFront_asksForTheKeyStraightAway() = runBlocking {
        // The control, and the ordinary case: the wait for "in front" costs nothing there.
        val (held, viewModel) = lockedWithASaveStillInFlight()
        held.release.countDown()
        kotlinx.coroutines.withTimeout(10_000) { held.repository.awaitPreviousSessionEnded() }
        val host = HostActivity()
        host.comesToTheFront()
        val asked = java.util.concurrent.atomic.AtomicInteger(0)

        kotlinx.coroutines.withTimeout(10_000) {
            withContext(Dispatchers.Main) {
                viewModel.unlockVault(
                    awaitHostResumed = { host.lifecycle.awaitResumed() },
                    obtainKey = {
                        asked.incrementAndGet()
                        assertEquals(androidx.lifecycle.Lifecycle.State.RESUMED, host.state)
                        scratch.vaultKey.copyOf()
                    },
                )
            }
        }

        assertEquals(1, asked.get())
        assertFalse(viewModel.isLocked)
        assertEquals(0, host.observers)
    }

    @Test
    fun anUnlockStartedBeforeTheActivityIsInFront_waitsForIt_evenWithNoSaveToWaitFor() = runBlocking {
        // The older form of the same bug: the Lock screen's first, automatic attempt, started
        // on the way back from the background before ON_RESUME. The rule is now part of the
        // unlock itself rather than of that one caller.
        scratch.writeVaultFile()
        val viewModel = scratch.newViewModel()
        val host = HostActivity()
        host.isOnlyVisible()
        val asked = java.util.concurrent.atomic.AtomicInteger(0)

        val unlocking = async(Dispatchers.Main) {
            viewModel.unlockVault(
                awaitHostResumed = { host.lifecycle.awaitResumed() },
                obtainKey = {
                    asked.incrementAndGet()
                    scratch.vaultKey.copyOf()
                },
            )
        }
        delay(500)
        assertEquals("visible is not in front: started, not resumed", 0, asked.get())
        assertFalse(unlocking.isCompleted)

        host.comesToTheFront()
        kotlinx.coroutines.withTimeout(10_000) { unlocking.await() }
        assertEquals(1, asked.get())
        assertTrue(viewModel.vaultRepository.isOpen())
    }

    @Test
    fun anUnlockAbandonedWhileItWaitsForTheActivity_endsAtOnce_asksForNothing_andLeavesNothingBehind() = runBlocking {
        // Every way out of an attempt has to end it — that is what gives the Lock screen its
        // controls back. This is the way out through the screen itself going away (the Activity
        // is re-created while the app is in the background) during the new wait.
        val (held, viewModel) = lockedWithASaveStillInFlight()
        held.release.countDown()
        kotlinx.coroutines.withTimeout(10_000) { held.repository.awaitPreviousSessionEnded() }
        val host = HostActivity()
        host.comesToTheFront()
        host.isLeft()
        val asked = java.util.concurrent.atomic.AtomicInteger(0)
        val ended = java.util.concurrent.atomic.AtomicBoolean(false)

        val unlocking = async(Dispatchers.Main) {
            try {
                viewModel.unlockVault(
                    awaitHostResumed = { host.lifecycle.awaitResumed() },
                    obtainKey = {
                        asked.incrementAndGet()
                        scratch.vaultKey.copyOf()
                    },
                )
            } finally {
                ended.set(true) // the Lock screen's `isLoading = false`
            }
        }
        delay(400)
        assertFalse(unlocking.isCompleted)
        assertEquals("the unlock is watching for the Activity to come back", 1, host.observers)

        unlocking.cancel()
        kotlinx.coroutines.withTimeout(5_000) { unlocking.join() }

        assertTrue(ended.get())
        assertEquals(0, asked.get())
        assertEquals(0, host.observers)
        assertTrue(viewModel.isLocked)
        // ...and the next attempt, from the new screen, is an ordinary one.
        host.comesToTheFront()
        kotlinx.coroutines.withTimeout(10_000) {
            withContext(Dispatchers.Main) {
                viewModel.unlockVault(awaitHostResumed = { host.lifecycle.awaitResumed() }, obtainKey = { scratch.vaultKey.copyOf() })
            }
        }
        assertFalse(viewModel.isLocked)
    }

    @Test
    fun theWaitBeforeAPrompt_suspendsUntilThatWipeHasFinished_andNotAMomentWhenThereIsNone() = runBlocking {
        scratch.writeVaultFile()
        val held = HeldWipe(scratch)

        // Nothing has ever been locked: nothing to wait for.
        kotlinx.coroutines.withTimeout(2_000) { held.repository.awaitPreviousSessionEnded() }

        held.repository.open(scratch.vaultKey.copyOf())
        held.repository.lock()
        val stillWaiting = kotlinx.coroutines.withTimeoutOrNull(600) { held.repository.awaitPreviousSessionEnded() }
        assertNull("the wipe is held: the wait must not have returned", stillWaiting)

        held.release.countDown()
        kotlinx.coroutines.withTimeout(10_000) { held.repository.awaitPreviousSessionEnded() }
        assertFalse(held.repository.isPreviousSessionStillEnding)
    }

    @Test
    fun anImportStillSavingAtTheLock_isNeitherLostNorUndone_byTheUnlockThatFollows() {
        // The same thing against the real core, without a seam: a large import is started, the
        // vault is locked under it and reopened at once, and something is then saved through
        // the new handle. Whichever way the race went — the import refused by the lock, or
        // already in its merge and finishing — the file must agree with what the import said.
        scratch.writeVaultFile()
        val repository = VaultRepository(scratch.vaultFile)
        repository.open(scratch.vaultKey.copyOf())
        val first = repository.requireHandle()
        val accounts = 1500
        val list = (0 until accounts).joinToString("\n") {
            "otpauth://totp/Example:user$it@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
        }
        var imported: Boolean? = null
        val importing = kotlin.concurrent.thread {
            imported = try {
                first.importPlainOtpauthList(list)
                true
            } catch (e: FfiVaultException.Locked) {
                false
            }
        }
        Thread.sleep(150)

        repository.lock()
        repository.open(scratch.vaultKey.copyOf())
        val second = repository.requireHandle()
        val seenByTheNewSession = second.listEntries().size
        second.setFavorite(second.listEntries().first().id, true) // a save through the new handle
        importing.join(60_000)
        repository.lock()
        assertTrue(repository.lastEndedSession!!.awaitWiped(60_000))

        val expected = if (imported == true) 1 + accounts else 1
        assertEquals("what the new session opened (import went through: $imported)", expected, seenByTheNewSession)
        VaultHandle(scratch.vaultFile.absolutePath, scratch.vaultKey.copyOf()).use { fresh ->
            assertEquals("what is on disk after the new session's save", expected, fresh.listEntries().size)
        }
    }

    @Test
    fun erasingTheVaultFile_alsoWaitsForThatWipe_soAnOldSaveCannotPutTheFileBack() {
        scratch.writeVaultFile()
        val held = HeldWipe(scratch)
        held.repository.open(scratch.vaultKey.copyOf())
        held.repository.lock()

        var deleted: Boolean? = null
        val erasing = kotlin.concurrent.thread { deleted = held.repository.deleteVaultFile() }
        Thread.sleep(600)
        assertTrue("nothing is removed while the old handle can still write", scratch.vaultFile.exists())
        assertNull(deleted)

        held.release.countDown()
        erasing.join(10_000)

        assertEquals(true, deleted)
        assertFalse(scratch.vaultFile.exists())
    }

    // --- A wipe that fails ------------------------------------------------------------------------------

    @Test
    fun aWipeThatThrows_whateverItThrows_takesNothingDown_andStillLetsTheNextUnlockThrough() {
        // The core's lock() is documented not to fail. If it does, a panic arrives as UniFFI's
        // InternalException — a plain Exception, not a RuntimeException — on a thread of its
        // own, where anything uncaught ends the process.
        val failures: List<Throwable> = listOf(
            uniffi.ferrum_ffi.InternalException("Rust panic"),
            IllegalStateException("VaultHandle object has already been destroyed"),
            UnsatisfiedLinkError("no such symbol"),
        )
        for (failure in failures) {
            scratch.vaultFile.delete()
            scratch.writeVaultFile()
            val repository = VaultRepository(scratch.vaultFile, lockHandle = { throw failure })
            repository.open(scratch.vaultKey.copyOf())

            repository.lock()

            assertTrue("$failure: the wipe still reports that it ended", repository.lastEndedSession!!.awaitWiped(5_000))
            assertFalse(repository.isPreviousSessionStillEnding)
            // ...so the next unlock is not left waiting for ever:
            val reopening = kotlin.concurrent.thread { repository.open(scratch.vaultKey.copyOf()) }
            reopening.join(10_000)
            assertFalse("$failure: the next unlock got through", reopening.isAlive)
            assertTrue(repository.isOpen())
            assertEquals(1, repository.requireHandle().listEntries().size)
        }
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
