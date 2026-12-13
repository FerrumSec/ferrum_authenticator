package com.ferrumsec.authenticator

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.VaultHandleInterface

/** The app-private path `core/ffi`'s `VaultHandle` opens/writes (task requirement #5). */
object VaultPaths {
    private const val VAULT_FILE_NAME = "vault.ferrumvault"

    fun vaultFile(context: Context): File = File(context.filesDir, VAULT_FILE_NAME)
}

/**
 * One open stretch of the vault: from the unlock that opened it to the lock that ends it.
 *
 * A session is an identity, and that is what it is for. Work that uses the vault across a
 * suspension — an import parsing on a background dispatcher, an export deriving its key, a
 * prompt in between — remembers the session it started in, and when it comes back asks whether
 * that same session is still the open one ([VaultRepository.inSession]). A lock ends the
 * session; an unlock afterwards starts a *different* one, so a result that was on its way
 * across a lock-and-unlock is still recognised as belonging to a session that is over.
 */
class VaultSession internal constructor(
    internal val handle: VaultHandle,
    /** The core's wipe. A parameter so a test can hold one open, as a save in flight does. */
    private val lockHandle: (VaultHandle) -> Unit = { it.lock() },
) {

    /**
     * What the app is given to call: the same handle, behind the one place that deals with a
     * string the core cannot be handed (`CoreBoundary.kt`). The real [handle] stays in here,
     * for the lock.
     */
    internal val guarded: VaultHandleInterface = GuardedVault(handle)

    private val wiped = CountDownLatch(1)

    /**
     * Whether this session's wipe has finished — which is the core's `lock()` having returned,
     * and so the guarantee that this session's handle will never write the vault file again.
     * Until it has, no other handle may be opened on that file ([VaultRepository.open]).
     */
    internal val isWiped: Boolean get() = wiped.count == 0L

    /**
     * Wipes the vault key and every seed the core holds for this session
     * ([VaultHandle.lock]), on a thread of its own, and waits at most [waitMillis] for that.
     *
     * Why not simply call `lock()` here: it blocks while another call is inside the vault —
     * normally the few milliseconds of one save, at most the merge and save of a large import
     * — and this runs on the main thread, in a lifecycle callback, at the moment the Lock
     * screen has to be what is drawn next. Why not a coroutine: a coroutine can be cancelled,
     * and its scope can be gone; a wipe must not depend on either. So: a plain thread that
     * nothing can cancel does the wipe, and the caller waits just long enough for the ordinary
     * case — nothing else in the vault — to be *finished* before it returns. If a save is in
     * flight the caller stops waiting, the UI locks, and the wipe completes the instant the
     * save lets go.
     *
     * The handle is deliberately **not** closed afterwards. A closed handle answers a late
     * call with `IllegalStateException`; a locked one answers every call, for ever, with
     * [FfiVaultException.Locked] — one typed, expected outcome that every caller handles the
     * same way. There is nothing left in it to free in a hurry: the native object goes when
     * the last straggler lets go of it and the collector runs its cleaner.
     */
    internal fun lock(waitMillis: Long) {
        val locker = Thread({ wipe() }, "ferrum-vault-lock")
        try {
            locker.start()
        } catch (e: Throwable) {
            // No thread to be had (out of memory). The wipe is not optional: do it here.
            wipe()
            return
        }
        try {
            wiped.await(waitMillis, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    /**
     * Never throws, and always ends by saying it has ended.
     *
     * `lock` is documented not to fail. If it does anyway, what comes out is not necessarily a
     * `RuntimeException`: a panic inside the core arrives as UniFFI's `InternalException`,
     * which is a plain `Exception`, and a broken native call can raise an `Error`. This runs
     * on a thread of its own, where anything uncaught takes the whole process down — over a
     * session that has already ended. So everything is caught; the fallback (dropping the
     * native object, which wipes the same things once no call is inside it) is tried and
     * likewise cannot throw; and [wiped] is released whatever happened, because the next
     * unlock waits on it ([VaultRepository.open]) and must not wait for ever on a wipe that
     * failed.
     */
    private fun wipe() {
        try {
            lockHandle(handle)
        } catch (e: Throwable) {
            try {
                handle.close()
            } catch (ignored: Throwable) {
            }
        } finally {
            wiped.countDown()
        }
    }

    /** Waits for the wipe [lock] started. Blocking: never on the main thread while a UI is waiting. */
    internal fun awaitWiped(timeoutMillis: Long): Boolean = wiped.await(timeoutMillis, TimeUnit.MILLISECONDS)
}

/**
 * Holds the one open [VaultSession], and is the only way the app reaches its `VaultHandle`.
 * All parsing/crypto still happens only in `core` (I3) — this class holds, forwards, and decides
 * whether a result still has anyone to go to.
 *
 * Whether a session is held is the app's one source of truth for "is the vault open":
 * [AppViewModel.isLocked] is derived from [isOpen], never tracked beside it. The session
 * therefore lives in Compose snapshot state, so anything that reads [isOpen] while composing is
 * recomposed the moment the vault opens or locks. Snapshot state is safe to read from any
 * thread; [open] and [lock] are called on the main thread only.
 *
 * ## Using the vault
 *
 * - [read] — a synchronous look, for the UI: the value, or a stand-in when the vault is locked.
 * - [inSession] — anything that suspends: the work runs against the session that was open when
 *   it started, and its result is handed back only if that session is still the open one.
 *   Otherwise the result is discarded and the caller gets [FfiVaultException.Locked].
 * - [requireHandle] — the handle itself, or [FfiVaultException.Locked] if there is none.
 *
 * So "the vault is locked" reaches a caller as exactly one thing, [FfiVaultException.Locked],
 * whether there was no session to begin with, the core refused the call because the handle had
 * been locked under it, or the call finished but its session had ended meanwhile. Every caller
 * treats it the same way: show nothing — the Lock screen is already what the user sees.
 */
class VaultRepository(
    private val vaultFile: File,
    /** Opens a handle on the vault file. A parameter so a test can see when one is made. */
    private val openHandle: (path: String, vaultKey: ByteArray) -> VaultHandle = { path, key -> VaultHandle(path, key) },
    /** The core's wipe — see [VaultSession]. */
    private val lockHandle: (VaultHandle) -> Unit = { it.lock() },
) {

    /** Production: the app's own vault at [VaultPaths.vaultFile]. */
    constructor(context: Context) : this(VaultPaths.vaultFile(context))

    private var session: VaultSession? by mutableStateOf(null)

    /**
     * The session of this repository that most recently ended. Its wipe may still be running:
     * a save that was in the vault when the lock landed finishes first, and the core's
     * `lock()` returns only after it. Until then that session's handle can still write the
     * vault file — which is why it is also entered in [EndingSessions], where every
     * repository on the same file finds it.
     */
    internal var lastEndedSession: VaultSession? = null
        private set

    /** What [EndingSessions] knows this repository's file by. */
    private val fileKey: String = vaultFile.absolutePath

    fun isOpen(): Boolean = session != null

    /**
     * Whether a session on this vault file is still finishing — a save of its own is still in
     * the vault. The next unlock waits for it ([awaitPreviousSessionEnded]); the Lock screen
     * says so if the wait is long enough to notice.
     */
    val isPreviousSessionStillEnding: Boolean
        get() = EndingSessions.stillEnding(fileKey).isNotEmpty()

    /**
     * Suspends, off the main thread, until the last session's wipe has finished. Call it
     * before asking the user to authenticate: [open] will not make a new handle before then
     * either, but it can only wait by blocking.
     *
     * Why an unlock has to wait at all: a handle reads the vault file once, when it is made,
     * and from then on writes back what it holds. Two handles on one file overwrite each
     * other. If the previous session still had a save in the vault when it was locked — a
     * large import's merge can take seconds — and a new handle were opened beside it, the new
     * handle would read the file from before that save, the old save would then land, and the
     * new handle's next save would silently undo it: an import gone without a word. (Or the
     * other way round: a change made in the new session reverted on disk by the old save.)
     * The core's `lock()` returning is exactly the promise that the old handle will never
     * write again, so that is what is waited for.
     *
     * "The last session" is whichever session on this file ended last **in this process**,
     * not only one of this repository's: an Activity that is finished and started again gets
     * a new view model and a new repository, and the session its predecessor locked on the way
     * out can still be inside a save ([EndingSessions]).
     *
     * Cannot wait for ever on a wipe that failed: the wipe always reports that it ended
     * ([VaultSession]). Returns at once when there is nothing to wait for — which is always,
     * unless a save was in flight at the lock.
     */
    suspend fun awaitPreviousSessionEnded() {
        val ending = EndingSessions.stillEnding(fileKey)
        if (ending.isEmpty()) return
        withContext(Dispatchers.IO) {
            for (previous in ending) {
                // In slices, so that a caller that goes away is not left parked on a thread.
                while (!previous.awaitWiped(WIPE_POLL_MILLIS)) {
                    ensureActive()
                }
            }
        }
    }

    /**
     * Opens (or starts a fresh, empty) vault at this repository's file using 32 raw [vaultKey]
     * bytes.
     *
     * **Never makes a handle while the previous session's can still write** — see
     * [awaitPreviousSessionEnded] for what that would lose. A caller that awaited first finds
     * nothing left to wait for here. One that did not is made to wait here, on its own
     * thread: slower is the only thing that may go wrong.
     */
    fun open(vaultKey: ByteArray) {
        lock()
        blockUntilPreviousSessionEnded()
        session = VaultSession(openHandle(vaultFile.absolutePath, vaultKey), lockHandle)
    }

    /** Blocks until no ended session's handle can still write the vault file. */
    private fun blockUntilPreviousSessionEnded() {
        for (previous in EndingSessions.stillEnding(fileKey)) {
            while (!previous.awaitWiped(WIPE_POLL_MILLIS)) {
                // Still inside its last save. Nothing to do but let it finish.
            }
        }
    }

    /**
     * The open handle — as [GuardedVault], which is the only form of it the app ever holds.
     * Throws [FfiVaultException.Locked] when the vault is not open.
     */
    fun requireHandle(): VaultHandleInterface = session?.guarded ?: throw FfiVaultException.Locked()

    /**
     * A synchronous read for something that is being drawn: [call]'s value, or [whenLocked] if
     * the vault is not open or locks under the call. Any other vault error propagates.
     */
    fun <T> read(whenLocked: T, call: (VaultHandleInterface) -> T): T =
        try {
            call(requireHandle())
        } catch (e: FfiVaultException.Locked) {
            whenLocked
        }

    /**
     * Runs [work] against the open session and returns its result **only if that same session
     * is still the open one when it finishes**.
     *
     * [work] may suspend — switch to a background dispatcher, wait for a prompt — and that is
     * exactly when a lock can land. Three things can then have happened, and all end the same
     * way:
     * - the core refused the call, because the handle was locked before it reached the vault:
     *   [work] itself throws [FfiVaultException.Locked];
     * - the call got in just ahead of the lock and its value arrives just after: the value is
     *   discarded here ([LateResults.discard]) and [FfiVaultException.Locked] is thrown;
     * - the vault was locked *and unlocked again* meanwhile: the open session is a different
     *   one, so the same.
     *
     * Call it from the main thread: the check then runs after [work] resumes there, on the
     * thread [lock] runs on, so there is no window between the check and the caller using the
     * result.
     */
    suspend fun <T> inSession(work: suspend (VaultHandleInterface) -> T): T {
        val started = session ?: throw FfiVaultException.Locked()
        val result = work(started.guarded)
        if (session !== started) {
            LateResults.discard(result)
            throw FfiVaultException.Locked()
        }
        return result
    }

    /**
     * Ends the session: the vault is locked for the UI and for every new call at once, and the
     * core wipes the vault key and every seed it holds ([VaultSession.lock]). Called from
     * [AppViewModel.lockVault] — the one place the app locks — and from nowhere else in the
     * app.
     */
    fun lock() {
        val ending = session ?: return
        session = null
        lastEndedSession = ending
        EndingSessions.add(fileKey, ending) // before the wipe starts: never ended and unlisted
        ending.lock(LOCK_WAIT_MILLIS)
    }

    /**
     * Locks the vault and deletes its file — and the core's temporary file beside it
     * (`<name>.tmp`, where an interrupted atomic save can leave ciphertext). Only ever called to
     * erase a vault that can no longer be opened; see `AppViewModel.eraseUnopenableVault`.
     * `true` only if the file system then says, positively, that the vault file is not there.
     *
     * Like [open], it first lets the last session's handle finish: a save still in flight
     * would otherwise put a vault file back a moment after this had removed it.
     */
    fun deleteVaultFile(): Boolean {
        lock()
        blockUntilPreviousSessionEnded()
        File(vaultFile.path + TEMP_FILE_SUFFIX).delete()
        vaultFile.delete()
        return FilePresence.of(vaultFile) == Presence.ABSENT
    }

    private companion object {
        /** Must match `core/ffi`'s `TEMP_FILE_SUFFIX` (`vault_handle.rs`). */
        const val TEMP_FILE_SUFFIX = ".tmp"

        /** How often a wait for the previous session's wipe looks up to see whether anyone still wants it. */
        const val WIPE_POLL_MILLIS = 100L

        /**
         * How long [lock] lets the main thread wait for the core's wipe. With nothing else in
         * the vault the wipe takes well under a millisecond, so this is only ever reached when a
         * save is in flight — and then the UI must not wait for it.
         */
        const val LOCK_WAIT_MILLIS = 50L
    }
}

/** What becomes of a result that arrives after its session has ended. */
/**
 * Every session in this process that has been ended and whose wipe has not finished yet, by
 * vault file: the handles that can no longer be used and can still write. Process-wide rather
 * than a field of [VaultRepository], because the repository that opens the next handle on a
 * file is not always the one that ended the last: when an Activity is finished and started
 * again (Back, on Android 11; a system that destroys a stopped Activity) the vault is locked
 * by the outgoing view model's repository and unlocked by a new one. A wipe takes a few
 * milliseconds, so this is almost always empty.
 */
internal object EndingSessions {
    private val ending = ArrayList<Pair<String, VaultSession>>()

    @Synchronized
    fun add(fileKey: String, session: VaultSession) {
        forgetFinished()
        ending += fileKey to session
    }

    /** The sessions on [fileKey] whose handles can still write, oldest first. */
    @Synchronized
    fun stillEnding(fileKey: String): List<VaultSession> {
        forgetFinished()
        return ending.filter { it.first == fileKey }.map { it.second }
    }

    private fun forgetFinished() {
        ending.removeAll { it.second.isWiped }
    }
}

internal object LateResults {
    /**
     * Bytes are overwritten: a late result that is a `ByteArray` is an export — every seed,
     * possibly in the clear. Anything else can only be dropped, which returning from here does.
     */
    fun discard(result: Any?) {
        if (result is ByteArray) result.fill(0)
    }
}
