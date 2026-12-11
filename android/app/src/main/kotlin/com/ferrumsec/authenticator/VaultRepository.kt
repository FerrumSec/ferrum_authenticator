package com.ferrumsec.authenticator

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle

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
class VaultSession internal constructor(internal val handle: VaultHandle) {

    private val wiped = CountDownLatch(1)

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

    private fun wipe() {
        try {
            handle.lock()
        } catch (e: RuntimeException) {
            // `lock` cannot fail. If it somehow did, dropping the native object wipes the same
            // things once no call is inside it.
            try {
                handle.close()
            } catch (ignored: RuntimeException) {
            }
        } finally {
            wiped.countDown()
        }
    }

    /** Waits for the wipe [lock] started. For tests, and for nothing that draws. */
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
class VaultRepository(private val vaultFile: File) {

    /** Production: the app's own vault at [VaultPaths.vaultFile]. */
    constructor(context: Context) : this(VaultPaths.vaultFile(context))

    private var session: VaultSession? by mutableStateOf(null)

    /** The session that most recently ended — so a test can wait for its wipe to finish. */
    internal var lastEndedSession: VaultSession? = null
        private set

    fun isOpen(): Boolean = session != null

    /** Opens (or starts a fresh, empty) vault at this repository's file using 32 raw [vaultKey] bytes. */
    fun open(vaultKey: ByteArray) {
        lock()
        session = VaultSession(VaultHandle(vaultFile.absolutePath, vaultKey))
    }

    /** The open handle. Throws [FfiVaultException.Locked] when the vault is not open. */
    fun requireHandle(): VaultHandle = session?.handle ?: throw FfiVaultException.Locked()

    /**
     * A synchronous read for something that is being drawn: [call]'s value, or [whenLocked] if
     * the vault is not open or locks under the call. Any other vault error propagates.
     */
    fun <T> read(whenLocked: T, call: (VaultHandle) -> T): T =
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
    suspend fun <T> inSession(work: suspend (VaultHandle) -> T): T {
        val started = session ?: throw FfiVaultException.Locked()
        val result = work(started.handle)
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
        ending.lock(LOCK_WAIT_MILLIS)
    }

    /**
     * Locks the vault and deletes its file — and the core's temporary file beside it
     * (`<name>.tmp`, where an interrupted atomic save can leave ciphertext). Only ever called to
     * erase a vault that can no longer be opened; see `AppViewModel.eraseUnopenableVault`.
     * `true` only if the file system then says, positively, that the vault file is not there.
     */
    fun deleteVaultFile(): Boolean {
        lock()
        File(vaultFile.path + TEMP_FILE_SUFFIX).delete()
        vaultFile.delete()
        return FilePresence.of(vaultFile) == Presence.ABSENT
    }

    private companion object {
        /** Must match `core/ffi`'s `TEMP_FILE_SUFFIX` (`vault_handle.rs`). */
        const val TEMP_FILE_SUFFIX = ".tmp"

        /**
         * How long [lock] lets the main thread wait for the core's wipe. With nothing else in
         * the vault the wipe takes well under a millisecond, so this is only ever reached when a
         * save is in flight — and then the UI must not wait for it.
         */
        const val LOCK_WAIT_MILLIS = 50L
    }
}

/** What becomes of a result that arrives after its session has ended. */
internal object LateResults {
    /**
     * Bytes are overwritten: a late result that is a `ByteArray` is an export — every seed,
     * possibly in the clear. Anything else can only be dropped, which returning from here does.
     */
    fun discard(result: Any?) {
        if (result is ByteArray) result.fill(0)
    }
}
