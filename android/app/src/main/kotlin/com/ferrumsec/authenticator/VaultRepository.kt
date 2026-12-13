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
import uniffi.ferrum_ffi.FfiCode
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
    /**
     * Whether [wipe] has closed the native handle because the core's `lock()` broke off. Set
     * there and nowhere else — it is private, and the guard can only ask. That matters: a way
     * to set it from outside would be a way to make an open session's handle answer "locked"
     * with nothing wiped and no Lock screen.
     */
    @Volatile
    private var closedInPlaceOfALock = false

    internal val guarded: VaultHandleInterface = GuardedVault(handle) { closedInPlaceOfALock }

    private val wiped = CountDownLatch(1)

    /** What this session is known by to whoever only needs to tell one session from another. Opens nothing. */
    internal val identity = Any()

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
     *
     * The one case in which it *is* closed — the core's `lock()` itself broke off, and closing
     * is the only wipe left ([wipe]) — is made to answer the same way: this session says so
     * first ([closedInPlaceOfALock], which the guard asks before every call), and from then on
     * the guard answers every call as locked instead of passing it to a destroyed handle.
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
            // From here a straggler that still holds the guarded handle is answered "locked",
            // like every other call on an ended session — said before the handle is closed, so
            // that none meets the binding's exception for a destroyed handle instead.
            closedInPlaceOfALock = true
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
 * Something a screen reads from the vault every time it is drawn — the list of accounts, the
 * entry it is about, whether anything changed since the last backup — which **keeps what it
 * last read when the core breaks a read off** (`CoreBoundary.kt`).
 *
 * Without it a single broken read would redraw the code list as "No accounts yet" and send
 * Entry detail back to the list, for an account that is still there. With it the screen stays
 * as it was, and the next read — a second later at most — replaces what is shown with what is
 * true. There is no sentence for that: there is nowhere to put one every second, and nothing
 * the user asked for failed.
 *
 * **It also knows the difference between "nothing" and "not known".** Until a read has
 * answered, what [read] returns is only the stand-in — and a stand-in such as an empty list
 * must not be drawn as a fact: "No accounts yet" over a vault whose list could not be read
 * tells someone with no other copy that the only copy is gone. [hasAnswered] says whether a
 * read *in the session that is open now* has answered, and [isStale] whether the latest one
 * broke off.
 *
 * **An empty list is drawn as "nothing there" only while the latest read says so.** A screen
 * draws its empty state only when the *latest* read of this session answered empty, and says
 * the sentence when the latest read broke off over an empty list (`NothingToList`; both apps'
 * rule, 2026-12-13). Something that is not nothing — rows, an entry — read earlier stays on
 * screen as it was.
 *
 * The rule is the iOS review's (2026-12-13): there, a list that had read "none" on a new or
 * restored phone could keep that answer across the first add or import and draw "No accounts
 * yet" over the accounts just saved, when the read after the save broke off. On Android that
 * cannot happen as things are: the code list is left for every add and import (Confirm entry
 * and the import screens are destinations over it), so it is composed anew — with a new
 * `DrawnRead`, which reads as it is composed — each time it is returned to. Here the rule's
 * only effect is that a read breaking off after an empty answer, with nothing changed in
 * between, shows the sentence instead of the empty state until the next read answers. It is
 * kept so that both apps follow one rule, and so that a screen that did outlive a change
 * would still be right.
 *
 * It keeps nothing from one session into the next. A locked vault reads as [whenLocked], and
 * that is then what was read last; and a value read in a session that is no longer the open one
 * is forgotten before the next read, also when no read happened to fall in between the lock and
 * the unlock. One per screen, held in the composition (`remember`), so it goes with the screen.
 */
class DrawnRead<T>(private val whenLocked: T) {

    private var last: T = whenLocked

    /** The session [last] was read in ([VaultRepository.sessionIdentity]); `null` if no read has answered. */
    private var answeredIn: Any? = null

    /**
     * Whether the last read was broken off, so that what it returned is from the read before
     * (or [whenLocked], if there was none). A screen whose read is not repeated every second
     * uses this to ask again at the next one.
     */
    var isStale: Boolean = false
        private set

    /**
     * Whether a read has answered in the session that is open now — so that what [read] last
     * returned is something the vault said, and not the stand-in for a vault that is locked or
     * could not be read.
     */
    var hasAnswered: Boolean = false
        private set

    /**
     * No read of this session has answered, and the last one was broken off: what this is for
     * is not known, and a screen says so — the app's one sentence for a call the core broke
     * off — where what it could not read would have been drawn. (Not the same as a read that
     * broke off after one had answered: then Entry detail, which this is for, simply stays as
     * it was — showing the entry it read, or already on its way back from an entry it was told
     * is gone. A *list* that broke off over an earlier empty answer is not this, and is not
     * "empty" either: see [NothingToList].)
     */
    val couldNotBeRead: Boolean get() = !hasAnswered && isStale

    fun read(repository: VaultRepository, call: (VaultHandleInterface) -> T): T {
        val session = repository.sessionIdentity()
        if (session !== answeredIn) forget()
        var brokenOff = false
        val answer = repository.read<Answer<T>?>(whenLocked = null, whenBrokenOff = { brokenOff = true; null }) {
            Answer(call(it))
        }
        when {
            answer != null -> {
                last = answer.value
                answeredIn = session
                hasAnswered = true
            }
            // Broken off: what was read last stands, whatever that was.
            brokenOff -> Unit
            // Locked.
            else -> forget()
        }
        isStale = brokenOff
        return last
    }

    private fun forget() {
        last = whenLocked
        answeredIn = null
        hasAnswered = false
    }

    /** A value the vault gave, as distinct from no answer — which a `null` of [T] could not tell apart. */
    private class Answer<T>(val value: T)
}

/**
 * What a screen draws where its list would be, when it has no rows to draw. Three different
 * things can be behind an empty list, and only one of them is an empty vault.
 *
 * Only the *latest* read decides: an empty answer from earlier in the session is not taken
 * for "empty now" once a read after it has broken off. With no backups, "No accounts yet" over
 * accounts that are there could make someone believe the only copy is gone (both apps' rule,
 * 2026-12-13; why Android's code list never holds an empty answer across a change, and what
 * the rule does here, is in [DrawnRead]).
 */
enum class NothingToList {
    /** The latest read of this session answered, and the list is empty: the screen's empty state. */
    THE_VAULT_IS_EMPTY,

    /**
     * The latest read was broken off, and the list held is empty — never read in this session,
     * or read empty before that read: either way it is not known to be empty now.
     * `Core.BROKE_OFF_MESSAGE` stands where the empty state would, and the screen's own tick
     * goes on asking; the first read that answers replaces it, with rows or the empty state.
     */
    THE_LIST_COULD_NOT_BE_READ,

    /**
     * No read has answered and none was broken off: the vault is locked (the Lock screen is
     * about to take this screen's place), or the screen has not read yet. Nothing is drawn —
     * in particular not "no accounts".
     */
    NOTHING_IS_KNOWN,
    ;

    companion object {
        /**
         * For a screen whose list, as [read] last returned it, is empty. (A list that is not
         * empty is drawn as rows whatever this says: rows read earlier stay as they were.)
         */
        fun of(read: DrawnRead<*>): NothingToList = when {
            // First: an earlier empty answer does not outlast a read that broke off after it.
            read.isStale -> THE_LIST_COULD_NOT_BE_READ
            read.hasAnswered -> THE_VAULT_IS_EMPTY
            else -> NOTHING_IS_KNOWN
        }
    }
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
 * - [read] — a synchronous look, for the UI: the value, or a stand-in when the vault is locked
 *   (or the core broke the read off); [DrawnRead] for a look that is repeated as the screen is
 *   drawn; [codeToShow] for a row's code.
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
     * Something that is the same for as long as the same session is open, different for every
     * other session, and `null` while the vault is locked — for telling whether a value was
     * read in the session that is open now ([DrawnRead]). It is not the session and opens
     * nothing.
     */
    internal fun sessionIdentity(): Any? = session?.identity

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
        // Under the one rule for every call into the core (`CoreBoundary.kt`): an open the
        // core breaks off is a `CoreBrokeOffException` — "try again", never a verdict.
        session = VaultSession(Core.opening { openHandle(vaultFile.absolutePath, vaultKey) }, lockHandle)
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
     * the vault is not open or locks under the call.
     *
     * A read has nowhere to put a sentence — it happens while the screen is drawn, once a
     * second on some screens — so a read the core broke off (`CoreBoundary.kt`) ends here too,
     * as [whenBrokenOff]'s value. There is no default, on purpose: "as if locked" is the wrong
     * answer more often than not (an empty list where there are accounts; questions about
     * accounts nobody could name), so every caller says what its own is — for a screen that
     * draws a list, what it read last ([DrawnRead]).
     * Any other vault error propagates; the reads made this way have none.
     */
    fun <T> read(whenLocked: T, whenBrokenOff: () -> T, call: (VaultHandleInterface) -> T): T =
        try {
            call(requireHandle())
        } catch (e: FfiVaultException.Locked) {
            whenLocked
        } catch (e: FfiVaultException) {
            if (Core.brokeOff(e)) whenBrokenOff() else throw e
        }

    /**
     * The code to show for an entry right now, or `null` when there is none to show — the
     * state a row already has ("------", read out as "no code"). That is the answer to every
     * vault error here, the vault having locked and the core having broken the call off
     * included: this runs once a second for every row and has nowhere to put a message, and
     * the next second asks again.
     */
    fun codeToShow(entryId: String): FfiCode? =
        try {
            requireHandle().currentCode(entryId)
        } catch (e: FfiVaultException) {
            null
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
