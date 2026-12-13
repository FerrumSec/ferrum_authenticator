package com.ferrumsec.authenticator

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.viewModelScope
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.FfiVaultException

/**
 * What a screen is handed so it can open one of the app's own system pickers without the default
 * "Immediately" auto-lock closing the vault underneath it — see [AutoLockPolicy]'s "The app's own
 * pickers". Deliberately two narrow calls rather than access to the policy: the only thing a
 * screen can say is "my picker is opening" and "my picker's result is back". Screens do not call
 * these directly either; `ui/OwnPickerLauncher.kt` pairs them around every launch.
 */
interface OwnPickerAutoLock {
    /**
     * Whether the vault is open right now. A picker is only ever opened on behalf of an open
     * vault, and its result is only ever handed to one — `ui/OwnPickerLauncher.kt` checks this
     * on both sides of the round trip.
     */
    val isVaultOpen: Boolean

    /** Immediately before `launch(...)`. */
    fun pickerLaunching()

    /** When the result callback runs, or the launch itself failed. */
    fun pickerReturned()
}

/**
 * Session-scoped state shared across the app's screens: the unlocked [VaultRepository] (or lack
 * of one), the in-flight [PendingDraft] a Confirm-entry screen needs after a scan or manual entry
 * but before [uniffi.ferrum_ffi.VaultHandle.addEntry] is actually called (FR-AC-5: nothing is
 * written until the user confirms), and (S4) [settingsRepository] plus whole-app auto-lock.
 *
 * Implements [DefaultLifecycleObserver] and registers itself on
 * [ProcessLifecycleOwner]'s lifecycle (not a per-`Activity` callback — a per-Activity `onStop`
 * also fires on ordinary in-app navigation between Compose destinations hosted by the same single
 * `Activity`, which would false-trigger a lock on every screen change; `ProcessLifecycleOwner`
 * only fires `onStop`/`onStart` when the *whole app* leaves/returns to the foreground, per
 * `android-platform-security`'s FR-LK-2 guidance) so auto-lock (FR-LK-2) works regardless of which
 * screen the user was on when they left.
 *
 * The primary constructor takes its collaborators so tests can point a ViewModel at a scratch
 * vault file, scratch preferences files, scratch Keystore aliases and a fake clock; the app
 * itself only ever uses the `(Application)` one, which is also the one `by viewModels()` finds.
 */
class AppViewModel internal constructor(
    application: Application,
    val vaultRepository: VaultRepository,
    private val appPrefs: SharedPreferences,
    private val autoLockPolicy: AutoLockPolicy,
    val vaultKeyStore: VaultKeyStore,
    val vaultKeyManager: VaultKeyManager,
    val settingsRepository: SettingsRepository,
    /**
     * Whether the phone has a secure screen lock right now. The app's own check by default;
     * a parameter because the emulator the tests run on has none, and every test of what
     * happens on returning to the foreground would otherwise be a test of that.
     */
    private val hasSecureScreenLock: () -> Boolean = {
        vaultKeyStore.checkCredentialAvailability() !is VaultKeyStore.CredentialAvailability.NoDeviceCredential
    },
) : AndroidViewModel(application), DefaultLifecycleObserver {

    constructor(application: Application) : this(
        application,
        VaultKeyStore(application),
    )

    private constructor(application: Application, vaultKeyStore: VaultKeyStore) : this(
        application,
        VaultRepository(application),
        application.getSharedPreferences(APP_PREFS_NAME, Context.MODE_PRIVATE),
        AutoLockPolicy(),
        vaultKeyStore,
        VaultKeyManager(application, vaultKeyStore),
        SettingsRepository(application),
    )

    /**
     * The draft a Confirm-entry screen is showing. Holds `secretBase32`, so it is dropped on
     * every lock ([lockVault]), on save and cancel, and whenever Confirm entry stops being the
     * screen on top by any other route — the system's back, for one (`ui.ScreenScopedSecrets`).
     * A typed or scanned seed must not sit in memory behind the Lock screen, or behind any
     * other screen (I2). Dropped is all it can be: its secret is a `String`.
     */
    var pendingDraft by mutableStateOf<PendingDraft?>(null)
        private set

    /**
     * An import that is asking which accounts to keep, if one is, and how the last such wait
     * ended — see [ImportChoicesController]. Here, and not in the import screens, so that
     * [lockVault] drops it and a result is dealt with whatever became of the screen.
     */
    val importChoices = ImportChoicesController(
        vaultRepository,
        viewModelScope,
        // FR-EX-2: the backup reminder's other half — see
        // `SettingsRepository.lastImportChangeTimestamp`.
        onVaultChanged = { settingsRepository.setLastImportChangeTimestamp(System.currentTimeMillis() / 1000L) },
    )

    /** The id of the entry most recently added, so the Code list can highlight it (PRD's "Add by QR" flow). */
    var lastAddedEntryId by mutableStateOf<String?>(null)
        private set

    /**
     * S5: the most recently finished import, for the Import screen's "Last import" result card
     * (`s7`'s design) to render when the user returns to it from any of the three sub-flows.
     * `null` until the first import this session (or ever, if the process was just started).
     */
    var lastImportOutcome by mutableStateOf<ImportOutcome?>(null)
        private set

    fun recordImportOutcome(outcome: ImportOutcome) {
        // An outcome that arrives over a locked vault has no screen to be shown on, and what it
        // describes came out of an imported file. ([VaultRepository.inSession] already stops a
        // late one before it gets here; this is the second lock on the same door.)
        if (!vaultRepository.isOpen()) return
        lastImportOutcome = outcome
    }

    /** The Import screens have been left (see `ui.ScreenScopedSecrets`): their result goes too. */
    fun clearImportOutcome() {
        lastImportOutcome = null
    }

    /**
     * S6/FR-AC-7: the raw string from an `otpauth://` link opened from another app, set by
     * [MainActivity] and held here — untouched, unparsed — until [takePendingDeepLink] hands it
     * over. Whatever the app is doing when the link arrives (not running, locked, mid-onboarding),
     * the link waits; it never puts a screen on top of the Lock screen (I8).
     */
    var pendingDeepLinkUri by mutableStateOf<String?>(null)
        private set

    /** A fixed, non-interpolated message for a deep link that didn't parse — never the raw link text (I2). */
    var deepLinkError by mutableStateOf<String?>(null)
        private set

    fun handleDeepLinkUri(uri: String) {
        pendingDeepLinkUri = uri
    }

    /**
     * `true` only in the unlocked app proper — see [LockState.canOpenDeepLink]. Read by
     * `FerrumApp`'s deep-link effect as a key, so the effect re-runs when this turns true.
     */
    val canOpenDeepLink: Boolean
        get() = LockState.canOpenDeepLink(onboardingComplete, vaultRepository.isOpen()) &&
            // ...and not while an import is asking which accounts to keep, or its answer is
            // on the screen. The link waits for that the way it waits behind the Lock screen
            // ([ImportChoicesController.holdsLinks] says why), and is handed over when the
            // questions are backed out of or the screen showing their result is left.
            !importChoices.holdsLinks

    /**
     * Hands the held link over **once**: returns it and forgets it in the same call, and only
     * while [canOpenDeepLink] — otherwise returns `null` and keeps holding it. The caller parses
     * what it gets through `core/ffi`'s `parseOtpauth` and shows Confirm entry; because the link
     * is already forgotten by then, no later recomposition, rotation or unlock can replay it,
     * whether the user saved the account or cancelled.
     */
    fun takePendingDeepLink(): String? {
        if (!canOpenDeepLink) return null
        val uri = pendingDeepLinkUri ?: return null
        pendingDeepLinkUri = null
        return uri
    }

    /**
     * Hands the held link over ([takePendingDeepLink]) and reads it — the one core call a link
     * gets, the same one a scanned code gets. `true` when there is now a draft for Confirm
     * entry to show; `false` when there was no link to hand over, or it could not be read, in
     * which case [deepLinkError] says so in a fixed sentence.
     *
     * The link is whatever another app chose to send. One that the core cannot even be handed
     * (half a surrogate pair in it) is not a link it can read, and is told so like any other:
     * it used to take the app down, after the unlock, for any app that cared to send one.
     */
    fun openPendingDeepLink(): Boolean {
        val uri = takePendingDeepLink() ?: return false
        return try {
            setPendingDraftFrom(Core.parseOtpauth(uri))
            pendingDraft != null
        } catch (e: FfiParseException) {
            reportDeepLinkError(FfiErrorMessages.forParseError(e))
            false
        }
    }

    fun reportDeepLinkError(message: String) {
        deepLinkError = message
    }

    fun dismissDeepLinkError() {
        deepLinkError = null
    }

    private var onboardingComplete by mutableStateOf(appPrefs.getBoolean(KEY_ONBOARDING_COMPLETE, false))

    /**
     * The verdict on the latest reading of this phone — [VaultKeyManager.readFacts]. A
     * *reading*, taken again at every moment it could matter (construction, each return to the
     * foreground, each time the Lock screen looks, each unlock attempt, each lock, and the
     * erase), because what it reads is not observable and can change while the app is away —
     * and because a reading the Keystore did not answer must not stand as a verdict.
     */
    private var deviceAssessment by mutableStateOf<DeviceVaultAssessment>(DeviceVaultAssessment.Undetermined)

    /**
     * What an authenticated unlock proved about the wrapped key and vault file it was tried
     * against — see [MismatchProof]. Dropped the moment a reading shows either is different.
     */
    private var mismatchProof by mutableStateOf<MismatchProof?>(null)

    /**
     * Reads the device again. Returns the facts so that a caller acting on them — the erase —
     * acts on this reading and not on one the UI was drawn from.
     */
    private fun refreshDeviceState(): DeviceVaultFacts {
        val facts = vaultKeyManager.readFacts()
        deviceAssessment = facts.assessment
        if (mismatchProof != null && mismatchProof != vaultKeyManager.currentMismatchSubject()) {
            mismatchProof = null
        }
        // Positively nothing of a vault here, yet records of one: an erase that was interrupted
        // after its last removal. They describe a vault that no longer exists.
        if (facts.assessment == DeviceVaultAssessment.FirstRun && !vaultRepository.isOpen()) {
            forgetVaultRecords()
        }
        return facts
    }

    /**
     * Removes what the app recorded *about* a vault that is gone: when it was last backed up,
     * and that onboarding was finished. Synchronously — the erase depends on the order.
     */
    private fun forgetVaultRecords() {
        if (settingsRepository.hasBackupHistory) {
            settingsRepository.clearBackupHistory()
        }
        if (onboardingComplete || appPrefs.contains(KEY_ONBOARDING_COMPLETE)) {
            onboardingComplete = false
            appPrefs.edit().remove(KEY_ONBOARDING_COMPLETE).commit()
        }
    }

    /**
     * I8/FR-LK-1/FR-LK-3: `true` whenever nothing unlocked may be visible. Derived, on every
     * read, from the facts it depends on — see [LockState] — all of them Compose snapshot
     * state, so `FerrumApp` recomposes the moment any changes. There is deliberately no setter
     * and no stored flag: nothing can leave this `false` over a closed vault.
     */
    val isLocked: Boolean
        get() = LockState.isLocked(
            LockState.vaultOnDevice(deviceAssessment, onboardingComplete),
            vaultRepository.isOpen(),
        )

    /** Where a newly built unlocked UI starts — see [LockState.entryScreen]. */
    val entryScreen: LockState.EntryScreen
        get() = LockState.entryScreen(onboardingComplete, vaultRepository.isOpen())

    /**
     * Non-null when the vault on this phone can never be opened on it — see [VaultUnopenable]
     * and [LockState.unopenable]. The Lock screen then explains instead of prompting, and offers
     * [eraseUnopenableVault].
     *
     * Derived from the latest reading, never stored: it is whatever that reading shows, plus a
     * mismatch an authenticated attempt proved against the very pieces the reading found. It
     * is what the screen *shows*; it is not what the erase relies on — that takes its own
     * reading.
     */
    val vaultUnopenable: VaultUnopenable?
        get() = if (vaultRepository.isOpen()) null else LockState.unopenable(deviceAssessment, mismatchProof != null)

    /**
     * `true` when the latest reading could not tell what is on this phone — the Keystore did
     * not answer, or a file could not be read. The Lock screen says so and offers to try again;
     * nothing is concluded from it.
     */
    val deviceStateUnknown: Boolean
        get() = !vaultRepository.isOpen() && deviceAssessment == DeviceVaultAssessment.Undetermined

    /**
     * Looks again, without prompting, at whether the vault on this phone can still be opened.
     * Called by the Lock screen whenever it is shown or resumed and before every prompt, and by
     * its "Check again" — the answer can change while the app is in the background (the screen
     * lock was removed in Settings), and an answer the Keystore failed to give the first time
     * deserves a second asking.
     */
    fun diagnoseVault(): VaultUnopenable? {
        if (!vaultRepository.isOpen()) refreshDeviceState()
        return vaultUnopenable
    }

    /**
     * The current unlocked stretch of UI — see [UiSession]. Replaced each time the Lock screen is
     * passed, so nothing the navigation host saved or retained before a lock (or in a previous
     * process) is carried into what comes after it.
     */
    var uiSession by mutableStateOf(UiSession())
        private set

    /** The only handle screens get on auto-lock: mark one of the app's own pickers as opening/returned. */
    val ownPickerAutoLock: OwnPickerAutoLock = object : OwnPickerAutoLock {
        override val isVaultOpen: Boolean get() = vaultRepository.isOpen()
        override fun pickerLaunching() = autoLockPolicy.beginOwnPickerRoundTrip()
        override fun pickerReturned() = autoLockPolicy.endOwnPickerRoundTrip()
    }

    init {
        // So that the very first frame — Lock screen or onboarding — is the right one.
        refreshDeviceState()
        ProcessLifecycleOwner.get().lifecycle.addObserver(this)
    }

    // The policy is consulted on every background/foreground pair, open vault or not: it keeps
    // per-trip state (the recorded moment, the own-picker mark) that has to be cleared on the way
    // back in either case. Locking an already-closed vault is a no-op.
    override fun onStop(owner: LifecycleOwner) {
        if (autoLockPolicy.onBackground(settingsRepository.autoLockTiming)) {
            lockVault()
        }
    }

    override fun onStart(owner: LifecycleOwner) {
        // Always asked, open vault or not: the policy clears its per-trip state here.
        val idleWindowExpired = autoLockPolicy.onForeground(settingsRepository.autoLockTiming)
        // An open vault on a phone that, while the app was away, lost its secure screen lock.
        // The key that guards this vault is gone or about to be unusable, and nothing now
        // stands between whoever holds the phone and the codes: lock at once, whatever the
        // idle window says. The Lock screen then shows what it shows for that state.
        val screenLockGone = vaultRepository.isOpen() && !hasSecureScreenLock()
        if (idleWindowExpired || screenLockGone) {
            lockVault()
        } else if (!vaultRepository.isOpen()) {
            // Back in the foreground over a closed vault: whatever was read before the app
            // went away is old. (Over an open one there is nothing to read for; and a lock,
            // above, takes its own reading.)
            refreshDeviceState()
        }
    }

    override fun onCleared() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(this)
        uiSession.close()
    }

    fun setPendingDraftFrom(draft: PendingDraft) {
        // A draft carries a seed. Nothing may put one behind the Lock screen: a scan or a
        // typed key that finishes validating just after the vault locked is dropped here.
        if (!vaultRepository.isOpen()) return
        pendingDraft = draft
    }

    fun clearPendingDraft() {
        pendingDraft = null
    }

    fun markAdded(entryId: String) {
        lastAddedEntryId = entryId
        pendingDraft = null
    }

    fun isOnboardingComplete(): Boolean = onboardingComplete

    fun setOnboardingComplete() {
        onboardingComplete = true
        appPrefs.edit().putBoolean(KEY_ONBOARDING_COMPLETE, true).apply()
    }

    /**
     * Runs the wrap/unwrap key flow (one [androidx.biometric.BiometricPrompt] authentication,
     * possibly forced to passcode-only by the S4 two-key FR-LK-4 detector — see
     * [VaultKeyStore.lastUnlockForcedPasscode]), opens the vault with the resulting 32 raw bytes,
     * then immediately overwrites this process's only copy of those bytes — nothing secret
     * outlives this call (I2/I5).
     *
     * The prompt is only ever asked for from an Activity that is in front: see the other
     * [unlockVault], which this is.
     */
    suspend fun unlockVault(activity: FragmentActivity, userRequestedPasscodeOnly: Boolean = false) =
        unlockVault(
            awaitHostResumed = { activity.lifecycle.awaitResumed() },
            obtainKey = { vaultKeyManager.getOrCreateVaultKey(activity, userRequestedPasscodeOnly) },
        )

    /**
     * The unlock, with its two dealings with the Activity as parameters: [awaitHostResumed]
     * (suspend until it is in front) and [obtainKey] (show the prompt, hand back the vault
     * key). The order is the point, and is why this exists as something a test can run without
     * a live `BiometricPrompt`:
     *
     * 1. wait for the last session's save, if one is still in the vault;
     * 2. **then** wait until the Activity is resumed;
     * 3. only then ask for the key — with nothing that suspends in between.
     *
     * Step 1 can take seconds, and the user can leave the app during it. A prompt asked for
     * from an Activity that is no longer in front is silently dropped, and the Lock screen that
     * is waiting for its answer stays disabled ([awaitResumed] has the history). So the wait
     * for "resumed" comes last, after every other wait, and here rather than in the screens:
     * whoever calls this, and whatever it had to wait for first, the prompt is requested in the
     * same run of the main thread in which the Activity was seen to be in front.
     */
    internal suspend fun unlockVault(awaitHostResumed: suspend () -> Unit, obtainKey: suspend () -> ByteArray) {
        try {
            // If the last session still has a save in the vault, it finishes first — before
            // the prompt, so that no key is held while waiting, and off the main thread. A new
            // handle opened beside one that can still write would lose one of the two writes
            // ([VaultRepository.awaitPreviousSessionEnded]). Almost always there is nothing
            // to wait for.
            vaultRepository.awaitPreviousSessionEnded()
            // Returns at once in the ordinary case: an unlock starts with a tap, or with the
            // Lock screen appearing in front. It waits only if the user went away meanwhile —
            // and then the prompt comes up when they are back, as it does when the Lock screen
            // first appears.
            awaitHostResumed()
            val keyBytes = obtainKey()
            try {
                openAfterAuthentication(keyBytes)
            } finally {
                keyBytes.fill(0)
            }
        } catch (e: VaultUnopenableException) {
            // A missing or invalidated key shows in the reading below. A mismatch does not —
            // every piece is there — so what the attempt proved is recorded, against exactly
            // the pieces it was proved on.
            if (e.reason == VaultUnopenable.KEY_MISMATCH) {
                mismatchProof = vaultKeyManager.currentMismatchSubject()
            }
            throw e
        } finally {
            // First-time setup has just put a wrapped key on the device, or not; either way
            // what is there now is what "locked" is derived from.
            if (!vaultRepository.isOpen()) refreshDeviceState()
        }
    }

    /**
     * Opens the vault with a key the user has just authenticated to release. If the core says
     * that key will never open this file ([UnlockFailures.afterOpeningWith]) the failure is
     * rethrown as a [VaultUnopenableException] and recorded as a [MismatchProof] (which is what
     * [vaultUnopenable] then reflects); any other failure is rethrown as it came and stays "try
     * again".
     *
     * `internal` so the classification can be tested with real vault files and no prompt.
     */
    internal fun openAfterAuthentication(vaultKey: ByteArray) {
        try {
            openVault(vaultKey)
        } catch (e: FfiVaultException) {
            val permanent = UnlockFailures.afterOpeningWith(e) ?: throw e
            mismatchProof = vaultKeyManager.currentMismatchSubject()
            refreshDeviceState()
            throw VaultUnopenableException(permanent)
        }
    }

    /**
     * Everything [unlockVault] does once it holds the key. Opening the vault is what unlocks the
     * app — [isLocked] follows from it; nothing else is set here to say so. If this open is the
     * one that passes the Lock screen (as opposed to onboarding's first unlock, where no Lock
     * screen was showing), the UI starts a fresh [UiSession]: the code list, not wherever a
     * previous session or a previous process had been.
     *
     * `internal` so tests can open a scratch vault without a live `BiometricPrompt`.
     */
    internal fun openVault(vaultKey: ByteArray) {
        val passingTheLockScreen = isLocked
        vaultRepository.open(vaultKey)
        mismatchProof = null
        if (passingTheLockScreen) {
            uiSession.close()
            uiSession = UiSession()
        }
    }

    /**
     * FR-LK-2/FR-LK-3/I8: close the vault and wipe the in-memory session key. [isLocked] follows
     * from the vault being closed. Everything else that belonged to the unlocked stretch goes
     * with it:
     * - [pendingDraft] — it carries a seed;
     * - [lastImportOutcome] — its skipped-record and bad-line descriptions are text taken from
     *   the imported file, and have no business sitting in memory behind the Lock screen;
     * - [importChoices] — an import that was waiting for the user's choices: the account names
     *   and notes it asked about, its number, and what its result would have needed. The
     *   choices screen goes with them and does not come back after an unlock;
     * - the [UiSession]'s ViewModels, if this lock ends the session (i.e. the app is now locked,
     *   and the Lock screen is replacing the session's UI). Not when there is no vault on the
     *   phone at all — the first steps of onboarding: the app isn't locked then, those screens
     *   stay up, and their navigation state lives in that store. A fresh session object is
     *   still only created by the unlock that passes the Lock screen ([openVault]).
     *
     * **This is the one place the vault locks.** Auto-lock on background and on return, and
     * an open vault found on a phone whose screen lock has gone ([onStop], [onStart]), the
     * Activity going away for good (`MainActivity.onDestroy`) and erasing an unopenable vault
     * all come through here, and nothing else ends the vault session. What must happen at the
     * moment of locking happens here and nowhere else — first among it the core's own wipe,
     * `VaultHandle.lock()`, through [VaultRepository.lock].
     *
     * Work that was using the vault when this ran finds out the same way wherever it was: its
     * call ends in `FfiVaultException.Locked`, or its result is discarded on arrival
     * ([VaultRepository.inSession]). Either way it shows nothing; the Lock screen is up.
     *
     * What is *not* dropped here, on purpose: a link held from another app
     * ([pendingDeepLinkUri]) waits through a lock so it can be offered once the vault is open
     * (owner's decision). Seed-bearing state the screens hold themselves — a typed setup key, a
     * pasted list, a passphrase, the QR picture, export bytes — lives in their compositions,
     * which the session's end tears down; the QR picture and export bytes are overwritten as
     * that happens, the strings can only be dropped.
     */
    fun lockVault() {
        // Locked for the UI and for every new call at once; and the core overwrites the vault
        // key and every seed it holds — see [VaultRepository.lock] for why that neither blocks
        // this thread on a save in flight nor can be cancelled or skipped.
        vaultRepository.lock()
        vaultKeyManager.wipeSession()
        pendingDraft = null
        lastImportOutcome = null
        // An import that was asking which accounts to keep: the core wiped it with the lock;
        // the questions, the answers so far and what the file's result needed go here.
        importChoices.drop()
        // The session that just ended may have written the vault file for the first time.
        refreshDeviceState()
        if (isLocked) {
            uiSession.close()
        }
    }

    /** How [eraseUnopenableVault] ended. */
    enum class EraseOutcome {
        /** Everything of the vault is gone; the app is at a first run. */
        ERASED,

        /**
         * Refused: a reading taken at that moment did not show a vault that can never be
         * opened. Nothing was removed.
         */
        NOT_CONFIRMED,

        /**
         * A removal failed part-way. What was removed stays removed; what is left is still an
         * unopenable vault, and the erase can be run again.
         */
        INCOMPLETE,
    }

    /**
     * The way out of a vault that can no longer be opened: removes every trace of it from this
     * phone and returns the app to a first run, from where a backup can be imported once the
     * app is set up again. (iOS: `VaultEraser`.)
     *
     * **It takes its own reading of the device, now, and refuses unless that reading is still
     * a permanent verdict** ([EraseGuard]). What the Lock screen showed when it was drawn is
     * not evidence: the Keystore may simply not have answered then, and it may be answering
     * now. No other path in the app deletes a vault, and this one cannot be reached for a vault
     * that an authentication could still open.
     *
     * Removed, in this order: the wrapped vault key; both Keystore keys and the enrolment
     * detector's state; the record of when that vault was last backed up and the "onboarding
     * complete" flag; and last the vault file (with the core's temporary file beside it). Kept:
     * the user's settings (lock timing, appearance, clipboard), and of course anything outside
     * the app — an exported backup file is not touched.
     *
     * The order is what makes an interruption harmless. Once the wrapped key is gone the vault
     * reads as unopenable for that reason alone, whatever the original one was; so every state
     * a crash can leave is either "a vault file with no key" — this erase, offered again — or,
     * after the very last step, a clean first run. The vault file goes last so that no state in
     * between is an empty phone still carrying the old vault's backup date.
     */
    fun eraseUnopenableVault(): EraseOutcome {
        if (vaultRepository.isOpen()) return EraseOutcome.NOT_CONFIRMED
        val facts = refreshDeviceState()
        if (!EraseGuard.mayErase(facts, mismatchProofHolds = mismatchProof != null)) {
            return EraseOutcome.NOT_CONFIRMED
        }

        lockVault()
        if (!vaultKeyManager.deleteWrappedKey()) {
            refreshDeviceState()
            return EraseOutcome.INCOMPLETE
        }
        vaultKeyStore.deleteVaultKey()
        vaultKeyStore.deleteDetectionKey()
        forgetVaultRecords()
        val vaultFileGone = vaultRepository.deleteVaultFile()

        mismatchProof = null
        lastAddedEntryId = null
        val after = refreshDeviceState()
        if (!vaultFileGone || after.assessment != DeviceVaultAssessment.FirstRun) {
            return EraseOutcome.INCOMPLETE
        }
        uiSession.close()
        uiSession = UiSession()
        return EraseOutcome.ERASED
    }

    companion object {
        internal const val APP_PREFS_NAME = "ferrum_app_prefs"
        internal const val KEY_ONBOARDING_COMPLETE = "onboarding_complete"
    }
}
