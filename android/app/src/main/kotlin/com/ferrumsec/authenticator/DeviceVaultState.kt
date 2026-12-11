package com.ferrumsec.authenticator

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File

/**
 * What this phone holds of a vault, as three readings that each have **three** answers — and
 * the verdict that follows from them. (The iOS shell's `DeviceVaultState.swift` is the same
 * shape.)
 *
 * The third answer is the point. "The key is not there" is what allows a vault to be erased, so
 * it has to be something the platform *said*, not something inferred from a call that did not
 * answer. `KeyStore.containsAlias` returns `false` for a missing key and equally for a Keystore
 * that failed to respond; `SharedPreferences` loads an unreadable or unparseable file as an
 * empty one; `File.exists` is `false` for a file that is there but cannot be reached. Read
 * through those, a transient fault looked exactly like a lost key, and the app offered to erase
 * a vault that was perfectly intact.
 *
 * So: [Presence.ABSENT] and [KeystoreKeyState.ABSENT] mean positive evidence of absence.
 * Anything short of that is `UNKNOWN`, and an unknown reading never produces
 * [DeviceVaultAssessment.Unopenable] — it produces [DeviceVaultAssessment.Undetermined], which
 * the app treats as "try again".
 */
enum class Presence { PRESENT, ABSENT, UNKNOWN }

/** What the Android Keystore says about the vault's wrapping key, right now. */
enum class KeystoreKeyState {
    /** The key is there and a cipher can be prepared with it. */
    USABLE,

    /** The platform reported that there is no such key. */
    ABSENT,

    /** The platform reported the key permanently invalidated. */
    INVALIDATED,

    /** The Keystore did not give an answer that can be relied on. */
    UNKNOWN,
}

/** The verdict on [DeviceVaultFacts]. */
sealed class DeviceVaultAssessment {
    /**
     * Nothing of a vault is on this phone: positively no vault file, and no wrapped key — or,
     * in place of one, only a file that does not hold a key (the debris of a first setup that
     * was interrupted as it wrote). Setup may run, and replaces that file.
     */
    object FirstRun : DeviceVaultAssessment()

    /** A vault, or the key for one, with nothing visibly wrong. Not a promise an unlock works. */
    object Openable : DeviceVaultAssessment()

    /** There is a vault here that nothing on this phone can open. */
    data class Unopenable(val reason: VaultUnopenable) : DeviceVaultAssessment()

    /** At least one reading that the verdict depends on could not be taken. */
    object Undetermined : DeviceVaultAssessment()
}

/**
 * One reading of the device. [keystoreKey] is `null` when the Keystore was not consulted:
 * without a wrapped key there is nothing for the Keystore key to unwrap, so it has no say.
 *
 * [wrappedKeyFileHoldsNoKey] refines an unknown [wrappedKey]: the wrapped key's file is
 * positively there, and what the platform read from it is not a wrapped key (nothing at all, or
 * something of the wrong shape). It matters in exactly one place — see [assessment].
 */
data class DeviceVaultFacts(
    val vaultFile: Presence,
    val wrappedKey: Presence,
    val keystoreKey: KeystoreKeyState?,
    val wrappedKeyFileHoldsNoKey: Boolean = false,
) {
    val assessment: DeviceVaultAssessment
        get() = when {
            vaultFile == Presence.UNKNOWN -> DeviceVaultAssessment.Undetermined

            wrappedKey == Presence.UNKNOWN ->
                // A wrapped-key file that holds no key, on a phone with **positively no vault
                // file**: there is nothing it could open, so nothing depends on it. This is what
                // a first setup leaves if the process dies while writing it, and treating it as
                // unknown made setup refuse for ever. It is a first run; setup replaces the
                // file. With a vault file present — or its presence unknown, handled above —
                // the same debris stays "could not check": there, the wrapped key is the only
                // way into a vault, and nothing concludes anything about it.
                if (vaultFile == Presence.ABSENT && wrappedKeyFileHoldsNoKey) {
                    DeviceVaultAssessment.FirstRun
                } else {
                    DeviceVaultAssessment.Undetermined
                }

            wrappedKey == Presence.ABSENT ->
                // A vault file with no wrapped key: the vault key is gone, whatever the
                // Keystore holds. Neither: a first run.
                if (vaultFile == Presence.PRESENT) {
                    DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_MISSING)
                } else {
                    DeviceVaultAssessment.FirstRun
                }

            // A wrapped key is here: everything now turns on the Keystore key that wrapped it.
            else -> when (keystoreKey) {
                KeystoreKeyState.USABLE -> DeviceVaultAssessment.Openable
                KeystoreKeyState.ABSENT -> DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_MISSING)
                KeystoreKeyState.INVALIDATED -> DeviceVaultAssessment.Unopenable(VaultUnopenable.KEY_INVALIDATED)
                KeystoreKeyState.UNKNOWN, null -> DeviceVaultAssessment.Undetermined
            }
        }
}

/** Whether a file is there, from `lstat` — which says *why* when it fails. */
object FilePresence {
    /**
     * [Presence.ABSENT] only for `ENOENT` (no such file) and `ENOTDIR` (a directory on the way
     * to it is not one): the file system saying the path leads to nothing. Any other failure —
     * no permission to look, an I/O error — is [Presence.UNKNOWN].
     */
    fun of(file: File): Presence = of { Os.lstat(file.path) }

    /** The same rule over any `lstat`-like call; the seam the tests use. */
    internal fun of(stat: () -> Any?): Presence =
        try {
            stat()
            Presence.PRESENT
        } catch (e: ErrnoException) {
            if (e.errno == OsConstants.ENOENT || e.errno == OsConstants.ENOTDIR) Presence.ABSENT else Presence.UNKNOWN
        } catch (e: Exception) {
            Presence.UNKNOWN
        }
}

/**
 * What an unlock proved, kept so the proof cannot outlive what it was about.
 *
 * [VaultUnopenable.KEY_MISMATCH] is the one verdict that cannot be read off the device: the
 * wrapped key, the Keystore key and the vault file are all there, and only an authenticated
 * attempt showed that they do not belong together. This records exactly which wrapped key and
 * which vault file that attempt was made against. If either is different by the time the proof
 * is relied on — the erase, or the next look at the Lock screen — the proof is void.
 */
data class MismatchProof(
    val wrappedKeyCiphertext: String,
    val vaultFileLength: Long,
    val vaultFileModifiedMillis: Long,
)

/**
 * The one question the erase asks: is it justified, given a reading of the device taken **now**?
 * (iOS: `VaultEraser.mayErase`.)
 *
 * A verdict the app remembers is never enough on its own. What was true when a screen was drawn
 * may not be true when its button is pressed: the Keystore may simply not have answered then.
 */
object EraseGuard {
    /**
     * @param facts a fresh reading.
     * @param mismatchProofHolds whether an authenticated attempt proved a mismatch against
     *   exactly the wrapped key and vault file that [facts] was read from.
     */
    fun mayErase(facts: DeviceVaultFacts, mismatchProofHolds: Boolean): Boolean =
        when (facts.assessment) {
            // The device itself shows a vault that cannot be opened.
            is DeviceVaultAssessment.Unopenable -> true
            // Every piece is there. Only the proof of a mismatch can justify erasing, and only
            // while it is about these pieces.
            DeviceVaultAssessment.Openable -> mismatchProofHolds
            // Nothing to erase; or no way to know. Never.
            DeviceVaultAssessment.FirstRun, DeviceVaultAssessment.Undetermined -> false
        }
}
