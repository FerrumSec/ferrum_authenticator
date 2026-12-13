package com.ferrumsec.authenticator

/**
 * Keeps the Google Authenticator import screen (FR-IM-2) to "each distinct QR code is imported
 * once", however long the camera stays pointed at it.
 *
 * The camera decodes the same still-framed code many times a second. Each decode used to be a
 * candidate import, throttled only by a 1.5-second cooldown — so a code held in view was imported
 * again every 1.5 s, and the screen's "scanned"/"skipped" totals and "n of m" progress counted
 * every repeat. This ledger makes three decisions instead:
 *
 * - while one import is running, every other decode is ignored (never queued);
 * - a code that has been imported is never imported again on this screen;
 * - a code whose import *failed* may be tried again, but not before [retryCooldownMillis] has
 *   passed, so a QR that isn't a Google export doesn't hammer the importer on every frame.
 *
 * It does this without keeping the decoded strings: a migration QR's text carries every account's
 * seed, and a set of them held for the life of the screen would be exactly the kind of lingering
 * copy I2 is about. What is kept per imported code is a [Fingerprint] — its length and a 64-bit
 * FNV-1a hash, a plain non-cryptographic checksum used only to tell two scans apart. It cannot be
 * turned back into the text, and two different export codes sharing one is not a realistic event.
 *
 * Main-thread only, like the screen that owns it.
 */
class ScannedCodeLedger(private val retryCooldownMillis: Long = 1_500L) {

    private data class Fingerprint(val length: Int, val hash: Long)

    private val imported = HashSet<Fingerprint>()
    private val declined = HashSet<Fingerprint>()
    private var inFlight: Fingerprint? = null
    private var retryNotBeforeMillis = Long.MIN_VALUE

    /** How many distinct codes have been imported. */
    val importedCount: Int get() = imported.size

    /**
     * Whether [decoded] should be imported now. `true` claims the single in-flight slot: the
     * caller must run the import and then call exactly one of [finishImported] / [finishFailed].
     */
    fun tryBegin(decoded: String, nowMillis: Long): Boolean {
        if (inFlight != null) return false
        if (nowMillis < retryNotBeforeMillis) return false
        val fingerprint = fingerprintOf(decoded)
        if (fingerprint in imported || fingerprint in declined) return false
        inFlight = fingerprint
        return true
    }

    /** The in-flight import succeeded: that code is done for good. */
    fun finishImported() {
        inFlight?.let { imported.add(it) }
        inFlight = null
    }

    /**
     * The in-flight code asked which accounts to keep and the user backed out: nothing was
     * imported, and it is not offered again on this screen. It does not count as imported. (A
     * code that merely failed may be tried again; one the user has said no to, with the camera
     * still on it, would otherwise put the same questions back in front of them every second
     * and a half.)
     */
    fun finishDeclined() {
        inFlight?.let { declined.add(it) }
        inFlight = null
    }

    /** The in-flight import failed: forget it, but hold off any new attempt for the cooldown. */
    fun finishFailed(nowMillis: Long) {
        inFlight = null
        retryNotBeforeMillis = nowMillis + retryCooldownMillis
    }

    private fun fingerprintOf(text: String): Fingerprint {
        var hash = FNV_OFFSET_BASIS
        for (char in text) {
            hash = (hash xor char.code.toLong()) * FNV_PRIME
        }
        return Fingerprint(text.length, hash)
    }

    private companion object {
        // 64-bit FNV-1a's standard constants (0xcbf29ce484222325 and 0x100000001b3).
        const val FNV_OFFSET_BASIS = -0x340d631b7bdddcdbL
        const val FNV_PRIME = 0x100000001b3L
    }
}
