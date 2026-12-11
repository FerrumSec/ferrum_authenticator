package com.ferrumsec.authenticator

/**
 * An export between "generated" and "written": the bytes an export screen holds while the user
 * is in the save picker. For the plain-text export they are every seed in the vault, in the
 * clear, so they are never simply dropped for the garbage collector to find — every way out of
 * the round trip either hands them over once ([take], whose caller wipes them after writing) or
 * overwrites them here ([wipe]):
 *
 * - the picker never opened (the launch was refused or failed);
 * - the picker's result arrived after the vault had locked and was dropped;
 * - a new export replaces one that was still waiting ([hold] wipes the old one first).
 *
 * Not Compose state on purpose — nothing is drawn from it — and main-thread only, like the
 * screens that own one.
 */
class PendingExportBytes {
    private var bytes: ByteArray? = null

    val isHolding: Boolean get() = bytes != null

    fun hold(exported: ByteArray) {
        wipe()
        bytes = exported
    }

    /** Hands the bytes over and forgets them. The caller owns them now, and wipes them when done. */
    fun take(): ByteArray? {
        val taken = bytes
        bytes = null
        return taken
    }

    /** Overwrites the held bytes with zeros and forgets them. Safe to call with nothing held. */
    fun wipe() {
        bytes?.fill(0)
        bytes = null
    }
}
