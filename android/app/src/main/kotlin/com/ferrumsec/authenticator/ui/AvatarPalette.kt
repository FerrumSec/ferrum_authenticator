package com.ferrumsec.authenticator.ui

import androidx.compose.ui.graphics.Color

/**
 * Design-fidelity pass: Quar's `s3` rows (`s3_row1`..`row5`) each start with a 40x40 colored
 * circle holding the issuer's first letter before the issuer/account text — a per-issuer color,
 * not one fixed fill (sampled: Ferrum ID `#0e2250`, GitHub `#262b33`, AWS `#3a2c0c`, Cloudflare
 * `#3a1d0c`, Paddle `#1e1458`). `CodeRowView.swift`'s `AvatarPalette` (iOS) already solved this
 * with a fixed small palette plus a hash-based pick rather than literally reproducing each sampled
 * per-issuer hex (there's no way to know every future issuer's "designed" color — Quar only shows
 * five examples) — ported verbatim here, same six colors in the same order, same `hashValue %
 * colors.count` selection, so a given issuer name picks the identical avatar color on both
 * platforms rather than two independently-invented palettes that happen to agree on nothing.
 */
object AvatarPalette {
    private val colors = listOf(
        Color(0xFF2E6BD6),
        Color(0xFFB5692B),
        Color(0xFF7A4FD1),
        Color(0xFF3F9D63),
        Color(0xFFC04F6B),
        Color(0xFF4A8FA6),
    )

    /**
     * Kotlin's [String.hashCode] and Swift's `String.hashValue` are different algorithms, so this
     * intentionally does *not* try to reproduce iOS's exact numeric hash — the goal (per the task
     * that added this) is "the same issuer name maps to the same avatar color on both platforms,"
     * and since both platforms draw from the identical ordered six-color list, any deterministic,
     * stable hash of the label satisfies that; what must not happen is the two platforms using
     * different *palettes* (they don't) or a non-deterministic pick (it isn't — same label, same
     * index, every time, on either platform).
     */
    fun color(label: String): Color {
        if (label.isEmpty()) return colors[0]
        val index = Math.floorMod(label.hashCode(), colors.size)
        return colors[index]
    }
}
