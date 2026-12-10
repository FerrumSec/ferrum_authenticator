package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.ferrumVersion

/**
 * Instrumented test (runs on a real device/emulator, not the host JVM) proving the UniFFI call
 * actually crosses into the compiled `libferrum_ffi.so` JNI library — a build succeeding only
 * proves Kotlin compiles against the binding's type signature, not that the native call works.
 *
 * `ferrumVersion()` returns `core/ffi`'s `CARGO_PKG_VERSION` (currently "0.1.0" per
 * `core/Cargo.toml`'s `[workspace.package]`), so this asserts a non-empty, semver-shaped string
 * rather than hardcoding the exact value — the point is proving the JNI round trip, not pinning
 * the core's version number from the shell.
 */
@RunWith(AndroidJUnit4::class)
class FerrumVersionInstrumentedTest {

    private val semverPattern = Regex("""^\d+\.\d+\.\d+$""")

    @Test
    fun ferrumVersion_returnsNonEmptySemverString() {
        val version = ferrumVersion()

        assertFalse("ferrumVersion() returned an empty string", version.isEmpty())
        assertTrue(
            "ferrumVersion() returned \"$version\", expected a semver string like \"0.1.0\"",
            semverPattern.matches(version),
        )
    }
}
