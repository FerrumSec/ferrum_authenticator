package com.ferrum.authenticator

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import uniffi.ferrum_ffi.ferrumVersion

/**
 * S0 scaffold activity.
 *
 * This is not one of the PRD's nine real screens (those start in S3+ and must be built from the
 * Quar Animator design source, per the `quar-design-source` skill) — it exists only to prove the
 * UniFFI call from Kotlin into the compiled `ferrum_ffi` native library works end-to-end on a real
 * device/emulator.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            FerrumVersionScreen()
        }
    }
}

@Composable
fun FerrumVersionScreen() {
    // ferrumVersion() is the one trivial UniFFI call this sprint proves end-to-end; it is a
    // synchronous, side-effect-free call straight through to the Rust core (no crypto, no
    // parsing happens here in the shell — see I3).
    val version = ferrumVersion()
    MaterialTheme {
        Surface(modifier = Modifier.fillMaxSize()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(text = "Ferrum core v$version")
            }
        }
    }
}
