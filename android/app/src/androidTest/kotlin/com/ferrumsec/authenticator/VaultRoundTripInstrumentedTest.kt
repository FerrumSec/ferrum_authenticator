package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.SecureRandom
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * Proves `VaultRepository`/`VaultHandle` round-trip through this app's actual app-private vault
 * path (`context.filesDir`, task requirement #5) — add an entry, list it back, generate its code —
 * against the real native `ferrum_ffi` library, not a mock.
 */
@RunWith(AndroidJUnit4::class)
class VaultRoundTripInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @After
    fun tearDown() {
        VaultPaths.vaultFile(context).delete()
    }

    @Test
    fun addEntry_thenListEntries_viaTheRealAppPrivatePath_roundTrips() {
        val vaultFile = VaultPaths.vaultFile(context)
        vaultFile.delete()
        assertTrue("test must start with no vault file at the app-private path", !vaultFile.exists())

        val vaultKey = ByteArray(32).also { SecureRandom().nextBytes(it) }

        val draft = validateManualEntry(
            otpType = FfiOtpType.TOTP,
            issuer = "GitHub",
            account = "alex-dev",
            secretBase32 = "JBSWY3DPEHPK3PXP",
            algorithm = FfiAlgorithm.SHA1,
            digits = 6u,
            periodSecs = 30UL,
            counter = null,
        )

        VaultHandle(vaultFile.absolutePath, vaultKey).use { handle ->
            val saved = handle.addEntry(draft)
            assertEquals("GitHub", saved.issuer)
            assertEquals("alex-dev", saved.account)

            val listed = handle.listEntries()
            assertEquals(1, listed.size)
            assertEquals(saved.id, listed[0].id)

            val code = handle.currentCode(saved.id)
            assertEquals(6, code.code.length)
        }

        assertTrue("addEntry must actually write the vault file to disk", vaultFile.exists())

        // Reopening with the same key, at the same path, must see the same entry — the actual
        // "app-private path" round trip, not just an in-memory one.
        VaultHandle(vaultFile.absolutePath, vaultKey).use { reopened ->
            val listed = reopened.listEntries()
            assertEquals(1, listed.size)
            assertEquals("GitHub", listed[0].issuer)
            assertEquals("alex-dev", listed[0].account)
        }
    }

    @Test
    fun opening_aPathWithNoFileYet_startsEmpty_writesNothingUntilAddEntry() {
        val vaultFile = VaultPaths.vaultFile(context)
        vaultFile.delete()
        val vaultKey = ByteArray(32).also { SecureRandom().nextBytes(it) }

        VaultHandle(vaultFile.absolutePath, vaultKey).use { handle ->
            assertEquals(0, handle.listEntries().size)
            assertTrue(
                "opening a fresh path must not write a file until the first addEntry",
                !vaultFile.exists(),
            )
        }
    }
}
