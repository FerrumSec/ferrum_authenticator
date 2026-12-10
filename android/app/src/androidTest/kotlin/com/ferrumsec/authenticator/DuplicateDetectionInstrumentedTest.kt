package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.SecureRandom
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * FR-AC-6: the Confirm-entry screen (`FerrumApp`'s `CONFIRM_ENTRY` composable, reached from both a
 * QR scan and the `otpauth://` deep-link path) calls `VaultHandle.findDuplicate(draft)` before
 * `addEntry`, so a scanned/typed entry whose secret, issuer, and account already exist triggers a
 * "Keep both or Cancel" prompt instead of silently adding or silently blocking. Driving that
 * dialog through a live Compose tree isn't exercised here (this project has no
 * `compose-ui-test` dependency yet) — this proves the one fact that actually matters for the
 * wiring to be correct: a matching draft is detected via the real `ferrum_ffi` `findDuplicate`
 * call, and a near-miss (same issuer/account, different secret) is not (I3: all of the matching
 * logic itself lives in `core`, never reimplemented here).
 */
@RunWith(AndroidJUnit4::class)
class DuplicateDetectionInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @After
    fun tearDown() {
        VaultPaths.vaultFile(context).delete()
    }

    private fun freshHandle(): VaultHandle {
        val vaultFile = VaultPaths.vaultFile(context)
        vaultFile.delete()
        val vaultKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return VaultHandle(vaultFile.absolutePath, vaultKey)
    }

    private fun draft(secretBase32: String, issuer: String = "GitHub", account: String = "alex-dev") = validateManualEntry(
        otpType = FfiOtpType.TOTP,
        issuer = issuer,
        account = account,
        secretBase32 = secretBase32,
        algorithm = FfiAlgorithm.SHA1,
        digits = 6u,
        periodSecs = 30UL,
        counter = null,
    )

    @Test
    fun matchingSecretIssuerAndAccount_isDetectedAsADuplicate() {
        freshHandle().use { handle ->
            handle.addEntry(draft("JBSWY3DPEHPK3PXP"))

            val duplicate = handle.findDuplicate(draft("JBSWY3DPEHPK3PXP"))

            assertNotNull("a draft matching an existing entry's secret+issuer+account must be found", duplicate)
            assertEquals("GitHub", duplicate?.issuer)
            assertEquals("alex-dev", duplicate?.account)
        }
    }

    @Test
    fun sameIssuerAndAccount_differentSecret_isNotADuplicate() {
        freshHandle().use { handle ->
            handle.addEntry(draft("JBSWY3DPEHPK3PXP"))

            // A near-miss: same issuer/account, a different secret key entirely — must not be
            // flagged, otherwise two genuinely different accounts for the same service could never
            // both be added.
            val notADuplicate = handle.findDuplicate(draft("JBSWY3DPEHPK3PXQ"))

            assertNull("a different secret must never be treated as the same account", notADuplicate)
        }
    }

    @Test
    fun sameSecret_differentAccount_isNotADuplicate() {
        freshHandle().use { handle ->
            handle.addEntry(draft("JBSWY3DPEHPK3PXP", account = "alex-dev"))

            val notADuplicate = handle.findDuplicate(draft("JBSWY3DPEHPK3PXP", account = "ops-admin"))

            assertNull(notADuplicate)
        }
    }

    @Test
    fun noExistingEntries_neverFindsADuplicate() {
        freshHandle().use { handle ->
            assertNull(handle.findDuplicate(draft("JBSWY3DPEHPK3PXP")))
        }
    }

    @Test
    fun findDuplicate_resultNeverCarriesASecretField() {
        // I2: FfiEntry (findDuplicate's return type) has no `secret` property at all — this is a
        // compile-time guarantee, not a runtime check, but asserting it here keeps the intent
        // documented alongside the rest of this file's duplicate-detection proof.
        freshHandle().use { handle ->
            val saved = handle.addEntry(draft("JBSWY3DPEHPK3PXP"))
            val duplicate = handle.findDuplicate(draft("JBSWY3DPEHPK3PXP"))
            assertNotNull(duplicate)
            assertEquals(saved.id, duplicate?.id)
            // No `duplicate?.secret` access exists to even attempt — enforced by FfiEntry's own
            // generated shape, not by this test.
        }
    }
}
