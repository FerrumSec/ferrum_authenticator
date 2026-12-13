package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * FR-LK-5 for export: every export authenticates, and nothing is sealed, generated or read from
 * the vault unless that authentication succeeds ([ExportActions]).
 *
 * The export screens used to authenticate once, on entry, and then let the export button be
 * used repeatedly. These tests pin the per-export rule at the same seam
 * `EntryDetailActionsInstrumentedTest` uses for delete and show-QR: the real functions, a real
 * vault handle over a scratch file, and an injected authenticator standing in for the
 * `BiometricPrompt` a test cannot answer.
 */
@RunWith(AndroidJUnit4::class)
class ExportActionsInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val vaultFile = File(context.cacheDir, "export-actions-test.ferrumvault")
    private val importFile = File(context.cacheDir, "export-actions-test-import.ferrumvault")
    private val passphrase = "correct horse battery staple"

    @After
    fun tearDown() {
        vaultFile.delete()
        importFile.delete()
    }

    private fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    private fun vaultWithOneAccount(): VaultHandle {
        vaultFile.delete()
        return VaultHandle(vaultFile.absolutePath, randomKey()).also { handle ->
            handle.addEntry(
                validateManualEntry(
                    otpType = FfiOtpType.TOTP,
                    issuer = "Example",
                    account = "alice@example.com",
                    secretBase32 = "JBSWY3DPEHPK3PXP",
                    algorithm = FfiAlgorithm.SHA1,
                    digits = 6u,
                    periodSecs = 30UL,
                    counter = null,
                ),
            )
        }
    }

    /** A handle that throws the moment anything calls it — to prove something did, or did not. */
    private fun closedHandle(): VaultHandle = vaultWithOneAccount().also { it.close() }

    @Test
    fun anEncryptedExport_isSealedOnlyAfterAuthentication_andImportsBack() = runBlocking {
        vaultWithOneAccount().use { handle ->
            var prompts = 0

            val bytes = ExportActions.sealEncrypted(handle, passphrase) { prompts += 1; true }

            assertEquals(1, prompts)
            assertNotNull(bytes)
            importFile.delete()
            VaultHandle(importFile.absolutePath, randomKey()).use { other ->
                assertEquals(1u, other.importFerrumvault(bytes!!, passphrase).outcome.imported.added)
            }
        }
    }

    @Test
    fun everyExport_asksAgain() = runBlocking {
        // The old behaviour: one authentication when the screen opened, then any number of taps.
        vaultWithOneAccount().use { handle ->
            var prompts = 0
            val authenticate: suspend () -> Boolean = { prompts += 1; true }

            ExportActions.sealEncrypted(handle, passphrase, authenticate)
            ExportActions.sealEncrypted(handle, passphrase, authenticate)
            ExportActions.plainOtpauthList(handle, authenticate)
            ExportActions.plainCxf(handle, authenticate)

            assertEquals("four exports, four authentications", 4, prompts)
        }
    }

    @Test
    fun aRefusedAuthentication_exportsNothing_andNeverTouchesTheVault() = runBlocking {
        // The handle is closed, so any call into it throws: returning null without throwing
        // proves the vault was not asked for anything.
        val handle = closedHandle()

        assertNull(ExportActions.sealEncrypted(handle, passphrase) { false })
        assertNull(ExportActions.plainOtpauthList(handle) { false })
        assertNull(ExportActions.plainCxf(handle) { false })
    }

    @Test
    fun aSuccessfulAuthentication_isWhatLetsTheVaultBeRead() {
        // The contrast for the test above: with the same closed handle, an authentication that
        // succeeds does reach the vault — and so throws.
        val handle = closedHandle()

        assertThrows(IllegalStateException::class.java) {
            runBlocking { ExportActions.sealEncrypted(handle, passphrase) { true } }
        }
        assertThrows(IllegalStateException::class.java) {
            runBlocking { ExportActions.plainOtpauthList(handle) { true } }
        }
        assertThrows(IllegalStateException::class.java) {
            runBlocking { ExportActions.plainCxf(handle) { true } }
        }
    }

    @Test
    fun thePlainTextExports_carryTheAccount_onlyWhenAuthenticated() = runBlocking {
        vaultWithOneAccount().use { handle ->
            val list = ExportActions.plainOtpauthList(handle) { true }
            val cxf = ExportActions.plainCxf(handle) { true }

            assertTrue(String(list!!, Charsets.UTF_8).startsWith("otpauth://totp/"))
            assertTrue(cxf!!.isNotEmpty())
            assertNull(ExportActions.plainOtpauthList(handle) { false })
        }
    }

    @Test
    fun theMessageForARefusedExport_isFixedText() {
        assertEquals("Your identity wasn't confirmed, so nothing was exported.", ExportActions.NOT_CONFIRMED_MESSAGE)
    }
}
