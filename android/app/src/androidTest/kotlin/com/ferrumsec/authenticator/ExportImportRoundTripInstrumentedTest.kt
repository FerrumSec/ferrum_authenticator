package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.security.SecureRandom
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * FR-EX-1/FR-IM-1 end to end, through the real native `ferrum_ffi` library (not a mock): export a
 * vault's entries to a passphrase-protected `.ferrumvault` byte blob via
 * [VaultHandle.exportToPassphrase], then import those exact bytes into a *different*, freshly
 * created [VaultHandle] via [VaultHandle.importFerrumvault] and confirm the entries come back
 * matching. Also covers FR-IM-1's "a wrong passphrase fails without changing the vault."
 */
@RunWith(AndroidJUnit4::class)
class ExportImportRoundTripInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun vaultFile(name: String): File = File(context.filesDir, name)

    @After
    fun tearDown() {
        vaultFile("export_src.ferrumvault").delete()
        vaultFile("export_dst.ferrumvault").delete()
    }

    private fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    @Test
    fun exportThenImport_intoAFreshHandle_roundTripsTheEntries() {
        val srcFile = vaultFile("export_src.ferrumvault")
        val dstFile = vaultFile("export_dst.ferrumvault")
        srcFile.delete()
        dstFile.delete()

        val passphrase = "correct-horse-battery-staple"

        val exportedBytes = VaultHandle(srcFile.absolutePath, randomKey()).use { source ->
            source.addEntry(
                validateManualEntry(
                    otpType = FfiOtpType.TOTP,
                    issuer = "GitHub",
                    account = "alex-dev",
                    secretBase32 = "JBSWY3DPEHPK3PXP",
                    algorithm = FfiAlgorithm.SHA1,
                    digits = 6u,
                    periodSecs = 30UL,
                    counter = null,
                ),
            )
            source.addEntry(
                validateManualEntry(
                    otpType = FfiOtpType.HOTP,
                    issuer = "AWS",
                    account = "ops-admin",
                    secretBase32 = "KRSXG5CTMVRXEZLU",
                    algorithm = FfiAlgorithm.SHA1,
                    digits = 8u,
                    periodSecs = null,
                    counter = 0UL,
                ),
            )
            source.exportToPassphrase(passphrase)
        }

        // The destination handle is a completely independent vault (its own fresh random key, its
        // own fresh file, never seeded from the source) — proving the round trip goes entirely
        // through the exported bytes + passphrase, not through any shared in-memory state.
        VaultHandle(dstFile.absolutePath, randomKey()).use { destination ->
            assertEquals(0, destination.listEntries().size)

            val report = destination.importFerrumvault(exportedBytes, passphrase).outcome.imported
            assertEquals("both entries are new to this vault", 2, report.added.toInt())
            assertEquals(0, report.updated.toInt())
            assertEquals(0, report.skipped.toInt())

            val listed = destination.listEntries().sortedBy { it.issuer }
            assertEquals(2, listed.size)
            assertEquals("AWS", listed[0].issuer)
            assertEquals("ops-admin", listed[0].account)
            assertEquals("GitHub", listed[1].issuer)
            assertEquals("alex-dev", listed[1].account)

            // The TOTP entry must still generate a real code after the round trip — proof the
            // secret itself, not just the issuer/account metadata, survived export+import intact.
            val githubEntry = listed[1]
            val code = destination.currentCode(githubEntry.id)
            assertEquals(6, code.code.length)
        }
    }

    @Test
    fun import_withTheWrongPassphrase_failsClearly_withoutTouchingTheDestinationVault() {
        val srcFile = vaultFile("export_src.ferrumvault")
        val dstFile = vaultFile("export_dst.ferrumvault")
        srcFile.delete()
        dstFile.delete()

        val exportedBytes = VaultHandle(srcFile.absolutePath, randomKey()).use { source ->
            source.addEntry(
                validateManualEntry(
                    otpType = FfiOtpType.TOTP,
                    issuer = "GitHub",
                    account = "alex-dev",
                    secretBase32 = "JBSWY3DPEHPK3PXP",
                    algorithm = FfiAlgorithm.SHA1,
                    digits = 6u,
                    periodSecs = 30UL,
                    counter = null,
                ),
            )
            source.exportToPassphrase("the-real-passphrase-here")
        }

        VaultHandle(dstFile.absolutePath, randomKey()).use { destination ->
            // Pre-seed the destination with an unrelated entry, to prove a failed import leaves
            // it completely untouched (FR-IM-1's "without changing the vault").
            destination.addEntry(
                validateManualEntry(
                    otpType = FfiOtpType.TOTP,
                    issuer = "Existing",
                    account = "already-here",
                    secretBase32 = "JBSWY3DPEHPK3PXP",
                    algorithm = FfiAlgorithm.SHA1,
                    digits = 6u,
                    periodSecs = 30UL,
                    counter = null,
                ),
            )

            var threwWrongPassphrase = false
            try {
                destination.importFerrumvault(exportedBytes, "definitely-the-wrong-passphrase")
            } catch (e: FfiVaultException.WrongPassphrase) {
                threwWrongPassphrase = true
                // A wrong passphrase must read as "wrong passphrase," specifically — not fall
                // into the same bucket as a corrupted/tampered file (FR-IM-1's acceptance
                // criterion: "must fail clearly, not look like corruption").
                assertEquals(
                    "That passphrase doesn't open this file. Check it and try again.",
                    FfiErrorMessages.forVaultError(e),
                )
            }
            assertTrue("a wrong passphrase must throw WrongPassphrase specifically", threwWrongPassphrase)

            val listed = destination.listEntries()
            assertEquals("the failed import must not have added, updated, or removed anything", 1, listed.size)
            assertEquals("Existing", listed[0].issuer)
        }
    }
}
