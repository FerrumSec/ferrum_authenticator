package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.parseOtpauth
import uniffi.ferrum_ffi.validateManualEntry

/**
 * [EntryDetailActions] against the real `ferrum_ffi` native library (not a mock), closing this
 * sprint's `EntryDetailCoreGap` for FR-OR-3 through FR-OR-5: edit, favourite, delete, and show-QR
 * each actually persist through `VaultHandle`, and Delete/Show-QR's re-authentication gate
 * actually blocks the real call when it fails, not just the UI's warning dialog around it.
 */
@RunWith(AndroidJUnit4::class)
class EntryDetailActionsInstrumentedTest {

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

    private fun addGithubEntry(handle: VaultHandle) = handle.addEntry(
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

    // ---- FR-OR-3: edit --------------------------------------------------------------------

    @Test
    fun updateEntry_thenReListing_showsNewValues_codeAndSecretUnchanged() {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)
            val codeBefore = handle.currentCode(saved.id).code

            val updated = EntryDetailActions.updateEntry(handle, saved.id, "GitHub Inc", "alex@work", "work account")
            assertEquals("GitHub Inc", updated.issuer)
            assertEquals("alex@work", updated.account)
            assertEquals("work account", updated.note)
            assertTrue("updateEntry must bump updatedAt", updated.updatedAt >= saved.updatedAt)

            val relisted = handle.listEntries().first { it.id == saved.id }
            assertEquals("GitHub Inc", relisted.issuer)
            assertEquals("alex@work", relisted.account)
            assertEquals("work account", relisted.note)

            // The generated code must be exactly the same after the edit — the secret was never
            // touched (FR-OR-3's own acceptance test: "leaves its code unchanged").
            assertEquals(codeBefore, handle.currentCode(saved.id).code)
        }
    }

    @Test
    fun updateEntry_blankIssuerAndNote_areNormalizedToNull() {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)
            val updated = EntryDetailActions.updateEntry(handle, saved.id, "   ", "alex-dev", "")
            assertNull(updated.issuer)
            assertNull(updated.note)
        }
    }

    @Test(expected = FfiVaultException.EntryNotFound::class)
    fun updateEntry_unknownId_throwsEntryNotFound() {
        freshHandle().use { handle ->
            EntryDetailActions.updateEntry(handle, "not-a-real-id", "Issuer", "account", null)
        }
    }

    // ---- FR-OR-2: favourite ----------------------------------------------------------------

    @Test
    fun setFavorite_persists_andSurvivesAFreshListEntriesCall() {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)
            assertFalse(saved.favorite)

            val updated = EntryDetailActions.setFavorite(handle, saved.id, true)
            assertTrue(updated.favorite)

            val relisted = handle.listEntries().first { it.id == saved.id }
            assertTrue("favorite must persist across a fresh listEntries() call", relisted.favorite)

            val unfavorited = EntryDetailActions.setFavorite(handle, saved.id, false)
            assertFalse(unfavorited.favorite)
            assertFalse(handle.listEntries().first { it.id == saved.id }.favorite)
        }
    }

    // ---- FR-OR-4/FR-LK-5: delete -------------------------------------------------------------

    @Test
    fun deleteEntry_withSuccessfulReauth_removesIt_fromASubsequentListEntriesCall() = runBlocking {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)
            assertEquals(1, handle.listEntries().size)

            val deleted = EntryDetailActions.deleteEntry(handle, saved.id) { true }

            assertTrue("deleteEntry must report success when re-auth succeeded", deleted)
            assertTrue(
                "the deleted entry must be gone from a subsequent listEntries() call",
                handle.listEntries().none { it.id == saved.id },
            )
        }
    }

    @Test
    fun deleteEntry_withFailedReauth_neverCallsTheRealDelete() = runBlocking {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)

            val deleted = EntryDetailActions.deleteEntry(handle, saved.id) { false }

            assertFalse("a cancelled/failed re-auth must not report a deletion", deleted)
            assertEquals(
                "the entry must still be present — re-auth failing must block the real deleteEntry call",
                1,
                handle.listEntries().size,
            )
        }
    }

    @Test
    fun deleteEntry_calledTwice_throwsEntryNotFoundTheSecondTime() = runBlocking {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)
            assertTrue(EntryDetailActions.deleteEntry(handle, saved.id) { true })

            try {
                EntryDetailActions.deleteEntry(handle, saved.id) { true }
                org.junit.Assert.fail("deleting an already-tombstoned entry must throw EntryNotFound")
            } catch (e: FfiVaultException.EntryNotFound) {
                // expected
            }
        }
    }

    // ---- FR-OR-5/FR-LK-5/I2: show QR ---------------------------------------------------------

    @Test
    fun showQr_withSuccessfulReauth_returnsAUriThatRoundTripsThroughTheRealParser() = runBlocking {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)

            val uri = EntryDetailActions.showQr(handle, saved.id) { true }

            assertTrue("showQr must return a uri once re-auth succeeds", uri != null)
            val reparsed = parseOtpauth(uri!!)
            assertEquals("GitHub", reparsed.issuer)
            assertEquals("alex-dev", reparsed.account)
            assertEquals(FfiAlgorithm.SHA1, reparsed.algorithm)
            assertEquals(6u, reparsed.digits)
        }
    }

    @Test
    fun showQr_withFailedReauth_returnsNull_neverCallsEntryOtpauthUri() = runBlocking {
        freshHandle().use { handle ->
            val saved = addGithubEntry(handle)

            val uri = EntryDetailActions.showQr(handle, saved.id) { false }

            assertNull("a cancelled/failed re-auth must yield no uri at all", uri)
        }
    }
}
