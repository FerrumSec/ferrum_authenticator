package com.ferrumsec.authenticator

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiExportBlockReason
import uniffi.ferrum_ffi.FfiVaultException

/**
 * An export refused because of an account names the account — against the **real core**, with
 * the vault from before the length limits that round 1's tests use
 * (`androidTest/assets/over_limit_vault.ferrumvault`: one account whose issuer, name and note
 * are each one character over, and one ordinary account).
 *
 * The Export screen does not recognise the refusal by its text. It asks the core, after any
 * refused export, which accounts are in the way ([ExportBlockers.explain]); these tests hold
 * the whole path to what the user reads.
 */
@RunWith(AndroidJUnit4::class)
class ExportBlockersInstrumentedTest {

    private val overLimitId = "0f0e0d0c-0b0a-4908-8706-050403020100"
    private val storedIssuer = "é" + "i".repeat(255)
    private val passphrase = "correct horse battery staple"

    private val vaultFile =
        File(ApplicationProvider.getApplicationContext<android.content.Context>().cacheDir, "scratch-export-blockers.ferrumvault")
    private val repository = VaultRepository(vaultFile)

    @Before
    fun openTheVaultFromBeforeTheLimits() {
        val fixture = InstrumentationRegistry.getInstrumentation().context.assets
            .open("over_limit_vault.ferrumvault").use { it.readBytes() }
        vaultFile.writeBytes(fixture)
        repository.open(ByteArray(32) { it.toByte() })
    }

    @After
    fun removeIt() {
        repository.lock()
        vaultFile.delete()
        File(vaultFile.path + ".tmp").delete()
    }

    @Test
    fun theRefusedExport_isExplainedByNamingTheAccount_whatIsTooLong_andHowToPutItRight() {
        val handle = repository.requireHandle()
        val refusal = try {
            handle.exportToPassphrase(passphrase)
            null
        } catch (e: FfiVaultException.Malformed) {
            e
        }
        assertNotNull("the core does not write a backup of this vault", refusal)

        // What the screen used to say about it — untrue: no file is involved, and the vault is valid.
        assertEquals("This isn't a valid Ferrum vault file.", FfiErrorMessages.forVaultError(refusal!!))

        // What it says now.
        val explanation = ExportBlockers.explain(repository)
        assertTrue(explanation is ExportBlockers.Explanation.Accounts)
        val notice = (explanation as ExportBlockers.Explanation.Accounts).notice
        assertEquals("Ferrum can't export yet. 1 account holds something too long to export:", notice.header)
        assertEquals(1, notice.lines.size)
        // The account's own name is the thing that is too long: all 256 characters are handed
        // to the screen, which gives them one line.
        assertEquals(storedIssuer, notice.lines.single().name)
        assertEquals(
            "issuer over 255 characters, account name over 255 characters, note over 4,096 characters",
            notice.lines.single().reasons,
        )
        assertNull(notice.more)
        assertEquals("Shorten it in Edit account, then export again.", notice.hint)
    }

    @Test
    fun theCoreNamesOnlyTheAccountThatIsInTheWay_withItsReasonsInOrder() {
        val blockers = repository.requireHandle().entriesBlockingExport()
        assertEquals(listOf(overLimitId), blockers.map { it.entryId })
        assertEquals(
            listOf(FfiExportBlockReason.ISSUER_TOO_LONG, FfiExportBlockReason.ACCOUNT_TOO_LONG, FfiExportBlockReason.NOTE_TOO_LONG),
            blockers.single().reasons,
        )
        assertEquals(2, repository.requireHandle().listEntries().size)
    }

    @Test
    fun onceTheFieldsAreShortened_nothingIsInTheWay_andTheExportIsWritten() {
        val handle = repository.requireHandle()
        val entry = handle.listEntries().single { it.id == overLimitId }
        // One field at a time: each edit removes its reason, and the hint stays until the last.
        handle.updateEntry(overLimitId, entry.issuer!!.dropLast(1), entry.account, entry.note)
        assertEquals(
            "account name over 255 characters, note over 4,096 characters",
            (ExportBlockers.explain(repository) as ExportBlockers.Explanation.Accounts).notice.lines.single().reasons,
        )
        handle.updateEntry(overLimitId, entry.issuer!!.dropLast(1), entry.account.dropLast(1), entry.note!!.dropLast(1))

        assertEquals(ExportBlockers.Explanation.General, ExportBlockers.explain(repository))
        assertTrue(handle.entriesBlockingExport().isEmpty())
        assertTrue(handle.exportToPassphrase(passphrase).size > 1_000)
    }

    @Test
    fun aRefusalNoAccountExplains_getsTheGeneralSentence_andALockedVaultGetsNone() {
        // With nothing in the way, "which accounts?" has no answer: the general sentence.
        val handle = repository.requireHandle()
        val entry = handle.listEntries().single { it.id == overLimitId }
        handle.updateEntry(overLimitId, "Short", "short", null)
        assertEquals(ExportBlockers.Explanation.General, ExportBlockers.explain(repository))
        assertEquals("Ferrum couldn't write this backup.", ExportBlockers.GENERAL)
        assertNotNull(entry)

        // The vault locked meanwhile: nothing is said; the Lock screen is what is shown.
        repository.lock()
        assertEquals(ExportBlockers.Explanation.Locked, ExportBlockers.explain(repository))
    }

    @Test
    fun thePlainTextExports_doNotRefuseSuchAVault_theyWriteItAsItIs() {
        // Checked because the brief asks: the unencrypted exports apply no limit — they are how
        // an account with a field too long for a backup can still be moved.
        val handle = repository.requireHandle()
        val list = handle.exportOtpauthList()
        assertEquals(2, list.lines().size)
        assertTrue(list.lines().all { it.startsWith("otpauth://totp/") })
        val cxf = handle.exportCxf()
        assertEquals(2u, cxf.exported)
        assertTrue(cxf.data.isNotEmpty())
    }
}
