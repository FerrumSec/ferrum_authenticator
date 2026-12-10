package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.SecureRandom
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.validateManualEntry

/**
 * FR-OR-2: proves the Code list's display order comes straight from
 * [uniffi.ferrum_ffi.VaultHandle.listEntries] (favourites first, then by `sort`, as that method's
 * own doc comment specifies) and that nothing on the Kotlin side re-sorts it — the task
 * instruction this sprint specifically asked to prove, now that `listEntries()` does the ordering
 * itself and `CodeListScreen` no longer carries any client-side sort workaround.
 * [CodeListSearch.filter] is the one function [ui.CodeListScreen] runs the list through before
 * display, so this checks that it preserves (never reorders) whatever `listEntries()` returned.
 */
@RunWith(AndroidJUnit4::class)
class EntryOrderingInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @After
    fun tearDown() {
        VaultPaths.vaultFile(context).delete()
    }

    private lateinit var vaultKey: ByteArray

    private fun freshHandle(): VaultHandle {
        val vaultFile = VaultPaths.vaultFile(context)
        vaultFile.delete()
        vaultKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return VaultHandle(vaultFile.absolutePath, vaultKey)
    }

    private fun reopenHandle(): VaultHandle =
        VaultHandle(VaultPaths.vaultFile(context).absolutePath, vaultKey)

    private fun addEntry(handle: VaultHandle, issuer: String, account: String) = handle.addEntry(
        validateManualEntry(
            otpType = FfiOtpType.TOTP,
            issuer = issuer,
            account = account,
            secretBase32 = "JBSWY3DPEHPK3PXP",
            algorithm = FfiAlgorithm.SHA1,
            digits = 6u,
            periodSecs = 30UL,
            counter = null,
        ),
    )

    @Test
    fun codeListSearch_withBlankQuery_preservesListEntries_favoritesFirstOrder_exactly() {
        freshHandle().use { handle ->
            addEntry(handle, "AAA", "a")
            addEntry(handle, "BBB", "b")
            val c = addEntry(handle, "CCC", "c")

            // Favorite the last-added entry — listEntries() must surface it first despite being
            // added last, per its own "favorites first" ordering contract.
            handle.setFavorite(c.id, true)

            val fromCore = handle.listEntries()
            assertEquals("CCC", fromCore.first().issuer)

            // The exact thing ui.CodeListScreen does before handing a list to its LazyColumn: run
            // it through CodeListSearch.filter with whatever the search field currently holds.
            // With a blank query this must be the identical order, not a re-derived one.
            val displayed = CodeListSearch.filter(fromCore, "")
            assertEquals(fromCore.map { it.id }, displayed.map { it.id })
            assertEquals("CCC", displayed.first().issuer)
        }
    }

    @Test
    fun reorder_changesTheOrderListEntriesReturns_andSurvivesAVaultRestart() {
        val ids: List<String>
        freshHandle().use { handle ->
            val a = addEntry(handle, "AAA", "a")
            val b = addEntry(handle, "BBB", "b")
            val c = addEntry(handle, "CCC", "c")
            ids = listOf(a.id, b.id, c.id)

            // Simulate a drag that moves C to the front.
            handle.reorder(listOf(c.id, a.id, b.id))
            assertEquals(listOf(c.id, a.id, b.id), handle.listEntries().map { it.id })
        }

        // FR-OR-2's own acceptance test: "order survives a restart" — reopen at the same path
        // with the same key (a fresh process would do exactly this) and confirm the order is
        // still there, not just held in the handle that issued the reorder.
        reopenHandle().use { reopened ->
            assertEquals(ids[2], reopened.listEntries()[0].id)
            assertEquals(ids[0], reopened.listEntries()[1].id)
            assertEquals(ids[1], reopened.listEntries()[2].id)
        }
    }

    @Test
    fun reorder_onlyTouchesTheIdsGiven_leavesOthersAtTheirExistingSort() {
        freshHandle().use { handle ->
            val a = addEntry(handle, "AAA", "a")
            val b = addEntry(handle, "BBB", "b")
            val c = addEntry(handle, "CCC", "c")

            // Reorder only A and B; C is deliberately left out.
            handle.reorder(listOf(b.id, a.id))

            val afterPartialReorder = handle.listEntries()
            val bEntry = afterPartialReorder.first { it.id == b.id }
            val aEntry = afterPartialReorder.first { it.id == a.id }
            val cEntry = afterPartialReorder.first { it.id == c.id }

            // B now sorts before A (the reorder this test issued); C's own sort (never named in
            // the reorder call) stays whatever it already was, unaffected.
            assert(bEntry.sort < aEntry.sort)
            assertEquals(0L, cEntry.sort)
        }
    }
}
