package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiOtpType

/**
 * [CodeListSearch.filter]'s matching logic (FR-OR-1): case-insensitive substring match across
 * issuer *or* account, a blank query returning everything unchanged, and ordering being
 * preserved — kept out of any `@Composable` so this is directly testable per this sprint's
 * standing "real tests" rule.
 */
@RunWith(AndroidJUnit4::class)
class CodeListSearchInstrumentedTest {

    private fun entry(id: String, issuer: String?, account: String): FfiEntry = FfiEntry(
        id = id,
        otpType = FfiOtpType.TOTP,
        issuer = issuer,
        account = account,
        algorithm = FfiAlgorithm.SHA1,
        digits = 6u,
        periodSecs = 30uL,
        counter = null,
        note = null,
        favorite = false,
        sort = 0L,
        createdAt = 0L,
        updatedAt = 0L,
    )

    private val github = entry("1", "GitHub", "alex-dev")
    private val aws = entry("2", "AWS", "ops-admin")
    private val cloudflare = entry("3", "Cloudflare", "alex@example.com")
    private val all = listOf(github, aws, cloudflare)

    @Test
    fun blankQuery_returnsEverything_inOrder() {
        assertEquals(all, CodeListSearch.filter(all, ""))
        assertEquals(all, CodeListSearch.filter(all, "   "))
    }

    @Test
    fun matchesByIssuer_caseInsensitive() {
        assertEquals(listOf(github), CodeListSearch.filter(all, "github"))
        assertEquals(listOf(github), CodeListSearch.filter(all, "GITHUB"))
        assertEquals(listOf(github), CodeListSearch.filter(all, "Git"))
    }

    @Test
    fun matchesByAccount_caseInsensitive() {
        assertEquals(listOf(aws), CodeListSearch.filter(all, "ops-admin"))
        assertEquals(listOf(aws), CodeListSearch.filter(all, "OPS"))
    }

    @Test
    fun matchesEitherField_withASharedSubstring() {
        // "alex" is in both GitHub's account and Cloudflare's account.
        assertEquals(listOf(github, cloudflare), CodeListSearch.filter(all, "alex"))
    }

    @Test
    fun noMatch_returnsEmptyList() {
        assertEquals(emptyList<FfiEntry>(), CodeListSearch.filter(all, "nonexistent-xyz"))
    }

    @Test
    fun entryWithNullIssuer_stillMatchesByAccount() {
        val noIssuer = entry("4", null, "bare-account")
        assertEquals(listOf(noIssuer), CodeListSearch.filter(listOf(noIssuer), "bare"))
        // And a query that would only match an issuer doesn't false-positive against a null one.
        assertEquals(emptyList<FfiEntry>(), CodeListSearch.filter(listOf(noIssuer), "github"))
    }
}
