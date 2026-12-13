package com.ferrumsec.authenticator

import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * A file that is over one of the limits every import is held to is told so — not that it "isn't
 * a valid Aegis export file".
 *
 * The core has no error of its own for the three limits (8 MiB; 5,000 accounts; 5,000 lines or
 * records it could not use): each arrives as the importer's "not one of my files" error,
 * carrying one of three fixed texts, and `ImportLimitRefusal` compares the payload with them.
 * A comparison with the core's text is only as good as the text staying what it is, so every
 * case here puts a real import over a real limit **through the real core**, importer by
 * importer: if the core rewords a limit, this fails, instead of the old sentence coming quietly
 * back.
 *
 * Not here: a `.ferrumvault` file of more than 5,000 accounts. No call of the bindings can make
 * one (this app's own export refuses to write it), and it takes the path of a pasted list —
 * the same `Malformed` variant, mapped by the same line.
 */
@RunWith(AndroidJUnit4::class)
class ImportLimitRefusalInstrumentedTest {

    private val scratch = ScratchVault("limits")

    @After
    fun tearDown() {
        scratch.tearDown()
    }

    private val tooManyAccounts = "That is more than Ferrum will import at once (the limit is 5,000 accounts), so nothing was imported."
    private val tooManyUnusable = "That has more than 5,000 lines or records Ferrum can't use, so nothing was imported."
    private val tooLarge = "That is more than Ferrum will import at once (the limit is 8 MB), so nothing was imported."
    private val key = "JBSWY3DPEHPK3PXP"
    private val overTheLimit = 5_001

    private fun handle(): VaultHandleInterface {
        scratch.writeVaultFile()
        return VaultRepository(scratch.vaultFile).also { it.open(scratch.vaultKey.copyOf()) }.requireHandle()
    }

    /** The refusal of [import], which must be one: what the import screens are told, and what they say. */
    private fun refusalOf(handle: VaultHandleInterface, import: (VaultHandleInterface) -> Any?): FfiVaultException {
        val refusal = try {
            import(handle)
            null
        } catch (e: FfiVaultException) {
            e
        }
        assertEquals("a refused import changes nothing", 1, handle.listEntries().size)
        return refusal ?: throw AssertionError("an import over the limit went through")
    }

    // ---- The files ----------------------------------------------------------------------------------------

    private fun plainList(count: Int) = (0 until count).joinToString("\n") { "otpauth://totp/Example:user$it?secret=$key&issuer=Example" }

    private fun aegis(count: Int, type: String = "totp") = (0 until count).joinToString(
        separator = ",",
        prefix = """{"version":1,"header":{"slots":null,"params":null},"db":{"version":3,"entries":[""",
        postfix = "]}}",
    ) { """{"type":"$type","name":"user$it@example.com","issuer":"Example","info":{"secret":"$key","algo":"SHA1","digits":6,"period":30}}""" }

    private fun twoFas(count: Int) = (0 until count).joinToString(
        separator = ",",
        prefix = """{"services":[""",
        postfix = """],"schemaVersion":4}""",
    ) { """{"name":"Example","secret":"$key","otp":{"tokenType":"TOTP","source":"Manual","account":"user$it@example.com"}}""" }

    private fun proton(count: Int) = (0 until count).joinToString(
        separator = ",",
        prefix = """{"version":1,"entries":[""",
        postfix = "]}",
    ) {
        val id = "%08d-1111-4111-8111-111111111111".format(it)
        """{"id":"$id","content":{"uri":"otpauth://totp/Example:user$it?secret=$key&issuer=Example","entry_type":"Totp","name":"user$it"}}"""
    }

    private fun cxf(count: Int) = (0 until count).joinToString(
        separator = ",",
        prefix = """{"version":{"major":1,"minor":0},"exporterRpId":"example-exporter.test","exporterDisplayName":"Example",""" +
            """"timestamp":1700000000,"accounts":[{"id":"YWNjb3VudC0x","username":"demo","email":"demo@example.com","collections":[],"items":[""",
        postfix = "]}]}",
    ) {
        val id = Base64.encodeToString("item-$it".toByteArray(), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        """{"id":"$id","title":"Item $it","credentials":[{"type":"totp","secret":"$key","period":30,"digits":6,""" +
            """"username":"user$it@example.com","algorithm":"sha1","issuer":"Example"}]}"""
    }

    private fun varint(value: Long): ByteArray {
        val out = ByteArrayOutputStream()
        var rest = value
        while (rest and 0x7F.inv().toLong() != 0L) {
            out.write(((rest and 0x7F) or 0x80).toInt())
            rest = rest ushr 7
        }
        out.write(rest.toInt())
        return out.toByteArray()
    }

    private fun number(field: Int, value: Long) = varint((field shl 3).toLong()) + varint(value)

    private fun bytes(field: Int, value: ByteArray) = varint(((field shl 3) or 2).toLong()) + varint(value.size.toLong()) + value

    /** A Google Authenticator export code of [count] TOTP accounts (far more than a real QR code holds). */
    private fun googleCode(count: Int): String {
        val payload = ByteArrayOutputStream()
        repeat(count) {
            val account = bytes(1, "secret-$it".toByteArray()) + bytes(2, "user$it@example.com".toByteArray()) +
                bytes(3, "Example".toByteArray()) + number(4, 1) + number(5, 1) + number(6, 2)
            payload.write(bytes(1, account))
        }
        payload.write(number(2, 1) + number(3, 1) + number(4, 0))
        return "otpauth-migration://offline?data=" +
            URLEncoder.encode(Base64.encodeToString(payload.toByteArray(), Base64.NO_WRAP), "UTF-8")
    }

    // ---- More than 5,000 accounts, importer by importer ---------------------------------------------------------

    @Test
    fun moreThan5000Accounts_isSaidAsThat_byEveryImporter_andNotAsAFileThatIsNotOneOfTheirs() {
        val handle = handle()
        val importers: List<Pair<String, (VaultHandleInterface) -> Any?>> = listOf(
            "a pasted list" to { it.importPlainOtpauthList(plainList(overTheLimit)) },
            "Ente" to { it.importEnte(plainList(overTheLimit)) },
            "Aegis" to { it.importAegis(aegis(overTheLimit)) },
            "2FAS" to { it.importTwofas(twoFas(overTheLimit)) },
            "Proton Authenticator" to { it.importProton(proton(overTheLimit)) },
            "Credential Exchange" to { it.importCxf(cxf(overTheLimit)) },
            "a Google Authenticator code" to { it.importGoogleMigration(googleCode(overTheLimit)) },
        )
        for ((name, import) in importers) {
            val refusal = refusalOf(handle, import)
            assertEquals(
                "$name: refused as ${refusal.javaClass.simpleName}, which is not read as the limit it is",
                ImportLimitRefusal.TOO_MANY_ACCOUNTS,
                ImportLimitRefusal.of(refusal),
            )
            assertEquals(name, tooManyAccounts, FfiErrorMessages.forImportError(refusal))
        }
    }

    @Test
    fun exactly5000Accounts_isNotOverTheLimit() {
        // The other side of the line, so that "more than 5,000" in the sentence is the truth.
        val handle = handle()
        val result = handle.importAegis(aegis(5_000))
        assertEquals(5_000u, result.outcome.imported.added)
        assertEquals(5_001, handle.listEntries().size)
    }

    @Test
    fun moreThan5000LinesOrRecordsThatCannotBeUsed_isSaidAsThat() {
        val handle = handle()

        val junkLines = refusalOf(handle) { it.importPlainOtpauthList((0 until overTheLimit).joinToString("\n") { n -> "not a link $n" }) }
        assertEquals(ImportLimitRefusal.TOO_MANY_UNUSABLE, ImportLimitRefusal.of(junkLines))
        assertEquals(tooManyUnusable, FfiErrorMessages.forImportError(junkLines))

        // A file of another app's, full of records of a kind Ferrum does not import.
        val steam = refusalOf(handle) { it.importAegis(aegis(overTheLimit, type = "steam")) }
        assertEquals(ImportLimitRefusal.TOO_MANY_UNUSABLE, ImportLimitRefusal.of(steam))
        assertEquals(tooManyUnusable, FfiErrorMessages.forImportError(steam))
    }

    @Test
    fun moreThan8MiB_reachingTheCore_isTheSizeLimitsOwnSentence() {
        // The shell stops these before the core is called (`ImportSizeLimit`); this is what is
        // said if one ever gets past it.
        val handle = handle()
        val over = "x".repeat(ImportSizeLimit.MAX_BYTES + 1)

        for (import in listOf<(VaultHandleInterface) -> Any?>({ it.importPlainOtpauthList(over) }, { it.importAegis(over) })) {
            val refusal = refusalOf(handle, import)
            assertEquals(ImportLimitRefusal.TOO_LARGE, ImportLimitRefusal.of(refusal))
            assertEquals(tooLarge, FfiErrorMessages.forImportError(refusal))
            assertEquals(ImportSizeLimit.TOO_LARGE_MESSAGE, FfiErrorMessages.forImportError(refusal))
        }
    }

    // ---- What the screens are handed -------------------------------------------------------------------------

    @Test
    fun theImportScreens_areHandedThatSentence_throughTheOneCallTheyAllMake() {
        scratch.writeVaultFile()
        scratch.setOnboardingFlag(true)
        val viewModel = scratch.newViewModel()
        scratch.onMain {
            viewModel.openVault(scratch.vaultKey.copyOf())
            viewModel.importChoices.onScreenShown(ImportOrigin.OTHER_APPS)
        }

        val call = runBlocking(Dispatchers.Main) {
            withTimeout(60_000) {
                viewModel.importChoices.importing(
                    ImportOrigin.OTHER_APPS,
                    { it.outcome },
                    { ImportExtras.ThirdParty(it.total, it.skipped, ThirdPartySource.AEGIS) },
                ) { handle -> handle.importAegis(aegis(overTheLimit)) }
            }
        }

        assertEquals(tooManyAccounts, (call as ImportCall.Failed).message)
        assertNull("nothing changed the vault, so nothing is recorded for the reminder", viewModel.settingsRepository.lastImportChangeTimestamp)
        assertEquals(1, viewModel.vaultRepository.requireHandle().listEntries().size)
    }

    // ---- What is not a limit keeps its own sentence -------------------------------------------------------------

    @Test
    fun aRefusalThatIsNotOneOfTheThreeLimits_keepsTheSentenceItHad() {
        val notALimit = "the import holds more than the limit of 5,000 accounts, or so"
        val cases = listOf(
            FfiVaultException.Malformed(notALimit) to "This isn't a valid Ferrum vault file.",
            FfiVaultException.AegisMalformed(notALimit) to "This isn't a valid Aegis export file.",
            FfiVaultException.TwoFasMalformed(notALimit) to "This isn't a valid 2FAS backup file.",
            FfiVaultException.ProtonMalformed(notALimit) to "This isn't a valid Proton Authenticator export file.",
            FfiVaultException.CxfMalformed(notALimit) to "This isn't a valid Credential Exchange (CXF) file.",
            FfiVaultException.MigrationMalformed(notALimit) to "This QR code isn't a valid Google Authenticator export.",
        )
        for ((refusal, itsOwn) in cases) {
            assertNull(ImportLimitRefusal.of(refusal))
            assertEquals(itsOwn, FfiErrorMessages.forImportError(refusal))
        }
        // A variant that never carries a limit is not looked into, whatever its payload says.
        val limitText = "the import holds more than the limit of 5,000 accounts"
        assertNull(ImportLimitRefusal.of(FfiVaultException.Kdf(limitText)))
        assertNull(ImportLimitRefusal.of(FfiVaultException.Io(limitText)))
        // The limits' own sentences are fixed text: nothing of a file is in them.
        for (limit in ImportLimitRefusal.entries) assertTrue(limit.message.endsWith("so nothing was imported."))
    }
}
