package com.ferrumsec.authenticator

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.security.SecureRandom
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiVaultException
import uniffi.ferrum_ffi.VaultHandle

/**
 * S6's new importers (FR-IM-4/FR-IM-5), exercised against the real native `ferrum_ffi` library
 * (not a mock) — same "round-trip through the actual Rust parser" discipline as
 * [ExportImportRoundTripInstrumentedTest]. Covers one full round trip each for CXF and Aegis (the
 * task only requires one, but a second is cheap and catches anything CXF-specific), plus the
 * wrong-format rejection a shell can realistically hit (picking the wrong file on a given row).
 */
@RunWith(AndroidJUnit4::class)
class ThirdPartyImportInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun vaultFile(name: String): File = File(context.filesDir, name)
    private fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    // A minimal, valid CXF 1.0 JSON document: one TOTP credential (must import) and one HOTP
    // credential (must be skipped and counted — CXF 1.0 has no HOTP credential type, FR-IM-4).
    // Shaped like `core/import/tests/fixtures/cxf_sample.json`, not re-derived from scratch.
    private val cxfJson = """
        {
          "version": { "major": 1, "minor": 0 },
          "exporterRpId": "example-exporter.test",
          "exporterDisplayName": "Example Password Manager",
          "timestamp": 1700000000,
          "accounts": [
            {
              "id": "YWNjb3VudC0x",
              "username": "demo",
              "email": "demo@example.com",
              "collections": [],
              "items": [
                {
                  "id": "aXRlbS1hbGljZQ",
                  "title": "Alice's TOTP",
                  "credentials": [
                    {
                      "type": "totp",
                      "secret": "JBSWY3DPEHPK3PXP",
                      "period": 30,
                      "digits": 6,
                      "username": "alice@example.com",
                      "algorithm": "sha1",
                      "issuer": "Example"
                    }
                  ]
                },
                {
                  "id": "aXRlbS1jYXJvbA",
                  "title": "Carol's HOTP",
                  "credentials": [
                    {
                      "type": "hotp",
                      "secret": "ONSWG4TFOQYTEMY2MI",
                      "digits": 6,
                      "username": "carol@example.com",
                      "counter": 5
                    }
                  ]
                }
              ]
            }
          ]
        }
    """.trimIndent()

    // A minimal, valid plaintext Aegis export: one TOTP (must import), one steam credential (must
    // be skipped and counted — not an RFC HOTP/TOTP scheme).
    private val aegisJson = """
        {
          "version": 1,
          "header": { "slots": null, "params": null },
          "db": {
            "version": 3,
            "entries": [
              {
                "type": "totp", "uuid": "11111111-1111-1111-1111-111111111111",
                "name": "alice", "issuer": "Example", "note": "", "favorite": true, "icon": null,
                "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 },
                "groups": []
              },
              {
                "type": "steam", "uuid": "33333333-3333-3333-3333-333333333333",
                "name": "Steam", "issuer": "Steam", "note": "", "favorite": false, "icon": null,
                "info": { "secret": "GEZDGNBVGY3TQOJQ", "algo": "SHA1", "digits": 5 },
                "groups": []
              }
            ],
            "groups": [], "icons_optimized": true
          }
        }
    """.trimIndent()

    @Test
    fun importCxf_importsTotp_andCountsHotpAsSkipped_notDropped() {
        val path = vaultFile("cxf_roundtrip.ferrumvault")
        path.delete()
        VaultHandle(path.absolutePath, randomKey()).use { handle ->
            val result = handle.importCxf(cxfJson)

            assertEquals(2u, result.total)
            assertEquals(1, result.outcome.imported.added.toInt())
            assertEquals(1, result.skipped.size)
            assertTrue(
                "the skipped reason must mention HOTP, not just 'skipped'",
                result.skipped[0].reason.lowercase().contains("hotp"),
            )
            // I2: the skipped item's context must never be (or contain) the secret.
            assertTrue(!result.skipped[0].context.contains("ONSWG4TFOQYTEMY2MI"))
            assertTrue(!result.skipped[0].reason.contains("ONSWG4TFOQYTEMY2MI"))

            val listed = handle.listEntries()
            assertEquals(1, listed.size)
            assertEquals("alice@example.com", listed[0].account)

            // The secret itself made the trip, not just the metadata.
            val code = handle.currentCode(listed[0].id)
            assertEquals(6, code.code.length)
        }
        path.delete()
    }

    @Test
    fun importCxf_rejectsNonJson_withASpecificError_andTouchesNothing() {
        val path = vaultFile("cxf_garbage.ferrumvault")
        path.delete()
        VaultHandle(path.absolutePath, randomKey()).use { handle ->
            var threw = false
            try {
                handle.importCxf("this is not json at all")
            } catch (e: FfiVaultException.CxfMalformed) {
                threw = true
                assertEquals("This isn't a valid Credential Exchange (CXF) file.", FfiErrorMessages.forVaultError(e))
            }
            assertTrue("a non-JSON file must throw CxfMalformed specifically, not a generic failure", threw)
            assertEquals(0, handle.listEntries().size)
        }
        path.delete()
    }

    @Test
    fun importAegis_importsTotp_andCountsSteamAsSkipped() {
        val path = vaultFile("aegis_roundtrip.ferrumvault")
        path.delete()
        VaultHandle(path.absolutePath, randomKey()).use { handle ->
            val result = handle.importAegis(aegisJson)

            assertEquals(2u, result.total)
            assertEquals(1, result.outcome.imported.added.toInt())
            assertEquals(1, result.skipped.size)

            val listed = handle.listEntries()
            assertEquals(1, listed.size)
            assertEquals("alice", listed[0].account)
        }
        path.delete()
    }

    @Test
    fun importAegis_onAnEncryptedExport_failsWithTheSpecificAegisEncryptedError() {
        // FR-IM-5: a wrong-format/wrong-state pick (here, an encrypted Aegis export, which this
        // build deliberately doesn't decrypt) must fail with a specific, non-confusing message,
        // not a crash or a silent zero-import.
        val path = vaultFile("aegis_encrypted.ferrumvault")
        path.delete()
        val encryptedJson = """
            {
              "version": 1,
              "header": { "slots": [{"type": 1}], "params": {"nonce": "x", "tag": "y"} },
              "db": "base64-ciphertext-not-real"
            }
        """.trimIndent()
        VaultHandle(path.absolutePath, randomKey()).use { handle ->
            var threw = false
            try {
                handle.importAegis(encryptedJson)
            } catch (e: FfiVaultException.AegisEncrypted) {
                threw = true
                val message = FfiErrorMessages.forVaultError(e)!!
                assertTrue(message.contains("encrypted"))
                assertTrue(message.contains("Aegis"))
            }
            assertTrue(threw)
            assertEquals(0, handle.listEntries().size)
        }
        path.delete()
    }

    @Test
    fun importingAFerrumvaultFile_onTheAegisRow_failsWithASpecificMessage_notGarbage() {
        // "A wrong-format file (e.g. picking a .ferrumvault file on the Aegis row) should fail
        // with a specific, non-confusing message, not a crash or a silent zero-import" — exercised
        // here against a *real* encrypted .ferrumvault export's bytes, decoded as UTF-8 text (as
        // the shell's file-read path does before calling importAegis), to prove this is a true
        // malformed-JSON rejection, not an artificial string.
        val vaultPath = vaultFile("real_ferrumvault_for_wrong_row.ferrumvault")
        vaultPath.delete()
        val exportedBytes = VaultHandle(vaultPath.absolutePath, randomKey()).use { source ->
            source.addEntry(
                uniffi.ferrum_ffi.validateManualEntry(
                    otpType = uniffi.ferrum_ffi.FfiOtpType.TOTP,
                    issuer = "GitHub",
                    account = "alex-dev",
                    secretBase32 = "JBSWY3DPEHPK3PXP",
                    algorithm = uniffi.ferrum_ffi.FfiAlgorithm.SHA1,
                    digits = 6u,
                    periodSecs = 30UL,
                    counter = null,
                ),
            )
            source.exportToPassphrase("correct horse battery staple")
        }
        vaultPath.delete()

        val targetPath = vaultFile("aegis_target_for_wrong_row.ferrumvault")
        targetPath.delete()
        // A .ferrumvault export is binary-encrypted; decode it as the shell would ("read the
        // picked file as text") to reproduce exactly what the Aegis row would see.
        val asText = exportedBytes.toString(Charsets.UTF_8)
        VaultHandle(targetPath.absolutePath, randomKey()).use { handle ->
            var threw = false
            try {
                handle.importAegis(asText)
            } catch (e: FfiVaultException.AegisMalformed) {
                threw = true
                assertEquals("This isn't a valid Aegis export file.", FfiErrorMessages.forVaultError(e))
            }
            assertTrue("an unrelated binary file must fail as AegisMalformed, not crash or silently import 0", threw)
        }
        targetPath.delete()
    }
}
