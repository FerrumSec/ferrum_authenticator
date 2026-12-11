package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.parseOtpauth
import uniffi.ferrum_ffi.validateManualEntry

/**
 * Proves two things for FR-AC-1's "an unreadable or foreign QR shows a specific error" and
 * FR-AC-2's "an invalid secret is rejected inline": every [FfiParseException] variant actually
 * reachable from a QR scan or manual entry (i) really is thrown for a representative bad input,
 * through the real native call (not a mock), and (ii) maps to a **distinct** user-facing message
 * via [FfiErrorMessages.forParseError] — not one generic failure for every cause.
 *
 * The fixture otpauth URIs below mirror `core/uri/src/lib.rs`'s own `#[test]` fixtures for each
 * `UriError` variant (same query shapes that crate's own unit tests use to trigger each case), so
 * this is testing the same error paths `core_rust` already covers, just crossing the real FFI/JNI
 * boundary into Kotlin rather than asserting purely in Rust.
 */
@RunWith(AndroidJUnit4::class)
class FfiParsingErrorMappingInstrumentedTest {

    private val validSecret = "JBSWY3DPEHPK3PXP" // RFC 4648 Base32, arbitrary valid test secret

    @Test
    fun everyParseErrorVariant_isDistinctFromEveryOther() {
        val cases: List<Pair<String, Class<out FfiParseException>>> = listOf(
            "not a url at all" to FfiParseException.Malformed::class.java,
            "https://totp/Issuer:acct?secret=$validSecret" to FfiParseException.WrongScheme::class.java,
            "otpauth://foo/Issuer:acct?secret=$validSecret" to FfiParseException.UnsupportedType::class.java,
            "otpauth://totp/?secret=$validSecret" to FfiParseException.MissingLabel::class.java,
            "otpauth://totp/Issuer:acct" to FfiParseException.MissingSecret::class.java,
            "otpauth://totp/Issuer:acct?secret=not-valid-base32!!!" to FfiParseException.InvalidSecret::class.java,
            "otpauth://totp/Issuer:acct?secret=" to FfiParseException.EmptySecret::class.java,
            "otpauth://totp/Issuer:acct?secret=$validSecret&algorithm=MD5" to FfiParseException.InvalidAlgorithm::class.java,
            "otpauth://totp/Issuer:acct?secret=$validSecret&digits=abc" to FfiParseException.InvalidDigitsValue::class.java,
            "otpauth://totp/Issuer:acct?secret=$validSecret&digits=9" to FfiParseException.DigitsOutOfRange::class.java,
            "otpauth://totp/Issuer:acct?secret=$validSecret&period=abc" to FfiParseException.InvalidPeriodValue::class.java,
            "otpauth://totp/Issuer:acct?secret=$validSecret&period=301" to FfiParseException.PeriodOutOfRange::class.java,
            "otpauth://hotp/Issuer:acct?secret=$validSecret" to FfiParseException.MissingCounter::class.java,
            "otpauth://hotp/Issuer:acct?secret=$validSecret&counter=abc" to FfiParseException.InvalidCounterValue::class.java,
        )

        val messages = mutableListOf<String>()

        for ((uri, expectedType) in cases) {
            val thrown = try {
                parseOtpauth(uri)
                null
            } catch (e: FfiParseException) {
                e
            }

            assertTrue(
                "expected ${expectedType.simpleName} for URI <$uri>, got ${thrown?.javaClass?.simpleName ?: "no exception"}",
                thrown != null && expectedType.isInstance(thrown),
            )

            val message = FfiErrorMessages.forParseError(thrown!!)
            assertFalse("message for ${expectedType.simpleName} must not be blank", message.isBlank())
            messages.add(message)
        }

        assertEquals(
            "every FfiParseException variant must map to a distinct message, not one generic failure",
            cases.size,
            messages.toSet().size,
        )
    }

    @Test
    fun manualEntry_emptyAccountAndNoIssuer_isRejectedAsMissingLabel() {
        try {
            validateManualEntry(
                otpType = FfiOtpType.TOTP,
                issuer = null,
                account = "",
                secretBase32 = validSecret,
                algorithm = FfiAlgorithm.SHA1,
                digits = 6u,
                periodSecs = 30UL,
                counter = null,
            )
            fail("expected FfiParseException.MissingLabel for an empty account and no issuer")
        } catch (e: FfiParseException.MissingLabel) {
            // expected
        }
    }

    @Test
    fun manualEntry_invalidBase32Secret_isRejectedInlineBeforeSaving() {
        try {
            validateManualEntry(
                otpType = FfiOtpType.TOTP,
                issuer = "Example",
                account = "alice@example.com",
                secretBase32 = "not-valid-base32!!!",
                algorithm = FfiAlgorithm.SHA1,
                digits = 6u,
                periodSecs = 30UL,
                counter = null,
            )
            fail("expected FfiParseException.InvalidSecret for a non-Base32 secret")
        } catch (e: FfiParseException.InvalidSecret) {
            val message = FfiErrorMessages.forParseError(e)
            assertEquals("The secret key isn't valid Base32 text.", message)
        }
    }

    @Test
    fun theSixParseErrorsWhosePayloadIsNowAlwaysEmpty_readAsWholeSentences() {
        // The core no longer says what a link had for a scheme, a type, an algorithm or a
        // number: those payloads are always "". Nothing here was ever built around one, and
        // this keeps it so — no `'' isn't supported`, no bare capped number.
        val emptied: List<FfiParseException> = listOf(
            FfiParseException.WrongScheme(""),
            FfiParseException.UnsupportedType(""),
            FfiParseException.InvalidAlgorithm(""),
            FfiParseException.InvalidDigitsValue(""),
            FfiParseException.InvalidPeriodValue(""),
            FfiParseException.InvalidCounterValue(""),
        )
        val messages = emptied.map { error ->
            val message = FfiErrorMessages.forParseError(error)
            val what = error.javaClass.simpleName
            assertTrue("$what: ends as a sentence", message.endsWith("."))
            for (hole in listOf("''", "\"\"", "()", "  ", " .", " ,", "null", "100000")) {
                assertFalse("$what: \"$message\" has a hole where a value used to go ($hole)", message.contains(hole))
            }
            message
        }
        assertEquals("still one distinct message each", emptied.size, messages.toSet().size)
    }

    @Test
    fun theCore_reallySendsThoseSixPayloadsEmpty() {
        // The premise of the test above, against the real core.
        val links = listOf(
            "https://totp/Issuer:acct?secret=$validSecret",
            "otpauth://foo/Issuer:acct?secret=$validSecret",
            "otpauth://totp/Issuer:acct?secret=$validSecret&algorithm=MD5",
            "otpauth://totp/Issuer:acct?secret=$validSecret&digits=abc",
            "otpauth://totp/Issuer:acct?secret=$validSecret&period=abc",
            "otpauth://hotp/Issuer:acct?secret=$validSecret&counter=abc",
        )
        for (link in links) {
            val thrown = try {
                parseOtpauth(link)
                null
            } catch (e: FfiParseException) {
                e
            }
            val payload = when (thrown) {
                is FfiParseException.WrongScheme -> thrown.v1
                is FfiParseException.UnsupportedType -> thrown.v1
                is FfiParseException.InvalidAlgorithm -> thrown.v1
                is FfiParseException.InvalidDigitsValue -> thrown.v1
                is FfiParseException.InvalidPeriodValue -> thrown.v1
                is FfiParseException.InvalidCounterValue -> thrown.v1
                else -> throw AssertionError("unexpected result for <$link>: $thrown")
            }
            assertEquals("payload of ${thrown.javaClass.simpleName}", "", payload)
        }
    }

    @Test
    fun manualEntry_acceptsSpacedLowercaseUnpaddedSecret() {
        // FR-AC-2's acceptance criterion: "Spaces, lower case and missing padding are accepted."
        val draft = validateManualEntry(
            otpType = FfiOtpType.TOTP,
            issuer = "Example",
            account = "alice@example.com",
            secretBase32 = "jbsw y3dp ehpk 3pxp",
            algorithm = FfiAlgorithm.SHA1,
            digits = 6u,
            periodSecs = 30UL,
            counter = null,
        )
        assertEquals("JBSWY3DPEHPK3PXP", draft.secretBase32)
    }
}
