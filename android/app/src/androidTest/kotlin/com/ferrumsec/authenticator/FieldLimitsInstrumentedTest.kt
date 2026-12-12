package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.nio.charset.CharacterCodingException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiParseException
import uniffi.ferrum_ffi.validateManualEntry

/**
 * [FieldLimits] against the real core: a typed field must never refuse a text the core would
 * take, and never let through one the core refuses for its length (`FORMAT.md` §3a).
 *
 * Every "the core takes it / the core refuses it" below is asked of the packaged native
 * library through the same call Manual entry makes, not restated from the specification — so a
 * limit, or a way of counting, that changes in the core and not here fails a test here.
 */
@RunWith(AndroidJUnit4::class)
class FieldLimitsInstrumentedTest {

    private val ordinaryKey = "JBSWY3DPEHPK3PXP"

    /** What the core said to one typed entry. */
    private sealed class Core {
        object Took : Core()
        data class TooLong(val field: FieldLimits.Field) : Core()
        data class RefusedForSomethingElse(val what: String) : Core()
    }

    /** The core's verdict on exactly what Manual entry would pass it. */
    private fun core(issuer: String? = null, account: String = "alice", key: String = ordinaryKey): Core =
        try {
            validateManualEntry(
                otpType = FfiOtpType.TOTP,
                issuer = issuer,
                account = account,
                secretBase32 = key,
                algorithm = FfiAlgorithm.SHA1,
                digits = 6u,
                periodSecs = 30UL,
                counter = null,
            )
            Core.Took
        } catch (e: FfiParseException.Malformed) {
            FieldLimits.fieldRefusedByCore(e.v1)?.let { Core.TooLong(it) }
                ?: Core.RefusedForSomethingElse("Malformed, with a text that is not a length refusal")
        } catch (e: FfiParseException) {
            Core.RefusedForSomethingElse(e.javaClass.simpleName)
        }

    // --- What a character is -------------------------------------------------------------------------

    @Test
    fun aCharacterIsOneScalarValue_notAUtf16Unit_andNotALetter() {
        val name = FieldLimits.Field.ACCOUNT
        assertEquals(1, FieldLimits.counted(name, "é")) // U+00E9
        assertEquals(2, FieldLimits.counted(name, "é")) // e, then a combining accent
        assertEquals(1, FieldLimits.counted(name, "東"))
        assertEquals("an emoji is one character and two UTF-16 units", 2, "👍".length)
        assertEquals(1, FieldLimits.counted(name, "👍"))
        // A family: three emoji joined by two zero-width joiners — five scalar values.
        assertEquals(5, FieldLimits.counted(name, "👨‍👩‍👧"))
        assertEquals("nothing is trimmed before counting", 5, FieldLimits.counted(name, "  a  "))
        assertEquals(0, FieldLimits.counted(name, ""))
    }

    @Test
    fun theLimits_areTheFormatsFour() {
        assertEquals(255, FieldLimits.Field.ISSUER.max)
        assertEquals(255, FieldLimits.Field.ACCOUNT.max)
        assertEquals(4_096, FieldLimits.Field.NOTE.max)
        assertEquals(1_024, FieldLimits.Field.SECRET.max)
    }

    // --- Names, at the limit, against the core -------------------------------------------------------

    @Test
    fun aTypedNameAtItsLimit_isTakenByTheCoreAndByTheField_andOneCharacterMore_isRefusedByBoth() {
        // One, two, three and four bytes of UTF-8 each; the last is two UTF-16 units. A cap on
        // `String.length` would have refused 128 of the emoji.
        for (character in listOf("a", "é", "東", "👍")) {
            for (count in listOf(1, 128, 254, 255, 256, 257, 300)) {
                val text = character.repeat(count)
                val within = count <= 255
                val what = "$count of U+%04X".format(character.codePointAt(0))

                assertEquals("$what as an issuer: the field", within, FieldLimits.problem(FieldLimits.Field.ISSUER, text) == null)
                assertEquals(
                    "$what as an issuer: the core",
                    if (within) Core.Took else Core.TooLong(FieldLimits.Field.ISSUER),
                    core(issuer = text),
                )
                assertEquals("$what as an account: the field", within, FieldLimits.problem(FieldLimits.Field.ACCOUNT, text) == null)
                assertEquals(
                    "$what as an account: the core",
                    if (within) Core.Took else Core.TooLong(FieldLimits.Field.ACCOUNT),
                    core(account = text),
                )
            }
        }
    }

    @Test
    fun aLetterWithACombiningAccent_isTwoCharacters_toTheCoreAndToTheField() {
        val decomposed = "é"
        val at = decomposed.repeat(127) + "e" // 255 scalar values
        val over = decomposed.repeat(128) // 256
        assertNull(FieldLimits.problem(FieldLimits.Field.ACCOUNT, at))
        assertEquals(Core.Took, core(account = at))
        assertEquals(FieldLimits.Field.ACCOUNT.tooLong, FieldLimits.problem(FieldLimits.Field.ACCOUNT, over))
        assertEquals(Core.TooLong(FieldLimits.Field.ACCOUNT), core(account = over))
    }

    @Test
    fun whatIsSaidUnderAFieldOverItsLimit_isThatFieldsOwnSentence() {
        assertEquals(
            "Issuer can be at most 255 characters.",
            FieldLimits.problem(FieldLimits.Field.ISSUER, "i".repeat(256)),
        )
        assertEquals(
            "Account name can be at most 255 characters.",
            FieldLimits.problem(FieldLimits.Field.ACCOUNT, "a".repeat(256)),
        )
        assertEquals(
            "Note can be at most 4,096 characters.",
            FieldLimits.problem(FieldLimits.Field.NOTE, "n".repeat(4_097)),
        )
        assertEquals(
            "This key is too long. A setup key has at most 1,024 characters.",
            FieldLimits.problem(FieldLimits.Field.SECRET, "A".repeat(1_026)),
        )
        // A message is the field's fixed sentence and nothing else: nothing typed is in it.
        val typed = "Zq9".repeat(100)
        for (field in FieldLimits.Field.values()) {
            val message = FieldLimits.problem(field, typed.repeat(20))!!
            assertFalse(message.contains("Zq9"))
        }
    }

    @Test
    fun aFieldThatIsLeftOut_isNeverTooLong() {
        // A blank issuer or note is passed to the core as "none".
        for (field in FieldLimits.Field.values()) {
            assertNull(FieldLimits.problem(field, null))
            assertNull(FieldLimits.problem(field, ""))
        }
        assertEquals(Core.Took, core(issuer = null))
    }

    @Test
    fun aNoteIsCountedTheSameWay() {
        val note = FieldLimits.Field.NOTE
        assertNull(FieldLimits.problem(note, "n".repeat(4_096)))
        assertEquals(note.tooLong, FieldLimits.problem(note, "n".repeat(4_097)))
        // 4,096 emoji are 8,192 UTF-16 units and still a note the core takes — see
        // `OverLimitVaultInstrumentedTest`, where the core is asked.
        assertNull(FieldLimits.problem(note, "👍".repeat(4_096)))
        assertEquals(note.tooLong, FieldLimits.problem(note, "👍".repeat(4_097)))
    }

    // --- The setup key -------------------------------------------------------------------------------

    @Test
    fun aKeyIsCountedWithoutItsSpacesAndItsPadding() {
        val key = FieldLimits.Field.SECRET
        assertEquals(16, FieldLimits.counted(key, ordinaryKey))
        assertEquals(16, FieldLimits.counted(key, "jbsw y3dp\tehpk\n3pxp"))
        assertEquals(16, FieldLimits.counted(key, "  JBSWY3DPEHPK3PXP======  "))
        assertEquals(0, FieldLimits.counted(key, " \t\r\n==="))
        // A name counts all of it.
        assertEquals(26, FieldLimits.counted(FieldLimits.Field.ACCOUNT, "  JBSWY3DPEHPK3PXP======  "))
    }

    @Test
    fun aTypedKeyOf640Bytes_isTakenByTheCoreAndByTheField_and641_isRefusedByBoth() {
        val key = FieldLimits.Field.SECRET
        // 1,024 Base32 characters are 640 bytes; 1,026 are 641 (1,025 is not a length Base32 has).
        val longestKey = "A".repeat(1_024)
        val oneByteMore = "A".repeat(1_026)

        assertNull(FieldLimits.problem(key, longestKey))
        assertEquals(Core.Took, core(key = longestKey))

        assertEquals(key.tooLong, FieldLimits.problem(key, oneByteMore))
        assertEquals(Core.TooLong(key), core(key = oneByteMore))

        // 1,025 characters: over the limit for the field, not Base32 for the core. Both refuse.
        assertEquals(key.tooLong, FieldLimits.problem(key, "A".repeat(1_025)))
        assertTrue(core(key = "A".repeat(1_025)) is Core.RefusedForSomethingElse)
    }

    @Test
    fun theLongestKey_typedTheWayPeopleTypeKeys_isStillTaken_byBoth() {
        val key = FieldLimits.Field.SECRET
        // In groups of four, lower case, with a tab and a line break among the spaces: 1,024
        // characters that count, and a few hundred that do not.
        val grouped = "a".repeat(1_024).chunked(4).joinToString(" ").replaceFirst(" ", "\t").replaceFirst(" ", "\n")
        assertTrue(grouped.length > 1_024)
        assertEquals(1_024, FieldLimits.counted(key, grouped))
        assertNull(FieldLimits.problem(key, grouped))
        assertEquals(Core.Took, core(key = grouped))

        // The same with one byte more.
        val groupedAndOver = "a".repeat(1_026).chunked(4).joinToString(" ")
        assertEquals(key.tooLong, FieldLimits.problem(key, groupedAndOver))
        assertEquals(Core.TooLong(key), core(key = groupedAndOver))

        // Padded: 1,023 characters and the one `=` that completes their last group.
        val padded = "A".repeat(1_023) + "="
        assertEquals(1_023, FieldLimits.counted(key, padded))
        assertNull(FieldLimits.problem(key, padded))
        assertEquals(Core.Took, core(key = padded))

        // An ordinary key in a sea of whitespace is an ordinary key.
        val adrift = " ".repeat(50_000) + ordinaryKey + "\n".repeat(50_000)
        assertNull(FieldLimits.problem(key, adrift))
        assertEquals(Core.Took, core(key = adrift))
    }

    @Test
    fun whateverTheFieldLetsThrough_theCoreDoesNotRefuseForItsLength_andTheOtherWayRound() {
        val key = FieldLimits.Field.SECRET
        val spellings = mutableListOf<String>()
        for (length in listOf(2, 8, 16, 32, 1_000, 1_016, 1_023, 1_024, 1_026, 1_028, 1_029, 1_031, 1_032, 2_048, 8_192)) {
            val plain = "A".repeat(length)
            spellings += plain
            spellings += plain.lowercase()
            spellings += plain.chunked(8).joinToString(" ")
            spellings += " $plain "
            // Padded out to a whole group, as a careful source prints it.
            spellings += plain + "=".repeat((8 - length % 8) % 8)
        }
        for (typed in spellings) {
            val field = FieldLimits.problem(key, typed)
            val core = core(key = typed)
            val what = "a key of ${FieldLimits.counted(key, typed)} counted characters (${typed.length} typed)"
            if (field == null) {
                assertFalse("$what: the field let it through and the core refused it as too long", core is Core.TooLong)
            }
            if (core is Core.TooLong) {
                assertEquals("$what: the core refused it as too long and the field did not", key.tooLong, field)
            }
            if (core == Core.Took) {
                assertNull("$what: the core takes it and the field refuses it", field)
            }
        }
    }

    @Test
    fun theOneSpellingWhereTheFieldIsStricterThanTheCore_isAKeyPaddedInTheMiddle() {
        // `FORMAT.md` §3a gives a field in front of the format its test: "at most 1,024
        // characters that are neither whitespace nor `=`". That test is always safe — nothing
        // it passes is over the limit — but it is not the core's own, which counts the bytes a
        // key decodes to. They differ only for a key written as many separately padded pieces:
        // each piece wastes characters on padding, so more than 1,024 of them can spell 640
        // bytes or fewer. Nobody is given a key in that form. This pins the difference, and
        // which side of it the field is on: it says "too long" about a key the core would take;
        // it never lets through one the core refuses (the test above).
        val key = FieldLimits.Field.SECRET
        val paddedPieces = "AA======".repeat(600) // 1,200 counted characters, 600 bytes
        assertEquals(1_200, FieldLimits.counted(key, paddedPieces))
        assertEquals(key.tooLong, FieldLimits.problem(key, paddedPieces))
        assertEquals(
            "the core decodes a key padded piece by piece, and this one is 600 bytes. If it ever stops " +
                "taking it, the field and the core agree everywhere and this test can go",
            Core.Took,
            core(key = paddedPieces),
        )
        // The same key without the padding in the middle is 960 characters to both.
        val joined = "A".repeat(960)
        assertNull(FieldLimits.problem(key, joined))
        assertEquals(Core.Took, core(key = joined))
    }

    @Test
    fun whatTheCoreDropsFromATypedKey_isExactlyWhatTheCountLeavesOut() {
        // A 16-character key with one extra character in the middle is a key the core takes if
        // and only if it dropped that character as whitespace: any other character leaves 17,
        // which is not a length Base32 has. So the core itself says, for each character, whether
        // it is one the count must leave out. (`Char.isWhitespace()` would get U+0085 and
        // U+001C–U+001F wrong.)
        //
        // Asked about every character that could be whitespace to anyone — all of Latin-1,
        // every separator, control and format character of the Basic Multilingual Plane as this
        // device's Unicode tables class them, everything Kotlin or this app's list calls
        // whitespace — and about one character in every 251 of the rest. (All 63,488 characters
        // of the plane were asked once, on 2026-12-12: no disagreement, 25 dropped. That takes
        // the emulator three minutes, which is why it is not what runs every time.)
        val maybeWhitespace = setOf(
            Character.SPACE_SEPARATOR, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
            Character.CONTROL, Character.FORMAT,
        )
        val asked = (0x0000..0xFFFF).filter { codePoint ->
            codePoint !in 0xD800..0xDFFF && ( // surrogates are not characters
                codePoint <= 0x00FF ||
                    Character.getType(codePoint).toByte() in maybeWhitespace ||
                    Character.isWhitespace(codePoint) || Character.isSpaceChar(codePoint) ||
                    FieldLimits.isCoreWhitespace(codePoint) ||
                    codePoint % 251 == 0
                )
        }
        assertTrue("${asked.size} characters asked about", asked.size in 500..2_000)

        val disagreements = mutableListOf<String>()
        var dropped = 0
        for (codePoint in asked) {
            val character = String(Character.toChars(codePoint))
            val coreDropsIt = core(key = "JBSWY3DP" + character + "EHPK3PXP") == Core.Took
            if (coreDropsIt) dropped += 1
            if (coreDropsIt != FieldLimits.isCoreWhitespace(codePoint)) {
                disagreements += "U+%04X (core drops it: %b)".format(codePoint, coreDropsIt)
            }
        }
        assertEquals("characters the core and the count disagree on", emptyList<String>(), disagreements)
        assertEquals("the Unicode White_Space property has 25 characters, all in the BMP", 25, dropped)

        // The ones the two languages' own "is whitespace" disagree about, by name.
        for (codePoint in 0x001C..0x001F) {
            assertTrue(Character.isWhitespace(codePoint))
            assertFalse("U+%04X is whitespace to Kotlin and not to the core".format(codePoint), FieldLimits.isCoreWhitespace(codePoint))
        }
        assertFalse(Character.isWhitespace(0x0085))
        assertTrue("U+0085 is whitespace to the core and not to Kotlin", FieldLimits.isCoreWhitespace(0x0085))
        assertFalse("a zero-width space is not whitespace", FieldLimits.isCoreWhitespace(0x200B))

        // Beyond the BMP there is no whitespace; a sample.
        for (codePoint in listOf(0x10000, 0x1F44D, 0x1D7D8, 0xE0020, 0x10FFFF)) {
            val character = String(Character.toChars(codePoint))
            assertFalse(FieldLimits.isCoreWhitespace(codePoint))
            assertTrue(core(key = "JBSWY3DP" + character + "EHPK3PXP") is Core.RefusedForSomethingElse)
        }
        // The padding character is left out of the count for its own reason, not as whitespace.
        assertFalse(FieldLimits.isCoreWhitespace('='.code))
    }

    // --- Text that is not text ------------------------------------------------------------------------

    @Test
    fun halfAnEmoji_isNotSomethingTheCoreCanBeHanded_soTheFieldSaysSoInsteadOfOfferingToSaveIt() {
        val highHalf = "👍".substring(0, 1)
        val lowHalf = "👍".substring(1)
        assertTrue(FieldLimits.isWellFormed(""))
        assertTrue(FieldLimits.isWellFormed("plain"))
        assertTrue(FieldLimits.isWellFormed("👍 and 東"))
        assertFalse(FieldLimits.isWellFormed(highHalf))
        assertFalse(FieldLimits.isWellFormed(lowHalf))
        assertFalse(FieldLimits.isWellFormed("ab$highHalf"))
        assertFalse(FieldLimits.isWellFormed("${lowHalf}ab"))
        assertFalse("the two halves the wrong way round", FieldLimits.isWellFormed(lowHalf + highHalf))
        assertFalse(FieldLimits.isWellFormed("a${highHalf}b"))

        for (field in FieldLimits.Field.values()) {
            assertEquals(field.notText, FieldLimits.problem(field, "ab$highHalf"))
            assertTrue(field.notText.endsWith("Delete it and try again."))
        }

        // Why the field has to stop it: the generated binding refuses such a string before the
        // core is ever called, with an exception that is neither of the core's two.
        assertThrows(CharacterCodingException::class.java) { core(account = "ab$highHalf") }
        assertThrows(CharacterCodingException::class.java) { core(key = ordinaryKey + lowHalf) }
        // The same is true of every string handed to the core, not only of these fields — a
        // link opened from another app, for one. Those other ways in are not guarded yet.
        assertThrows(CharacterCodingException::class.java) {
            uniffi.ferrum_ffi.parseOtpauth("otpauth://totp/alice$highHalf?secret=$ordinaryKey")
        }
    }

    // --- An edit of a saved account -------------------------------------------------------------------

    @Test
    fun aFieldAnEditLeavesExactlyAsStored_isNotHeldToItsLimit_andOneItChanges_is() {
        val storedLong = "i".repeat(300)
        val issuer = FieldLimits.Field.ISSUER

        assertNull("unchanged", FieldLimits.problemWithEdit(issuer, storedLong, storedLong))
        assertNull("shortened to the limit", FieldLimits.problemWithEdit(issuer, "i".repeat(255), storedLong))
        assertEquals("changed, and still too long", issuer.tooLong, FieldLimits.problemWithEdit(issuer, "i".repeat(299), storedLong))
        assertEquals("changed by one character of case", issuer.tooLong, FieldLimits.problemWithEdit(issuer, "I" + "i".repeat(299), storedLong))
        assertNull("removed", FieldLimits.problemWithEdit(issuer, null, storedLong))
        assertNull("nothing there, nothing typed", FieldLimits.problemWithEdit(issuer, null, null))
        assertEquals("a new one, too long", issuer.tooLong, FieldLimits.problemWithEdit(issuer, storedLong, null))
        assertNull("an ordinary edit", FieldLimits.problemWithEdit(issuer, "New name", "Old name"))
    }

    // --- The core's own words -------------------------------------------------------------------------

    @Test
    fun onlyTheCoresExactText_isTakenForALengthRefusal() {
        for (field in FieldLimits.Field.values()) {
            assertEquals(field, FieldLimits.fieldRefusedByCore(field.coreRefusal))
            // Nothing that merely resembles it.
            assertNull(FieldLimits.fieldRefusedByCore(field.coreRefusal + " "))
            assertNull(FieldLimits.fieldRefusedByCore(field.coreRefusal + "."))
            assertNull(FieldLimits.fieldRefusedByCore(field.coreRefusal.uppercase()))
            assertNull(FieldLimits.fieldRefusedByCore("x: " + field.coreRefusal))
        }
        assertNull(FieldLimits.fieldRefusedByCore(""))
        assertNull(FieldLimits.fieldRefusedByCore("not a URL"))
    }
}
