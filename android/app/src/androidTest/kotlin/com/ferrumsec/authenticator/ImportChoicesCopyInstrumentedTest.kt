package com.ferrumsec.authenticator

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiConflictChoice
import uniffi.ferrum_ffi.FfiConflictField
import uniffi.ferrum_ffi.FfiConflictSettings
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiExportBlockReason
import uniffi.ferrum_ffi.FfiExportBlocker
import uniffi.ferrum_ffi.FfiImportConflict
import uniffi.ferrum_ffi.FfiImportForecast
import uniffi.ferrum_ffi.FfiImportWarning
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpType

/**
 * Every word on the choices screen, the rows it shows, the export-blocker notice and the Google
 * Authenticator callout — the plain functions the screens draw from. (What the real core hands
 * these functions is in `ImportChoicesInstrumentedTest` and `ExportBlockersInstrumentedTest`.)
 */
@RunWith(AndroidJUnit4::class)
class ImportChoicesCopyInstrumentedTest {

    private fun totp(digits: UInt = 6u, period: ULong = 30uL, algorithm: FfiAlgorithm = FfiAlgorithm.SHA1) =
        FfiConflictSettings(FfiOtpType.TOTP, algorithm, digits, periodSecs = period, counter = null)

    private fun hotp(counter: ULong, digits: UInt = 6u) =
        FfiConflictSettings(FfiOtpType.HOTP, FfiAlgorithm.SHA1, digits, periodSecs = null, counter = counter)

    private fun conflict(
        onPhone: FfiConflictSettings,
        inFile: FfiConflictSettings,
        differs: List<FfiConflictField>,
        fileNote: String? = null,
        issuer: String? = "Demo Cloud",
        account: String = "alex-dev",
    ) = FfiImportConflict("id-1", issuer, account, onPhone, inFile, differs, fileNote)

    /** The phone's entry of the account a question is about, as the list holds it. */
    private fun onPhone(note: String? = null, issuer: String? = "Demo Cloud", account: String = "alex-dev") = FfiEntry(
        id = "id-1", otpType = FfiOtpType.TOTP, issuer = issuer, account = account, algorithm = FfiAlgorithm.SHA1,
        digits = 6u, periodSecs = 30uL, counter = null, note = note, favorite = false, sort = 0L, createdAt = 0L, updatedAt = 0L,
    )

    // ---- The fixed words ----------------------------------------------------------------------------

    @Test
    fun theScreensFixedWords() {
        assertEquals("Choose which to keep", ImportChoicesCopy.TITLE)
        assertEquals("Set all", ImportChoicesCopy.SET_ALL)
        assertEquals("This phone", ImportChoicesCopy.choiceLabel(FfiConflictChoice.KEEP_PHONE))
        assertEquals("The file", ImportChoicesCopy.choiceLabel(FfiConflictChoice.USE_FILE))
        assertEquals("Keep both", ImportChoicesCopy.choiceLabel(FfiConflictChoice.KEEP_BOTH))
        assertEquals("Import", ImportChoicesCopy.IMPORT)
        assertEquals("Nothing changes until you import.", ImportChoicesCopy.NOTHING_CHANGES)
        assertEquals("This import was interrupted. Import the file again.", ImportChoicesCopy.INTERRUPTED)
        assertEquals("Nothing was imported.", ImportChoicesCopy.NOTHING_IMPORTED)
        // The order the three are offered in, on every card and in "Set all".
        assertEquals(
            listOf(FfiConflictChoice.KEEP_PHONE, FfiConflictChoice.USE_FILE, FfiConflictChoice.KEEP_BOTH),
            FfiConflictChoice.values().toList(),
        )
    }

    @Test
    fun theSubtitle_forOneAndForMany() {
        assertEquals(
            "1 account in this file is already on this phone, with different settings.",
            ImportChoicesCopy.subtitle(1),
        )
        assertEquals(
            "2 accounts in this file are already on this phone, with different settings.",
            ImportChoicesCopy.subtitle(2),
        )
        assertEquals(
            "312 accounts in this file are already on this phone, with different settings.",
            ImportChoicesCopy.subtitle(312),
        )
    }

    // ---- The forecast -------------------------------------------------------------------------------

    @Test
    fun theForecast_inAllItsForms() {
        fun said(add: Int, skip: Int) = ImportChoicesCopy.forecast(FfiImportForecast(add.toUInt(), skip.toUInt()))

        // Nothing else in the file: no first line at all.
        assertNull(said(0, 0))
        // One thing only: a sentence of its own, for one account and for several.
        assertEquals("1 other account in this file will be added.", said(1, 0))
        assertEquals("9 other accounts in this file will be added.", said(9, 0))
        assertEquals("1 other account in this file will be skipped.", said(0, 1))
        assertEquals("4 other accounts in this file will be skipped.", said(0, 4))
        // Both: a list, whose first part carries "will be".
        assertEquals("Other accounts in this file: 9 will be added, 4 skipped.", said(9, 4))
        assertEquals("Other accounts in this file: 1 will be added, 1 skipped.", said(1, 1))
    }

    // ---- The rows: what `differs` names, and nothing else ----------------------------------------------

    @Test
    fun everyFieldTheCoreCanName_hasARowOfItsOwn_underTheWordsTheAppAlreadyUses() {
        // The row builder is one `when` over the core's enum with no `else`, so a field the core
        // adds does not compile until it has a row. This pins the labels of the ones there are.
        val labels = FfiConflictField.values().map { field ->
            ImportChoicesCopy.rows(
                conflict(onPhone = totp(), inFile = hotp(counter = 1uL), differs = listOf(field), fileNote = "a note"),
                onPhone(),
            ).single().label
        }
        assertEquals(listOf("Issuer", "Account", "Type", "Algorithm", "Digits", "Period", "Counter", "Note"), labels)
    }

    @Test
    fun whereTheNamesDiffer_theRowsShowThePhonesAgainstTheFiles_andTheCardIsHeadedByThePhones() {
        // Two copies of one entry, renamed on the phone since the file was written. The question
        // carries the file's names; the phone's are on the phone's entry.
        val card = ImportChoicesCopy.card(
            conflict(
                onPhone = totp(digits = 6u), inFile = totp(digits = 8u),
                differs = listOf(FfiConflictField.ISSUER, FfiConflictField.ACCOUNT, FfiConflictField.DIGITS),
                issuer = "Old Name", account = "old-account",
            ),
            onPhone(issuer = "New Name", account = "new-account"),
        )
        assertEquals(
            listOf(
                ConflictRow("Issuer", "New Name", "Old Name", freeText = true),
                ConflictRow("Account", "new-account", "old-account", freeText = true),
                ConflictRow("Digits", "6", "8"),
            ),
            card.rows,
        )
        assertEquals("New Name", card.title)
        assertEquals("new-account", card.account)
        assertEquals(
            "New Name, new-account. Issuer: this phone New Name, the file Old Name. " +
                "Account: this phone new-account, the file old-account. Digits: this phone 6, the file 8.",
            card.spoken,
        )

        // A phone entry with no issuer — absent or empty — says "None", as a note does.
        for (none in listOf(null, "")) {
            assertEquals(
                listOf(ConflictRow("Issuer", "None", "Old Name", phoneHasNone = true, freeText = true)),
                ImportChoicesCopy.rows(
                    conflict(onPhone = totp(), inFile = totp(), differs = listOf(FfiConflictField.ISSUER), issuer = "Old Name"),
                    onPhone(issuer = none),
                ),
            )
        }
    }

    @Test
    fun aRowIsShownForEachFieldInDiffers_inThatOrder_andForNoOther() {
        // The two sides differ in digits, period AND algorithm — and the core says only two of
        // them are on offer, in this order. The screen shows those two.
        val rows = ImportChoicesCopy.rows(
            conflict(
                onPhone = totp(digits = 6u, period = 30uL, algorithm = FfiAlgorithm.SHA1),
                inFile = totp(digits = 8u, period = 60uL, algorithm = FfiAlgorithm.SHA256),
                differs = listOf(FfiConflictField.PERIOD, FfiConflictField.DIGITS),
            ),
            onPhone(note = "a note the phone has"),
        )
        assertEquals(
            listOf(ConflictRow("Period", "30 s", "60 s"), ConflictRow("Digits", "6", "8")),
            rows,
        )
    }

    @Test
    fun aCounterInTheFileThatIsBehind_isNotARow_becauseItIsNotInDiffers() {
        // The file's counter (2) is not the phone's (5), and is not on offer: nothing winds a
        // counter back. A shell that compared the two sides itself would show it.
        val rows = ImportChoicesCopy.rows(
            conflict(onPhone = hotp(counter = 5uL, digits = 6u), inFile = hotp(counter = 2uL, digits = 8u), differs = listOf(FfiConflictField.DIGITS)),
            onPhone(),
        )
        assertEquals(listOf(ConflictRow("Digits", "6", "8")), rows)
        assertFalse(rows.any { it.label == "Counter" })
    }

    @Test
    fun aCounterThatIsAhead_isARow_withBothNumbers() {
        val rows = ImportChoicesCopy.rows(
            conflict(onPhone = hotp(counter = 5uL), inFile = hotp(counter = 12uL), differs = listOf(FfiConflictField.COUNTER)),
            onPhone(),
        )
        assertEquals(listOf(ConflictRow("Counter", "5", "12")), rows)
    }

    @Test
    fun aChangeOfType_showsTypePeriodAndCounter_withADashForTheSideThatHasNone() {
        val rows = ImportChoicesCopy.rows(
            conflict(
                onPhone = totp(),
                inFile = hotp(counter = 7uL),
                differs = listOf(FfiConflictField.OTP_TYPE, FfiConflictField.PERIOD, FfiConflictField.COUNTER),
            ),
            onPhone(),
        )
        assertEquals(
            listOf(
                // The words the manual-entry screen uses for the two types.
                ConflictRow("Type", "Time-based (TOTP)", "Counter-based (HOTP)"),
                ConflictRow("Period", "30 s", "—", fileHasNone = true),
                ConflictRow("Counter", "—", "7", phoneHasNone = true),
            ),
            rows,
        )
    }

    @Test
    fun anAlgorithmRow_namesTheAlgorithmsAsEveryScreenDoes() {
        // One name for each, wherever a person sees one: the hyphenated one.
        assertEquals(listOf("SHA-1", "SHA-256", "SHA-512"), FfiAlgorithm.values().map { it.displayName })

        val rows = ImportChoicesCopy.rows(
            conflict(onPhone = totp(algorithm = FfiAlgorithm.SHA1), inFile = totp(algorithm = FfiAlgorithm.SHA512), differs = listOf(FfiConflictField.ALGORITHM)),
            onPhone(),
        )
        assertEquals(listOf(ConflictRow("Algorithm", "SHA-1", "SHA-512")), rows)
    }

    @Test
    fun aNoteRow_takesThePhonesNoteFromTheEntryAndTheFilesFromTheConflict() {
        val asked = conflict(onPhone = totp(), inFile = totp(), differs = listOf(FfiConflictField.NOTE), fileNote = "Work VPN")

        // A phone entry with no note — absent or empty — says "None". So does one the list no
        // longer holds.
        for (phone in listOf(onPhone(note = null), onPhone(note = ""), null)) {
            assertEquals(
                listOf(ConflictRow("Note", "None", "Work VPN", phoneHasNone = true, freeText = true)),
                ImportChoicesCopy.rows(asked, phone),
            )
        }
        assertEquals(
            listOf(ConflictRow("Note", "Home router", "Work VPN", freeText = true)),
            ImportChoicesCopy.rows(asked, onPhone(note = "Home router")),
        )
    }

    @Test
    fun aNoteIsNotARow_whenDiffersDoesNotNameIt_whateverTheTwoSidesHold() {
        // The phone has a note and the file's entry none: the core does not offer that, so
        // the note is not shown — only what it did name.
        val rows = ImportChoicesCopy.rows(
            conflict(onPhone = totp(digits = 6u), inFile = totp(digits = 8u), differs = listOf(FfiConflictField.DIGITS), fileNote = null),
            onPhone(note = "only on the phone"),
        )
        assertEquals(listOf(ConflictRow("Digits", "6", "8")), rows)
    }

    // ---- A card ----------------------------------------------------------------------------------------

    @Test
    fun aCard_namesTheAccountAsTheCodeListDoes_andReadsAsOneSentence() {
        val card = ImportChoicesCopy.card(
            conflict(
                onPhone = totp(digits = 6u),
                inFile = totp(digits = 8u),
                differs = listOf(FfiConflictField.DIGITS, FfiConflictField.NOTE),
                fileNote = "Work VPN",
            ),
            onPhone(),
        )
        assertEquals("Demo Cloud", card.title)
        assertEquals("alex-dev", card.account)
        assertEquals("Demo Cloud", card.avatarLabel)
        assertEquals(
            "Demo Cloud, alex-dev. Digits: this phone 6, the file 8. Note: this phone None, the file Work VPN.",
            card.spoken,
        )

        // No issuer: the account name heads the card, as on the code list, and is said once.
        val bare = ImportChoicesCopy.card(
            conflict(onPhone = totp(period = 30uL), inFile = totp(period = 60uL), differs = listOf(FfiConflictField.PERIOD), issuer = null, account = "ops@northwind.example"),
            onPhone(issuer = null, account = "ops@northwind.example"),
        )
        assertEquals("ops@northwind.example", bare.title)
        assertEquals("ops@northwind.example", bare.avatarLabel)
        assertEquals("ops@northwind.example. Period: this phone 30 s, the file 60 s.", bare.spoken)

        // A side with no value is said as "none", not as a dash.
        val typed = ImportChoicesCopy.card(
            conflict(onPhone = totp(), inFile = hotp(counter = 7uL), differs = listOf(FfiConflictField.OTP_TYPE, FfiConflictField.PERIOD, FfiConflictField.COUNTER)),
            onPhone(),
        )
        assertTrue(typed.spoken, typed.spoken.endsWith("Period: this phone 30 s, the file none. Counter: this phone none, the file 7."))
    }

    @Test
    fun aCardsHeader_isThePhonesEntry_andTheQuestionsOwnNamesOnlyIfThatEntryIsNotInTheList() {
        // The names a question carries are the file's. Where they are not the phone's (the
        // account was renamed on one side), the card is headed by what the user knows it as
        // here: the phone's entry, found by the question's entry id.
        val asked = conflict(
            onPhone = totp(digits = 6u), inFile = totp(digits = 8u), differs = listOf(FfiConflictField.DIGITS),
            issuer = "Name In The File", account = "account-in-the-file",
        )
        val headedByThePhone = ImportChoicesCopy.card(asked, onPhone(issuer = "Name On The Phone", account = "account-on-the-phone"))
        assertEquals("Name On The Phone", headedByThePhone.title)
        assertEquals("account-on-the-phone", headedByThePhone.account)
        assertEquals("Name On The Phone", headedByThePhone.avatarLabel)
        assertEquals("Name On The Phone, account-on-the-phone. Digits: this phone 6, the file 8.", headedByThePhone.spoken)

        // A phone entry with no issuer is headed by its account name, whatever the file calls it.
        assertEquals("account-on-the-phone", ImportChoicesCopy.card(asked, onPhone(issuer = null, account = "account-on-the-phone")).title)

        // The entry is not in the list any more: the question's own names, rather than none.
        val fallback = ImportChoicesCopy.card(asked, null)
        assertEquals("Name In The File", fallback.title)
        assertEquals("account-in-the-file", fallback.account)
    }

    @Test
    fun nothingThatHoldsANameOrANote_printsIt() {
        val card = ImportChoicesCopy.card(
            conflict(
                onPhone = totp(), inFile = totp(), differs = listOf(FfiConflictField.NOTE),
                fileNote = "recovery code 2222", issuer = "Private Issuer", account = "private-account",
            ),
            onPhone(note = "recovery code 1111", issuer = "Private Issuer", account = "private-account"),
        )
        val left = listOf(FfiImportWarning("entry 3 (\"Private Issuer: private-account\")", "the note is longer than 4,096 characters"))
        val extras = ImportExtras.FerrumVault(total = 2u, skipped = left)
        val report = FfiMergeReport(added = 1u, updated = 0u, skipped = 0u)
        val notice = ExportBlockers.notice(
            listOf(FfiExportBlocker("id-1", listOf(FfiExportBlockReason.NOTE_TOO_LONG))),
            listOf(onPhone(issuer = "Private Issuer", account = "private-account")),
        )!!
        val printed = listOf<Any>(
            card, card.rows, card.rows.single(), extras, extras.outcome(report)!!,
            ImportChoicesEnded.Imported(ImportOrigin.IMPORT_SCREEN, report, extras), notice, notice.lines, notice.lines.single(),
        ).joinToString(" | ") { it.toString() }
        for (private in listOf("Private", "private", "recovery", "1111", "2222")) {
            assertFalse("\"$private\" is printed: $printed", printed.contains(private))
        }
        // What they do say is enough to tell them apart in a failure message.
        assertEquals("ConflictCard(1 rows)", card.toString())
        assertEquals("ConflictRow(Note)", card.rows.single().toString())
        assertEquals("ImportOutcome.FerrumVault(added=1, updated=0, skipped=0)", extras.outcome(report).toString())
        // The screen is still given all of it.
        assertEquals("recovery code 1111", card.rows.single().onPhone)
        assertEquals("Private Issuer", notice.lines.single().name)
    }

    // ---- What the result needs from the first call --------------------------------------------------------

    @Test
    fun theResultAfterTheQuestions_isBuiltFromTheReportAndTheFirstCallsExtras() {
        val report = FfiMergeReport(added = 2u, updated = 1u, skipped = 1u)
        val left = listOf(FfiImportWarning("entry 3 (\"Example: carol\")", "the note is longer than 4,096 characters"))

        // A Ferrum vault file's left-out entries are rows beside the report, shown as another
        // app's are — and are not in the report's own `skipped`.
        val vault = ImportExtras.FerrumVault(total = 5u, skipped = left).outcome(report) as ImportOutcome.FerrumVault
        assertEquals(report, vault.report)
        assertEquals(5u, vault.total)
        assertEquals(left, vault.skipped)
        assertEquals("1 of 5 records could not be imported:", ImportResultFormatting.skippedCountSummary(vault.skipped.size, vault.total))
        assertEquals(
            "entry 3 (\"Example: carol\"): the note is longer than 4,096 characters",
            ImportResultFormatting.skippedWarningDescription(vault.skipped.single()),
        )

        val other = ImportExtras.ThirdParty(total = 5u, skipped = left, source = ThirdPartySource.AEGIS).outcome(report)
        assertEquals(ImportOutcome.ThirdParty(report, 5u, left, ThirdPartySource.AEGIS), other)

        // One Google code is added to the scanner's running totals, not shown on its own.
        assertNull(ImportExtras.GoogleBatch(unsupported = 1u, batchIndex = 0u, batchSize = 2u).outcome(report))
    }

    // ---- Google Authenticator: what "unsupported" now means --------------------------------------------------

    @Test
    fun theGoogleCallout_saysCouldNotBeImported_notUnsupportedAlgorithm() {
        assertNull(ImportResultFormatting.unsupportedCalloutOrNull(0u))
        assertEquals("1 account could not be imported.", ImportResultFormatting.unsupportedCalloutOrNull(1u))
        assertEquals("3 accounts could not be imported.", ImportResultFormatting.unsupportedCalloutOrNull(3u))
        assertFalse(ImportResultFormatting.unsupportedCalloutOrNull(3u)!!.contains("algorithm"))
        // The scanner shows it for the running total over every code scanned so far, too: it
        // does not say "in this code".
        assertFalse(ImportResultFormatting.unsupportedCalloutOrNull(3u)!!.contains("code"))
    }

    // ---- The export-blocker notice ---------------------------------------------------------------------------

    private fun entry(id: String, issuer: String?, account: String) = FfiEntry(
        id = id, otpType = FfiOtpType.TOTP, issuer = issuer, account = account, algorithm = FfiAlgorithm.SHA1,
        digits = 6u, periodSecs = 30uL, counter = null, note = null, favorite = false, sort = 0L, createdAt = 0L, updatedAt = 0L,
    )

    @Test
    fun oneBlockedAccount_isNamedWithItsReasons_andToldHowToPutItRight() {
        val notice = ExportBlockers.notice(
            listOf(FfiExportBlocker("a", listOf(FfiExportBlockReason.ISSUER_TOO_LONG, FfiExportBlockReason.NOTE_TOO_LONG))),
            listOf(entry("z", "Other", "someone"), entry("a", "Demo Cloud", "alex-dev")),
        )!!
        assertEquals(
            "Ferrum can't export yet. 1 account holds something too long to export:\n" +
                "Demo Cloud: issuer over 255 characters, note over 4,096 characters\n" +
                "Shorten it in Edit account, then export again.",
            notice.asText,
        )
    }

    @Test
    fun everyReasonHasItsWords_andOnlyTheThreeAnEditCanFix_bringTheHint() {
        assertEquals("issuer over 255 characters", ExportBlockers.reason(FfiExportBlockReason.ISSUER_TOO_LONG))
        assertEquals("account name over 255 characters", ExportBlockers.reason(FfiExportBlockReason.ACCOUNT_TOO_LONG))
        assertEquals("note over 4,096 characters", ExportBlockers.reason(FfiExportBlockReason.NOTE_TOO_LONG))
        assertEquals("setup key too long", ExportBlockers.reason(FfiExportBlockReason.SECRET_TOO_LONG))
        assertEquals("too much data from a newer version of Ferrum", ExportBlockers.reason(FfiExportBlockReason.TOO_MUCH_UNKNOWN_DATA))

        val entries = listOf(entry("a", "Demo Cloud", "alex-dev"))
        for (fixable in listOf(FfiExportBlockReason.ISSUER_TOO_LONG, FfiExportBlockReason.ACCOUNT_TOO_LONG, FfiExportBlockReason.NOTE_TOO_LONG)) {
            assertEquals(ExportBlockers.SHORTEN_HINT, ExportBlockers.notice(listOf(FfiExportBlocker("a", listOf(fixable))), entries)!!.hint)
        }
        // A setup key cannot be edited, and data from a newer version cannot be shortened here.
        for (notFixable in listOf(FfiExportBlockReason.SECRET_TOO_LONG, FfiExportBlockReason.TOO_MUCH_UNKNOWN_DATA)) {
            assertNull(ExportBlockers.notice(listOf(FfiExportBlocker("a", listOf(notFixable))), entries)!!.hint)
        }
    }

    @Test
    fun atMostFiveAccountsAreNamed_theRestCounted_andAnIdThatIsNotInTheListIsAnAccount() {
        val entries = (1..8).map { entry("id$it", "Issuer $it", "user$it") }.reversed() // not the blockers' order
        val blockers = (1..7).map { FfiExportBlocker("id$it", listOf(FfiExportBlockReason.ACCOUNT_TOO_LONG)) } +
            FfiExportBlocker("gone", listOf(FfiExportBlockReason.SECRET_TOO_LONG))
        val notice = ExportBlockers.notice(blockers, entries)!!

        assertEquals("Ferrum can't export yet. 8 accounts hold something too long to export:", notice.header)
        assertEquals((1..5).map { "Issuer $it" }, notice.lines.map { it.name })
        assertEquals("and 3 more", notice.more)
        // The hint is about every account in the way, named or only counted.
        assertEquals(ExportBlockers.SHORTEN_HINT, notice.hint)

        val unknown = ExportBlockers.notice(listOf(FfiExportBlocker("gone", listOf(FfiExportBlockReason.SECRET_TOO_LONG))), entries)!!
        assertEquals(listOf(ExportBlockers.Line("An account", "setup key too long")), unknown.lines)
        assertNull(unknown.more)
        assertNull(unknown.hint)

        assertNull("no blockers, no notice", ExportBlockers.notice(emptyList(), entries))
        assertEquals("Ferrum couldn't write this backup.", ExportBlockers.GENERAL)
    }

    @Test
    fun anAccountIsNamedAsTheCodeListHeadsItsRow() {
        assertEquals("Demo Cloud", ExportBlockers.displayName(entry("a", "Demo Cloud", "alex-dev")))
        assertEquals("alex-dev", ExportBlockers.displayName(entry("a", null, "alex-dev")))
        assertEquals("alex-dev", ExportBlockers.displayName(entry("a", "", "alex-dev")))
        // The name is passed on whole — it is the screen that gives it one line and cuts it.
        val long = "i".repeat(300)
        assertEquals(long, ExportBlockers.displayName(entry("a", long, "alex-dev")))
    }
}
