package com.ferrumsec.authenticator

import uniffi.ferrum_ffi.FfiImportOutcome
import uniffi.ferrum_ffi.FfiMergeReport

/**
 * The report of an import that went straight in — for the tests that are about something else
 * and expect no question. An import that asked instead fails the test, saying so.
 */
internal val FfiImportOutcome.imported: FfiMergeReport
    get() = when (this) {
        is FfiImportOutcome.Imported -> report
        is FfiImportOutcome.NeedsChoices ->
            throw AssertionError("the import asked about ${conflicts.size} accounts instead of importing")
    }

/** The questions of an import that asked — or a failed test, if it went straight in. */
internal val FfiImportOutcome.asked: FfiImportOutcome.NeedsChoices
    get() = this as? FfiImportOutcome.NeedsChoices
        ?: throw AssertionError("the import went straight in instead of asking: $this")
