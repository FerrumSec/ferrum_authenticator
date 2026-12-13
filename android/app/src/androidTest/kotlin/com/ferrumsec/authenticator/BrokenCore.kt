package com.ferrumsec.authenticator

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import uniffi.ferrum_ffi.FfiAlgorithm
import uniffi.ferrum_ffi.FfiCode
import uniffi.ferrum_ffi.FfiCodeParams
import uniffi.ferrum_ffi.FfiConflictChoice
import uniffi.ferrum_ffi.FfiCxfExportResult
import uniffi.ferrum_ffi.FfiEntry
import uniffi.ferrum_ffi.FfiEntryDraft
import uniffi.ferrum_ffi.FfiExportBlocker
import uniffi.ferrum_ffi.FfiFerrumVaultImportResult
import uniffi.ferrum_ffi.FfiGoogleMigrationImportResult
import uniffi.ferrum_ffi.FfiMergeReport
import uniffi.ferrum_ffi.FfiOtpType
import uniffi.ferrum_ffi.FfiPassphraseStrength
import uniffi.ferrum_ffi.FfiPlainListImportResult
import uniffi.ferrum_ffi.FfiThirdPartyImportResult
import uniffi.ferrum_ffi.InternalException
import uniffi.ferrum_ffi.VaultHandle
import uniffi.ferrum_ffi.VaultHandleInterface

/**
 * A panic in the core, as it reaches the shell: the binding's own `InternalException`, whose
 * message is the panic's text.
 *
 * The real core cannot be asked to panic, so the doubles below raise the binding's exception
 * where the core would. [TEXT] stands for whatever the core might have had in hand when it gave
 * up — here an account's name and a setup key, with a marker that is nowhere else in the app —
 * and every test that uses it holds that nothing shows it, keeps it or logs it.
 */
internal object Panic {
    const val MARKER = "ferrum-panic-marker-7f3a91"
    const val TEXT = "panicked at core/vault/src/lib.rs:1905:9: $MARKER alice@example.com JBSWY3DPEHPK3PXP"

    fun raise(): Nothing = throw InternalException(TEXT)

    /** Everything an exception can be made to say, for a test to look through. */
    fun everythingSaidBy(thrown: Throwable): String = buildString {
        var link: Throwable? = thrown
        while (link != null) {
            appendLine(link.message)
            appendLine(link.localizedMessage)
            appendLine(link.toString())
            appendLine(link.stackTraceToString())
            link.suppressed.forEach { appendLine(it.stackTraceToString()) }
            link = link.cause
        }
    }
}

/**
 * A real vault, any of whose calls can be made to break off the way the binding itself breaks
 * off — before the core is reached ([broken]) or after it has done what was asked and before
 * its answer is handed back ([brokenAfterwards]: the change is saved, and nobody is told).
 * Everything else is the real core. Names are the methods' Kotlin names.
 */
internal class BreakableVault(path: String, key: ByteArray) : VaultHandle(path, key) {

    val broken: MutableSet<String> = ConcurrentHashMap.newKeySet()
    val brokenAfterwards: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Every call that reached this handle, in order. */
    val calls = CopyOnWriteArrayList<String>()

    private inline fun <T> unlessBroken(name: String, call: () -> T): T {
        calls += name
        if (name in broken) Panic.raise()
        val answer = call()
        if (name in brokenAfterwards) Panic.raise()
        return answer
    }

    override fun addEntry(draft: FfiEntryDraft): FfiEntry = unlessBroken("addEntry") { super.addEntry(draft) }
    override fun findDuplicate(draft: FfiEntryDraft): FfiEntry? = unlessBroken("findDuplicate") { super.findDuplicate(draft) }
    override fun updateEntry(id: String, issuer: String?, account: String, note: String?): FfiEntry =
        unlessBroken("updateEntry") { super.updateEntry(id, issuer, account, note) }
    override fun listEntries(): List<FfiEntry> = unlessBroken("listEntries") { super.listEntries() }
    override fun deleteEntry(id: String) = unlessBroken("deleteEntry") { super.deleteEntry(id) }
    override fun setFavorite(id: String, favorite: Boolean): FfiEntry = unlessBroken("setFavorite") { super.setFavorite(id, favorite) }
    override fun reorder(orderedIds: List<String>) = unlessBroken("reorder") { super.reorder(orderedIds) }
    override fun entryOtpauthUri(id: String): String = unlessBroken("entryOtpauthUri") { super.entryOtpauthUri(id) }
    override fun currentCode(entryId: String): FfiCode = unlessBroken("currentCode") { super.currentCode(entryId) }
    override fun nextCode(entryId: String): FfiCode = unlessBroken("nextCode") { super.nextCode(entryId) }
    override fun generateHotpCode(entryId: String): FfiCode = unlessBroken("generateHotpCode") { super.generateHotpCode(entryId) }
    override fun exportToPassphrase(passphrase: String): ByteArray = unlessBroken("exportToPassphrase") { super.exportToPassphrase(passphrase) }
    override fun entriesBlockingExport(): List<FfiExportBlocker> = unlessBroken("entriesBlockingExport") { super.entriesBlockingExport() }
    override fun exportOtpauthList(): String = unlessBroken("exportOtpauthList") { super.exportOtpauthList() }
    override fun exportCxf(): FfiCxfExportResult = unlessBroken("exportCxf") { super.exportCxf() }
    override fun hasChangedSince(unixTime: Long): Boolean = unlessBroken("hasChangedSince") { super.hasChangedSince(unixTime) }
    override fun importFerrumvault(bytes: ByteArray, passphrase: String): FfiFerrumVaultImportResult =
        unlessBroken("importFerrumvault") { super.importFerrumvault(bytes, passphrase) }
    override fun importGoogleMigration(migrationUri: String): FfiGoogleMigrationImportResult =
        unlessBroken("importGoogleMigration") { super.importGoogleMigration(migrationUri) }
    override fun importPlainOtpauthList(text: String): FfiPlainListImportResult =
        unlessBroken("importPlainOtpauthList") { super.importPlainOtpauthList(text) }
    override fun importEnte(text: String): FfiPlainListImportResult = unlessBroken("importEnte") { super.importEnte(text) }
    override fun importCxf(text: String): FfiThirdPartyImportResult = unlessBroken("importCxf") { super.importCxf(text) }
    override fun importAegis(text: String): FfiThirdPartyImportResult = unlessBroken("importAegis") { super.importAegis(text) }
    override fun importTwofas(text: String): FfiThirdPartyImportResult = unlessBroken("importTwofas") { super.importTwofas(text) }
    override fun importProton(text: String): FfiThirdPartyImportResult = unlessBroken("importProton") { super.importProton(text) }
    override fun resolveImport(importId: ULong, choices: List<FfiConflictChoice>): FfiMergeReport =
        unlessBroken("resolveImport") { super.resolveImport(importId, choices) }
    override fun cancelImport(importId: ULong) = unlessBroken("cancelImport") { super.cancelImport(importId) }
}

/**
 * A core that breaks every call off: nothing behind it at all. Written out method by method, so
 * that a method the handle gains does not compile here until it, too, breaks off — and
 * `CoreBrokenOffInstrumentedTest` then finds it by reflection.
 */
internal object CoreThatBreaksEveryCallOff : VaultHandleInterface {
    override fun addEntry(draft: FfiEntryDraft): FfiEntry = Panic.raise()
    override fun cancelImport(importId: ULong): Unit = Panic.raise()
    override fun currentCode(entryId: String): FfiCode = Panic.raise()
    override fun deleteEntry(id: String): Unit = Panic.raise()
    override fun entriesBlockingExport(): List<FfiExportBlocker> = Panic.raise()
    override fun entryOtpauthUri(id: String): String = Panic.raise()
    override fun exportCxf(): FfiCxfExportResult = Panic.raise()
    override fun exportOtpauthList(): String = Panic.raise()
    override fun exportToPassphrase(passphrase: String): ByteArray = Panic.raise()
    override fun findDuplicate(draft: FfiEntryDraft): FfiEntry? = Panic.raise()
    override fun generateHotpCode(entryId: String): FfiCode = Panic.raise()
    override fun hasChangedSince(unixTime: Long): Boolean = Panic.raise()
    override fun importAegis(text: String): FfiThirdPartyImportResult = Panic.raise()
    override fun importCxf(text: String): FfiThirdPartyImportResult = Panic.raise()
    override fun importEnte(text: String): FfiPlainListImportResult = Panic.raise()
    override fun importFerrumvault(bytes: ByteArray, passphrase: String): FfiFerrumVaultImportResult = Panic.raise()
    override fun importGoogleMigration(migrationUri: String): FfiGoogleMigrationImportResult = Panic.raise()
    override fun importPlainOtpauthList(text: String): FfiPlainListImportResult = Panic.raise()
    override fun importProton(text: String): FfiThirdPartyImportResult = Panic.raise()
    override fun importTwofas(text: String): FfiThirdPartyImportResult = Panic.raise()
    override fun listEntries(): List<FfiEntry> = Panic.raise()
    override fun lock(): Unit = Panic.raise()
    override fun nextCode(entryId: String): FfiCode = Panic.raise()
    override fun reorder(orderedIds: List<String>): Unit = Panic.raise()
    override fun resolveImport(importId: ULong, choices: List<FfiConflictChoice>): FfiMergeReport = Panic.raise()
    override fun setFavorite(id: String, favorite: Boolean): FfiEntry = Panic.raise()
    override fun updateEntry(id: String, issuer: String?, account: String, note: String?): FfiEntry = Panic.raise()
}

/**
 * The one way to put other functions in the place of the binding's free functions: `Core` keeps
 * them in a private property, which nothing in the app can name (the compiler sees to that) and
 * which the app's own code may not reach by reflection either (`checkSeedHandling`). A test is
 * not the app's code.
 */
internal object CoreFreeFunctions {
    private val place = Core::class.java.getDeclaredField("functions").apply { isAccessible = true }
    private val theBindings: Any = place.get(Core)

    fun replaceWith(others: CoreFunctions) = place.set(Core, others)

    /** The binding's own again. Every test that replaced them calls this when it is done. */
    fun restore() = place.set(Core, theBindings)
}

/** The core's free functions, each breaking off — what a test puts in their place ([CoreFreeFunctions]). */
internal object FreeFunctionsThatBreakOff : CoreFunctions {
    override fun parseOtpauth(link: String): FfiEntryDraft = Panic.raise()

    override fun validateManualEntry(
        otpType: FfiOtpType,
        issuer: String?,
        account: String,
        setupKey: String,
        algorithm: FfiAlgorithm,
        digits: UInt,
        periodSecs: ULong?,
        counter: ULong?,
    ): FfiEntryDraft = Panic.raise()

    override fun passphraseStrength(passphrase: String): FfiPassphraseStrength = Panic.raise()

    override fun generate(params: FfiCodeParams, unixSeconds: ULong): FfiCode = Panic.raise()
}
