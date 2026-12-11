package com.ferrumsec.authenticator

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.provider.MediaStore
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [ExportFileWriter]: a backup that wasn't written must never be reported as written (FR-EX-2).
 * The export screens used to ignore both a `null` stream and any exception, then record "backed
 * up today" and hide the reminder banner over a zero-byte file. And a write that "succeeded" is
 * still not a backup unless the document now holds exactly the export — which, on Android 10+,
 * a plain mode-"w" write over an existing longer file does not give you.
 */
@RunWith(AndroidJUnit4::class)
class ExportFileWriterInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val scratchDir = File(context.cacheDir, "export-writer-test")
    private val payload = "ferrum export bytes".toByteArray()
    private val insertedDocuments = mutableListOf<Uri>()

    @After
    fun tearDown() {
        scratchDir.deleteRecursively()
        insertedDocuments.forEach { runCatching { context.contentResolver.delete(it, null, null) } }
    }

    /** A destination that behaves: what is written is what is read back. */
    private class InMemoryDocument {
        var content = ByteArray(0)
        fun truncatingStream(): OutputStream = object : ByteArrayOutputStream() {
            override fun close() {
                content = toByteArray()
            }
        }

        fun read(): InputStream = ByteArrayInputStream(content)
    }

    // --- Outcomes of the write itself -----------------------------------------------------------

    @Test
    fun aCleanWrite_thatReadsBackIdentical_isSuccess() {
        val document = InMemoryDocument()

        assertTrue(ExportFileWriter.write(payload, document::truncatingStream, document::read))
        assertArrayEquals(payload, document.content)
    }

    @Test
    fun aProviderThatReturnsNoStream_isAFailure() {
        assertFalse(
            "openOutputStream() returning null means nothing was written",
            ExportFileWriter.write(payload, openForWrite = { null }, openForReadBack = { ByteArrayInputStream(payload) }),
        )
    }

    @Test
    fun anExceptionOpeningTheStream_isAFailure_notACrash() {
        val readBack = { ByteArrayInputStream(payload) }
        assertFalse(ExportFileWriter.write(payload, { throw FileNotFoundException("no such document") }, readBack))
        assertFalse(ExportFileWriter.write(payload, { throw SecurityException("permission revoked") }, readBack))
    }

    @Test
    fun anExceptionWhileWriting_isAFailure() {
        val failing = object : OutputStream() {
            override fun write(b: Int) {
                throw IOException("No space left on device")
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                throw IOException("No space left on device")
            }
        }
        assertFalse(ExportFileWriter.write(payload, { failing }, { ByteArrayInputStream(payload) }))
    }

    @Test
    fun anExceptionOnlyAtClose_isStillAFailure() {
        // A full disk or a remote provider often accepts write() into a buffer and only fails
        // when the stream is flushed or closed. That is still not a backup.
        val failsAtClose = object : ByteArrayOutputStream() {
            override fun close() {
                throw IOException("flush failed")
            }
        }
        assertFalse(ExportFileWriter.write(payload, { failsAtClose }, { ByteArrayInputStream(payload) }))
    }

    @Test
    fun theStreamIsClosed_onSuccess_andAfterAFailedWrite() {
        var closedAfterSuccess = false
        ExportFileWriter.write(
            payload,
            openForWrite = {
                object : ByteArrayOutputStream() {
                    override fun close() {
                        closedAfterSuccess = true
                    }
                }
            },
            openForReadBack = { ByteArrayInputStream(payload) },
        )
        assertTrue(closedAfterSuccess)

        var closedAfterFailure = false
        ExportFileWriter.write(
            payload,
            openForWrite = {
                object : OutputStream() {
                    override fun write(b: Int) {
                        throw IOException("boom")
                    }

                    override fun write(b: ByteArray, off: Int, len: Int) {
                        throw IOException("boom")
                    }

                    override fun close() {
                        closedAfterFailure = true
                    }
                }
            },
            openForReadBack = { ByteArrayInputStream(payload) },
        )
        assertTrue(closedAfterFailure)
    }

    // --- The read-back: nothing the provider did is taken on trust ----------------------------------

    @Test
    fun aDocumentThatKeepsAnOldTail_isAFailure_evenThoughEveryWriteSucceeded() {
        // What a non-truncating open does: the new, shorter export lands on top of the old,
        // longer one and the old ending survives. Every call returned normally.
        val oldLongerBackup = "an older and considerably longer export, with a deleted account in it".toByteArray()
        val whatTheDocumentHoldsNow = payload + oldLongerBackup.copyOfRange(payload.size, oldLongerBackup.size)

        assertFalse(
            "a document with leftover bytes after the export is not the export",
            ExportFileWriter.write(payload, { ByteArrayOutputStream() }, { ByteArrayInputStream(whatTheDocumentHoldsNow) }),
        )
    }

    @Test
    fun aDocumentThatReadsBackShort_orDifferent_isAFailure() {
        val sink = { ByteArrayOutputStream() }
        assertFalse(
            "a truncated document",
            ExportFileWriter.write(payload, sink) { ByteArrayInputStream(payload.copyOf(payload.size - 1)) },
        )
        assertFalse(
            "an empty document",
            ExportFileWriter.write(payload, sink) { ByteArrayInputStream(ByteArray(0)) },
        )
        val oneByteOff = payload.copyOf().also { it[3] = (it[3] + 1).toByte() }
        assertFalse(
            "the right length with the wrong content",
            ExportFileWriter.write(payload, sink) { ByteArrayInputStream(oneByteOff) },
        )
    }

    @Test
    fun aDocumentThatCannotBeReadBack_isAFailure() {
        val sink = { ByteArrayOutputStream() }
        assertFalse(ExportFileWriter.write(payload, sink) { null })
        assertFalse(ExportFileWriter.write(payload, sink) { throw FileNotFoundException("gone") })
        val failsMidRead = object : InputStream() {
            override fun read(): Int = throw IOException("read failed")
        }
        assertFalse(ExportFileWriter.write(payload, sink) { failsMidRead })
    }

    @Test
    fun anEmptyExport_roundTripsToo() {
        val document = InMemoryDocument()
        assertTrue(ExportFileWriter.write(ByteArray(0), document::truncatingStream, document::read))
    }

    @Test
    fun theWriteModeAskedOfTheProvider_isTheTruncatingOne() {
        // Pinned: "w" alone has not implied truncation for document providers since Android 10.
        assertEquals("wt", ExportFileWriter.TRUNCATING_WRITE_MODE)
    }

    // --- Through a real ContentResolver ---------------------------------------------------------

    @Test
    fun throughARealContentResolver_aWritableDestination_isWritten() {
        scratchDir.mkdirs()
        val destination = File(scratchDir, "backup.ferrumvault")

        assertTrue(ExportFileWriter.write(context.contentResolver, Uri.fromFile(destination), payload))
        assertArrayEquals(payload, destination.readBytes())
    }

    @Test
    fun throughARealContentResolver_anUnwritableDestination_isAFailure_andLeavesNoBackupBehind() {
        // The directory doesn't exist, so the resolver cannot open the document.
        val destination = File(File(scratchDir, "missing-directory"), "backup.ferrumvault")

        assertFalse(ExportFileWriter.write(context.contentResolver, Uri.fromFile(destination), payload))
        assertFalse(destination.exists())
    }

    @Test
    fun overwritingALongerFile_withAShorterExport_leavesExactlyTheShorterExport() {
        scratchDir.mkdirs()
        val destination = File(scratchDir, "backup.ferrumvault")
        val longer = ByteArray(4_096) { 'L'.code.toByte() }
        val shorter = ByteArray(1_000) { 'S'.code.toByte() }

        assertTrue(ExportFileWriter.write(context.contentResolver, Uri.fromFile(destination), longer))
        assertTrue(ExportFileWriter.write(context.contentResolver, Uri.fromFile(destination), shorter))

        assertArrayEquals(shorter, destination.readBytes())
    }

    // --- Against a real content:// document ----------------------------------------------------------
    //
    // `Uri.fromFile` above truncates whichever mode is asked for, so it cannot tell "w" from "wt".
    // A document owned by a real provider can: a MediaStore Downloads row this test inserts
    // itself (an app may add its own files to Downloads with no permission) and deletes again.

    private fun newDownloadsDocument(): Uri? {
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, "ferrum-export-writer-test-${System.nanoTime()}.bin")
            put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
        }
        return runCatching {
            context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
        }.getOrNull()?.also { insertedDocuments += it }
    }

    private fun readDocument(uri: Uri): ByteArray =
        context.contentResolver.openInputStream(uri)!!.use { it.readBytes() }

    @Test
    fun onARealProviderDocument_aShorterExportOverALongerOne_leavesNoOldTail() {
        val document = newDownloadsDocument()
        assumeTrue("this device has no shared Downloads collection to test against", document != null)
        val longer = ByteArray(8_192) { 'L'.code.toByte() }
        val shorter = ByteArray(1_500) { 'S'.code.toByte() }

        assertTrue(ExportFileWriter.write(context.contentResolver, document!!, longer))
        assertArrayEquals(longer, readDocument(document))

        assertTrue(ExportFileWriter.write(context.contentResolver, document, shorter))
        assertArrayEquals(
            "the document must be exactly the newer, shorter export — no bytes of the old one",
            shorter,
            readDocument(document),
        )
    }

    @Test
    fun onARealProviderDocument_theOldPlainWriteMode_isWhatLeavesTheTail() {
        // Not a test of ExportFileWriter but of the premise: this is what the export screens
        // did before ("openOutputStream(uri)", i.e. mode "w"). If a provider truncates on "w"
        // anyway this assumption fails and the test is skipped rather than failed — on such a
        // provider the old code happened to be safe, and nothing here depends on it not being.
        val document = newDownloadsDocument()
        assumeTrue("this device has no shared Downloads collection to test against", document != null)
        val longer = ByteArray(8_192) { 'L'.code.toByte() }
        val shorter = ByteArray(1_500) { 'S'.code.toByte() }
        context.contentResolver.openOutputStream(document!!, "wt")!!.use { it.write(longer) }

        context.contentResolver.openOutputStream(document)!!.use { it.write(shorter) }
        val after = readDocument(document)

        assumeTrue(
            "this provider truncates on a plain \"w\" open, so the stale-tail hazard cannot be shown here",
            after.size == longer.size,
        )
        assertArrayEquals("the new export is at the front...", shorter, after.copyOf(shorter.size))
        assertArrayEquals(
            "...and the old file's tail is still behind it",
            longer.copyOfRange(shorter.size, longer.size),
            after.copyOfRange(shorter.size, after.size),
        )
    }

    @Test
    fun theFailureMessage_isFixedText() {
        // I2: shown as-is; never built from an exception message, which can carry a path or URI.
        assertEquals(
            "The file couldn't be saved, so this export did not complete. If a file was left at " +
                "the place you chose, it is empty or incomplete — delete it, then export again.",
            ExportFileWriter.WRITE_FAILED_MESSAGE,
        )
    }
}
