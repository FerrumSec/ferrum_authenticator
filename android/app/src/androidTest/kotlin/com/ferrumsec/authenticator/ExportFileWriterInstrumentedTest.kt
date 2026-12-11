package com.ferrumsec.authenticator

import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.OutputStream
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * [ExportFileWriter]: a backup that wasn't written must never be reported as written (FR-EX-2).
 * The export screens used to ignore both a `null` stream and any exception, then record "backed
 * up today" and hide the reminder banner over a zero-byte file.
 */
@RunWith(AndroidJUnit4::class)
class ExportFileWriterInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val scratchDir = File(context.cacheDir, "export-writer-test")
    private val payload = "ferrum export bytes".toByteArray()

    @After
    fun tearDown() {
        scratchDir.deleteRecursively()
    }

    @Test
    fun aCleanWrite_isSuccess_andEveryByteArrived() {
        val sink = ByteArrayOutputStream()

        assertTrue(ExportFileWriter.write(payload) { sink })
        assertArrayEquals(payload, sink.toByteArray())
    }

    @Test
    fun aProviderThatReturnsNoStream_isAFailure() {
        assertFalse(
            "openOutputStream() returning null means nothing was written",
            ExportFileWriter.write(payload) { null },
        )
    }

    @Test
    fun anExceptionOpeningTheStream_isAFailure_notACrash() {
        assertFalse(ExportFileWriter.write(payload) { throw FileNotFoundException("no such document") })
        assertFalse(ExportFileWriter.write(payload) { throw SecurityException("permission revoked") })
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
        assertFalse(ExportFileWriter.write(payload) { failing })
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
        assertFalse(ExportFileWriter.write(payload) { failsAtClose })
    }

    @Test
    fun theStreamIsClosed_onSuccess_andAfterAFailedWrite() {
        var closedAfterSuccess = false
        ExportFileWriter.write(payload) {
            object : ByteArrayOutputStream() {
                override fun close() {
                    closedAfterSuccess = true
                }
            }
        }
        assertTrue(closedAfterSuccess)

        var closedAfterFailure = false
        ExportFileWriter.write(payload) {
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
        }
        assertTrue(closedAfterFailure)
    }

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
    fun theFailureMessage_isFixedText() {
        // I2: shown as-is; never built from an exception message, which can carry a path or URI.
        assertEquals(
            "The file couldn't be saved, so this export did not complete. If a file was left at " +
                "the place you chose, it is empty or incomplete — delete it, then export again.",
            ExportFileWriter.WRITE_FAILED_MESSAGE,
        )
    }
}
