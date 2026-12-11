package com.ferrumsec.authenticator

import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The import size limit ([ImportSizeLimit]): what is at the limit is read whole, what is one
 * byte over is refused, and — the point of it — refusing never takes more than limit + 1 bytes
 * out of the stream, however much is behind it and whatever the provider says the size is.
 */
@RunWith(AndroidJUnit4::class)
class ImportSizeLimitInstrumentedTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val scratchFile = File(context.cacheDir, "import-size-limit-test.bin")

    @After
    fun tearDown() {
        scratchFile.delete()
    }

    /** Counts what is pulled out of [source], and whether it was closed. */
    private class Watched(private val source: InputStream) : InputStream() {
        var bytesRead = 0L
        var closed = false

        override fun read(): Int = source.read().also { if (it >= 0) bytesRead += 1 }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
            source.read(buffer, offset, length).also { if (it > 0) bytesRead += it }

        override fun close() {
            closed = true
            source.close()
        }
    }

    /** Never ends: stands in for a file far larger than memory. */
    private class Endless : InputStream() {
        override fun read(): Int = 'x'.code

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            buffer.fill('x'.code.toByte(), offset, offset + length)
            return length
        }
    }

    /** Hands out a few bytes per call, as a pipe from a document provider may. */
    private class Trickle(private val source: InputStream) : InputStream() {
        private var turn = 0

        override fun read(): Int = source.read()

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            turn += 1
            return source.read(buffer, offset, minOf(length, 1 + turn % 7))
        }
    }

    private fun pattern(size: Int): ByteArray = ByteArray(size) { (it * 31 + 7).toByte() }

    // ---- The limit itself ----------------------------------------------------------------

    @Test
    fun theLimit_isEightMebibytes() {
        // Pinned on purpose: the owner's figure, and the one the core enforces on what it is
        // handed. Changing it should be a decision.
        assertEquals(8 * 1024 * 1024, ImportSizeLimit.MAX_BYTES)
    }

    @Test
    fun theMessage_isFixedText_andNamesTheLimit() {
        assertEquals(
            "That is more than Ferrum will import at once (the limit is 8 MB), so nothing was imported.",
            ImportSizeLimit.TOO_LARGE_MESSAGE,
        )
    }

    // ---- Reading, at the boundary ----------------------------------------------------------

    @Test
    fun exactlyAtTheLimit_isReadWhole() {
        val content = pattern(1000)

        val read = ImportSizeLimit.readBytes({ ByteArrayInputStream(content) }, maxBytes = 1000)

        assertArrayEquals(content, read)
    }

    @Test
    fun oneByteOverTheLimit_isRefused() {
        val content = pattern(1001)

        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            ImportSizeLimit.readBytes({ ByteArrayInputStream(content) }, maxBytes = 1000)
        }
    }

    @Test
    fun oneByteUnderTheLimit_andAnEmptyDocument_areRead() {
        val content = pattern(999)

        assertArrayEquals(content, ImportSizeLimit.readBytes({ ByteArrayInputStream(content) }, maxBytes = 1000))
        assertEquals(0, ImportSizeLimit.readBytes({ ByteArrayInputStream(ByteArray(0)) }, maxBytes = 1000).size)
    }

    @Test
    fun theBoundary_holdsAcrossChunkEdges() {
        // The reader works in 64 KiB chunks; the limit must not depend on where one ends.
        for (limit in listOf(64 * 1024 - 1, 64 * 1024, 64 * 1024 + 1, 3 * 64 * 1024)) {
            val atLimit = pattern(limit)
            assertArrayEquals(
                "limit $limit",
                atLimit,
                ImportSizeLimit.readBytes({ ByteArrayInputStream(atLimit) }, maxBytes = limit),
            )
            assertThrows("limit $limit", ImportSizeLimit.TooLargeException::class.java) {
                ImportSizeLimit.readBytes({ ByteArrayInputStream(pattern(limit + 1)) }, maxBytes = limit)
            }
        }
    }

    @Test
    fun aStreamThatTrickles_isReadCorrectly_andStillBounded() {
        val content = pattern(5000)

        assertArrayEquals(
            content,
            ImportSizeLimit.readBytes({ Trickle(ByteArrayInputStream(content)) }, maxBytes = 5000),
        )
        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            ImportSizeLimit.readBytes({ Trickle(ByteArrayInputStream(content)) }, maxBytes = 4999)
        }
    }

    // ---- Refusing without reading it all ---------------------------------------------------

    @Test
    fun anOversizedDocument_isRefusedAfterLimitPlusOneBytes_andNotOneMore() {
        val stream = Watched(Endless())

        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            ImportSizeLimit.readBytes({ stream }, maxBytes = 1000)
        }

        assertEquals(1001L, stream.bytesRead)
        assertTrue("the document is closed even when it is refused", stream.closed)
    }

    @Test
    fun anEndlessDocument_isRefusedAtTheRealLimit_withoutBeingReadIntoMemory() {
        // What used to take the app down: readBytes() on a file larger than the heap. With the
        // real 8 MiB limit, exactly 8 MiB + 1 bytes are taken and the rest is never asked for.
        val stream = Watched(Endless())

        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            ImportSizeLimit.readBytes({ stream })
        }

        assertEquals(ImportSizeLimit.MAX_BYTES + 1L, stream.bytesRead)
        assertTrue(stream.closed)
    }

    @Test
    fun aDocumentWithinTheLimit_isClosedToo() {
        val stream = Watched(ByteArrayInputStream(pattern(10)))

        ImportSizeLimit.readBytes({ stream }, maxBytes = 1000)

        assertEquals(10L, stream.bytesRead)
        assertTrue(stream.closed)
    }

    // ---- Failures that are not about size --------------------------------------------------

    @Test
    fun aDocumentTheProviderWillNotOpen_isAnOrdinaryReadFailure_notTooLarge() {
        val failure = assertThrows(IOException::class.java) {
            ImportSizeLimit.readBytes({ null }, maxBytes = 1000)
        }

        assertFalse(failure is ImportSizeLimit.TooLargeException)
    }

    @Test
    fun aReadThatFails_isAnOrdinaryReadFailure_andTheDocumentIsClosed() {
        var closed = false
        val broken = object : InputStream() {
            override fun read(): Int = throw IOException("simulated")
            override fun read(buffer: ByteArray, offset: Int, length: Int): Int = throw IOException("simulated")
            override fun close() {
                closed = true
            }
        }

        val failure = assertThrows(IOException::class.java) {
            ImportSizeLimit.readBytes({ broken }, maxBytes = 1000)
        }

        assertFalse(failure is ImportSizeLimit.TooLargeException)
        assertTrue(closed)
    }

    // ---- Through the real ContentResolver, at the real limit -------------------------------

    @Test
    fun aRealFile_exactlyEightMebibytes_isRead_andOneByteMore_isRefused() {
        val resolver = context.contentResolver
        val uri = Uri.fromFile(scratchFile)

        scratchFile.outputStream().use { out ->
            val block = pattern(1024 * 1024)
            repeat(8) { out.write(block) }
        }
        assertEquals(ImportSizeLimit.MAX_BYTES.toLong(), scratchFile.length())
        val read = ImportSizeLimit.readBytes(resolver, uri)
        assertEquals(ImportSizeLimit.MAX_BYTES, read.size)
        assertEquals(pattern(1024 * 1024)[12345], read[7 * 1024 * 1024 + 12345])

        scratchFile.appendBytes(byteArrayOf(1))
        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            ImportSizeLimit.readBytes(resolver, uri)
        }
        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            ImportSizeLimit.readText(resolver, uri)
        }
    }

    @Test
    fun aRealTextFile_isDecodedAsUtf8() {
        val text = "otpauth://totp/Café:zoë?secret=JBSWY3DPEHPK3PXP\n"
        scratchFile.writeText(text, Charsets.UTF_8)

        assertEquals(text, ImportSizeLimit.readText(context.contentResolver, Uri.fromFile(scratchFile)))
    }

    @Test
    fun aMissingFile_isAnOrdinaryReadFailure() {
        scratchFile.delete()

        val failure = assertThrows(IOException::class.java) {
            ImportSizeLimit.readBytes(context.contentResolver, Uri.fromFile(scratchFile))
        }

        assertFalse(failure is ImportSizeLimit.TooLargeException)
    }

    // ---- Pasted text -----------------------------------------------------------------------

    @Test
    fun pastedText_isMeasuredInTheBytesTheCoreWillReceive() {
        // One, two, three and four bytes per character in UTF-8.
        val oneByte = "a"
        val twoBytes = "é"
        val threeBytes = "€"
        val fourBytes = "𐐀"

        for (unit in listOf(oneByte, twoBytes, threeBytes, fourBytes)) {
            val width = unit.toByteArray(Charsets.UTF_8).size
            val atLimit = unit.repeat(120 / width)
            assertEquals(120, atLimit.toByteArray(Charsets.UTF_8).size)

            assertTrue("$width-byte characters, at the limit", ImportSizeLimit.allows(atLimit, maxBytes = 120))
            assertFalse("$width-byte characters, one byte over", ImportSizeLimit.allows(atLimit + "a", maxBytes = 120))
            assertFalse("$width-byte characters, one byte short of fitting", ImportSizeLimit.allows(atLimit, maxBytes = 119))
        }
    }

    @Test
    fun pastedText_agreesWithTheRealEncoding_forMixedText() {
        val mixed = "otpauth://totp/Café:zoë € 𐐀?secret=JBSWY3DPEHPK3PXP\n".repeat(40)
        val size = mixed.toByteArray(Charsets.UTF_8).size

        assertTrue(ImportSizeLimit.allows(mixed, maxBytes = size))
        assertFalse(ImportSizeLimit.allows(mixed, maxBytes = size - 1))
    }

    @Test
    fun pastedText_atTheRealLimit() {
        val atLimit = "a".repeat(ImportSizeLimit.MAX_BYTES)

        assertTrue(ImportSizeLimit.allows(atLimit))
        assertFalse(ImportSizeLimit.allows(atLimit + "a"))
        assertTrue(ImportSizeLimit.allows(""))
    }
}
