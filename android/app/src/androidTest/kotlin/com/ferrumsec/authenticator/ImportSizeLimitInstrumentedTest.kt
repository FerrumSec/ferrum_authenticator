package com.ferrumsec.authenticator

import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import android.os.CancellationSignal
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
        val read = runBlocking { ImportSizeLimit.readBytes(resolver, uri) }
        assertEquals(ImportSizeLimit.MAX_BYTES, read.size)
        assertEquals(pattern(1024 * 1024)[12345], read[7 * 1024 * 1024 + 12345])

        scratchFile.appendBytes(byteArrayOf(1))
        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            runBlocking { ImportSizeLimit.readBytes(resolver, uri) }
        }
        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            runBlocking { ImportSizeLimit.readText(resolver, uri) }
        }
    }

    @Test
    fun aRealTextFile_isDecodedAsUtf8() {
        val text = "otpauth://totp/Café:zoë?secret=JBSWY3DPEHPK3PXP\n"
        scratchFile.writeText(text, Charsets.UTF_8)

        assertEquals(text, runBlocking { ImportSizeLimit.readText(context.contentResolver, Uri.fromFile(scratchFile)) })
    }

    @Test
    fun aMissingFile_isAnOrdinaryReadFailure() {
        scratchFile.delete()

        val failure = assertThrows(IOException::class.java) {
            runBlocking { ImportSizeLimit.readBytes(context.contentResolver, Uri.fromFile(scratchFile)) }
        }

        assertFalse(failure is ImportSizeLimit.TooLargeException)
    }

    // ---- A read that stalls ----------------------------------------------------------------
    //
    // The limit bounds how much is read, not how long it takes: the stream is a document
    // provider's — another app's — and can simply never answer. A screen must be able to walk
    // away from such a read at once, and what the read then does must reach nobody.

    /**
     * A provider's stream that gives nothing until it is told to, or is closed under the read —
     * or, with [closingFreesTheRead] off, one whose blocked read a `close()` does not end (not
     * every kind of stream's does).
     */
    private class Stalled(
        private val content: ByteArray = ByteArray(0),
        private val closingFreesTheRead: Boolean = true,
    ) : InputStream() {
        val reading = CountDownLatch(1)
        private val released = CountDownLatch(1)
        @Volatile var closed = false
        @Volatile private var answer = false
        private var position = 0

        /** The provider wakes up and serves the document after all. */
        fun answerAfterAll() {
            answer = true
            released.countDown()
        }

        override fun read(): Int = throw UnsupportedOperationException()

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            reading.countDown()
            released.await(30, TimeUnit.SECONDS)
            if (closed && !answer) throw IOException("closed under the read")
            if (position >= content.size) return -1
            val count = minOf(length, content.size - position)
            content.copyInto(buffer, offset, position, position + count)
            position += count
            return count
        }

        override fun close() {
            closed = true
            if (closingFreesTheRead) released.countDown()
        }
    }

    @Test
    fun aReadThatStalls_isWalkedAwayFromAtOnce_andItsStreamIsClosedUnderIt(): Unit = runBlocking {
        val stalled = Stalled()
        val screen = CoroutineScope(Dispatchers.Default + SupervisorJob())
        val read = screen.async { ImportSizeLimit.abandonably({ stalled }, { open -> ImportSizeLimit.readText(open) }) }
        assertTrue("the read never reached the provider", stalled.reading.await(30, TimeUnit.SECONDS))
        assertFalse("it is stalled, not finished", read.isCompleted)

        // Back, or Cancel: the caller is cancelled — and is free at once, though the provider
        // has still not answered.
        val startedLeaving = System.nanoTime()
        read.cancel()
        withTimeout(10_000) { read.join() }
        assertTrue(read.isCancelled)
        assertTrue("leaving waited for the provider", System.nanoTime() - startedLeaving < 5_000_000_000L)
        // The stream was closed under the read, which is what ends a read blocked in it.
        assertTrue(stalled.closed)
        screen.cancel()
    }

    @Test
    fun whatAnAbandonedReadReturnsAfterAll_reachesNobody_andIsWipedInstead(): Unit = runBlocking {
        val secret = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP".toByteArray()
        // A stream whose read is not ended by closing it: the read goes on after it was abandoned.
        val stalled = Stalled(secret, closingFreesTheRead = false)
        val wiped = CompletableDeferred<ByteArray>()
        var handedOn: ByteArray? = null
        val screen = CoroutineScope(Dispatchers.Default + SupervisorJob())
        val read = screen.async {
            ImportSizeLimit.abandonably(
                open = { stalled },
                read = { open -> ImportSizeLimit.readBytes(open) },
                discard = { bytes ->
                    bytes.fill(0)
                    wiped.complete(bytes)
                },
            ).also { handedOn = it }
        }
        assertTrue(stalled.reading.await(30, TimeUnit.SECONDS))
        read.cancel()
        withTimeout(10_000) { read.join() }
        assertTrue("it was closed all the same", stalled.closed)

        // The provider serves the whole document a moment later, to a read nobody is waiting
        // for. What it read is handed to nobody — the code after the read never runs, so no
        // import can start from it — and is overwritten.
        stalled.answerAfterAll()
        val discarded = withTimeout(10_000) { wiped.await() }
        assertEquals(secret.size, discarded.size)
        assertTrue("the bytes were not wiped", discarded.all { it == 0.toByte() })
        assertEquals(null, handedOn)
        screen.cancel()
    }

    @Test
    fun aProviderThatNeverOpensTheDocument_doesNotHoldTheCallerEither_andIsAskedToStop(): Unit = runBlocking {
        val opening = CountDownLatch(1)
        val letItOpen = CountDownLatch(1)
        val late = Stalled()
        var signalled: CancellationSignal? = null
        val screen = CoroutineScope(Dispatchers.Default + SupervisorJob())
        val read = screen.async {
            ImportSizeLimit.abandonably(
                open = { signal ->
                    signalled = signal
                    opening.countDown()
                    letItOpen.await(30, TimeUnit.SECONDS)
                    late
                },
                read = { open -> ImportSizeLimit.readText(open) },
            )
        }
        assertTrue(opening.await(30, TimeUnit.SECONDS))

        read.cancel()
        withTimeout(10_000) { read.join() }
        assertTrue("the provider was asked to stop", signalled!!.isCanceled)

        // It opens the document after all: the stream is closed at once, and nothing reads it.
        letItOpen.countDown()
        val deadline = System.nanoTime() + 10_000_000_000L
        while (!late.closed && System.nanoTime() < deadline) Thread.sleep(5)
        assertTrue("a stream opened for nobody was left open", late.closed)
        assertEquals("nothing read it", 1L, late.reading.count)
        screen.cancel()
    }

    @Test
    fun aReadThatIsNotAbandoned_isReadAsBefore_onAThreadOfItsOwn(): Unit = runBlocking {
        var readOn: String? = null
        val text = ImportSizeLimit.abandonably(
            open = {
                readOn = Thread.currentThread().name
                ByteArrayInputStream("a👍b".toByteArray())
            },
            read = { open -> ImportSizeLimit.readText(open) },
        )
        assertEquals("a👍b", text)
        // Not one of the I/O dispatcher's threads: a provider that never answers keeps its
        // thread, and the calls into the core must not run out of them.
        assertEquals("ferrum-import-read", readOn)
        // A failure of the read arrives as itself.
        assertThrows(ImportSizeLimit.TooLargeException::class.java) {
            runBlocking {
                ImportSizeLimit.abandonably({ ByteArrayInputStream(ByteArray(11)) }, { open -> ImportSizeLimit.readBytes(open, maxBytes = 10) })
            }
        }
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
