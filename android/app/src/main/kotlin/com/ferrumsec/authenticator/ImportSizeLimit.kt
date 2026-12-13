package com.ferrumsec.authenticator

import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * The most the app will take in for one import, and the only place it reads import input.
 *
 * An import file comes from wherever the user points the picker — another app's export, a
 * download, something sent to them — so its size is the sender's choice, not ours (the PRD's
 * T-07: "size and count limits"). The import screens used to read the picked document whole
 * (`readBytes()` / `readText()`) before the core ever saw it; a multi-gigabyte file took the app
 * down with it. Real exports are kilobytes: a vault of several hundred accounts is well under a
 * megabyte in every supported format. The limit is 8 MiB — the same figure the core enforces on
 * what it is handed — and it is applied *while reading*: at most [MAX_BYTES] + 1 bytes are ever
 * pulled from the stream, that one extra byte being how "too large" is known. What the document
 * provider claims the size to be is never consulted; a provider can be wrong, or lie.
 *
 * Nothing here looks at what the bytes mean (I3).
 */
object ImportSizeLimit {

    /** 8 MiB. */
    const val MAX_BYTES: Int = 8 * 1024 * 1024

    /** The one message for anything over the limit, a picked file or pasted text alike (I2: fixed text). */
    const val TOO_LARGE_MESSAGE =
        "That is more than Ferrum will import at once (the limit is 8 MB), so nothing was imported."

    /** The input was larger than the limit. Nothing of it is kept. */
    class TooLargeException : IOException("import input exceeds the size limit")

    /**
     * The picked document, whole, if it is within the limit — read off the main thread, and
     * **abandoned the moment the caller is cancelled** ([abandonably]).
     */
    suspend fun readBytes(contentResolver: ContentResolver, document: Uri): ByteArray =
        abandonably(
            open = { signal -> contentResolver.openAssetFileDescriptor(document, "r", signal)?.createInputStream() },
            read = { open -> readBytes(open) },
            discard = { bytes -> bytes.fill(0) },
        )

    /** The picked document as UTF-8 text, if it is within the limit — read as [readBytes] is. */
    suspend fun readText(contentResolver: ContentResolver, document: Uri): String =
        abandonably(
            open = { signal -> contentResolver.openAssetFileDescriptor(document, "r", signal)?.createInputStream() },
            read = { open -> readText(open) },
        )

    /**
     * Runs [read] on a thread of its own with a stream from [open], and lets go of both the
     * moment the caller is cancelled.
     *
     * The size limit bounds how much is read, not how long it takes: the stream is another
     * app's — a document provider's — and a provider that is stalled (a network share, a cloud
     * drive with no connection) or simply unfriendly can hold a `read()`, or the opening of the
     * document, for ever. So a read must be something the user can walk away from:
     *
     * - cancelling the caller resumes it at once — it does not wait for the read to return;
     * - the stream is closed under the read (which ends a read that is blocked in it), and a
     *   provider that is still opening the document is asked to stop ([CancellationSignal]);
     * - whatever the read then returns is handed to nobody: [discard] gets it, to overwrite it.
     *
     * The read has a thread of its own, not one of the I/O dispatcher's, because a provider
     * that never answers keeps its thread: it must not be one the calls into the core need.
     * And one case does keep it. For a document picked in the system's file picker, Android
     * does not pass the request to stop on to the provider (its `DocumentsProvider` opens a
     * document for reading without the caller's signal — seen on Android 16, with a provider
     * that never opens one), so a provider that never even *opens* the document holds this
     * thread, in the call into it, until it answers or its process ends. The caller is free
     * all the same; what is left behind is one idle thread.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    internal suspend fun <T> abandonably(
        open: (CancellationSignal) -> InputStream?,
        read: (() -> InputStream?) -> T,
        discard: (T) -> Unit = {},
    ): T = suspendCancellableCoroutine { caller ->
        val signal = CancellationSignal()
        val opened = AtomicReference<InputStream?>(null)
        caller.invokeOnCancellation {
            runCatching { signal.cancel() }
            opened.getAndSet(null)?.let { stream -> runCatching { stream.close() } }
        }
        thread(name = "ferrum-import-read", isDaemon = true) {
            val outcome = runCatching {
                read {
                    val stream = open(signal)
                    opened.set(stream)
                    if (stream != null && caller.isCancelled) {
                        // Abandoned while the provider was still opening it: it is closed,
                        // and nothing is given it to read.
                        opened.set(null)
                        runCatching { stream.close() }
                        null
                    } else {
                        stream
                    }
                }
            }
            opened.set(null)
            outcome.fold(
                // If the caller has gone by now, the value goes to `discard` instead of to it.
                onSuccess = { value -> caller.resume(value) { discard(value) } },
                onFailure = { failure -> if (caller.isActive) caller.resumeWithException(failure) },
            )
        }
    }

    /**
     * [readBytes], decoded as UTF-8. The bytes it was decoded from are wiped afterwards: another
     * app's export holds every seed in the clear.
     *
     * (Bytes that are not UTF-8 decode to U+FFFD; the decoder never produces half of a surrogate
     * pair, which the core could not be handed. If one ever did, the call into the core would
     * refuse the text as a file of its format that cannot be read — `CoreBoundary.kt`.)
     */
    fun readText(open: () -> InputStream?, maxBytes: Int = MAX_BYTES): String {
        val bytes = readBytes(open, maxBytes)
        try {
            return String(bytes, Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Everything [open]'s stream holds, provided that is no more than [maxBytes].
     *
     * @throws TooLargeException if the stream holds more — after reading [maxBytes] + 1 bytes of
     *   it and not one more.
     * @throws IOException if [open] returns `null` (the provider would not open the document) or
     *   the read fails.
     */
    fun readBytes(open: () -> InputStream?, maxBytes: Int = MAX_BYTES): ByteArray {
        val stream = open() ?: throw IOException("could not open the picked file")
        val chunks = ArrayList<ByteArray>()
        try {
            return stream.use { input ->
                val buffer = ByteArray(CHUNK_BYTES)
                var total = 0
                try {
                    while (true) {
                        // Never ask for more than would take the total to maxBytes + 1.
                        val count = input.read(buffer, 0, minOf(buffer.size, maxBytes + 1 - total))
                        if (count < 0) break
                        if (count == 0) continue
                        total += count
                        if (total > maxBytes) throw TooLargeException()
                        chunks += buffer.copyOf(count)
                    }
                } finally {
                    buffer.fill(0)
                }
                val all = ByteArray(total)
                var offset = 0
                for (chunk in chunks) {
                    chunk.copyInto(all, offset)
                    offset += chunk.size
                }
                all
            }
        } finally {
            // Whatever was read on the way — kept or refused — is not left lying in the heap.
            for (chunk in chunks) chunk.fill(0)
        }
    }

    /**
     * Whether [text] — pasted, so already in memory — is within the limit once encoded as the
     * UTF-8 the core will receive. Counted arithmetically; the text is not copied to find out.
     */
    fun allows(text: String, maxBytes: Int = MAX_BYTES): Boolean {
        // Every UTF-16 unit becomes at least one byte and at most three.
        if (text.length > maxBytes) return false
        if (text.length.toLong() * 3 <= maxBytes) return true

        var bytes = 0L
        var index = 0
        while (index < text.length) {
            val unit = text[index]
            when {
                unit.code < 0x80 -> bytes += 1
                unit.code < 0x800 -> bytes += 2
                Character.isHighSurrogate(unit) && index + 1 < text.length && Character.isLowSurrogate(text[index + 1]) -> {
                    bytes += 4
                    index += 1
                }
                else -> bytes += 3
            }
            if (bytes > maxBytes) return false
            index += 1
        }
        return true
    }

    private const val CHUNK_BYTES = 64 * 1024
}
