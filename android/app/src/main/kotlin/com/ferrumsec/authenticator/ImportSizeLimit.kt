package com.ferrumsec.authenticator

import android.content.ContentResolver
import android.net.Uri
import java.io.IOException
import java.io.InputStream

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

    /** The picked document, whole, if it is within the limit. */
    fun readBytes(contentResolver: ContentResolver, document: Uri): ByteArray =
        readBytes({ contentResolver.openInputStream(document) })

    /** The picked document as UTF-8 text, if it is within the limit. */
    fun readText(contentResolver: ContentResolver, document: Uri): String =
        readText({ contentResolver.openInputStream(document) })

    /**
     * [readBytes], decoded as UTF-8. The bytes it was decoded from are wiped afterwards: another
     * app's export holds every seed in the clear.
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
