package com.ferrumsec.authenticator

import android.content.ContentResolver
import android.net.Uri
import android.system.Os
import android.system.OsConstants
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream

/**
 * Writes an export — the encrypted `.ferrumvault` backup or a plain-text one — to the document
 * the user picked, and says truthfully whether that worked.
 *
 * The answer matters more than the write. The export screens used to wrap this in
 * `runCatching { ... openOutputStream(uri)?.use { it.write(bytes) } }` and carry on regardless:
 * a provider that returned no stream, a revoked permission or a full disk left a zero-byte file
 * behind while the app recorded "backed up today" and hid the backup reminder (FR-EX-2). For an
 * app whose only backup is the export, a backup that silently isn't one is the worst outcome
 * available. So `true` means all of:
 *
 * 1. **The document was opened for a truncating write** (mode `"wt"`). Plain `"w"` — what
 *    `openOutputStream(uri)` uses — has not implied truncation for document providers since
 *    Android 10: writing a shorter export over an existing longer one leaves the old file's
 *    tail in place. For the encrypted backup that is a file that no longer parses; for the
 *    plain-text list it is worse — a list that still ends with the lines of accounts the user
 *    has since deleted.
 * 2. **Every byte was handed over, flushed, and — where the destination is a real file — synced
 *    to storage**, with the stream closing cleanly.
 * 3. **The document reads back as exactly what was written.** Nothing a provider did or didn't
 *    do in steps 1–2 is taken on trust.
 *
 * Anything else is `false`, and the caller must not record or report a backup.
 *
 * The bytes are opaque here (I3) and nothing is logged, including the failure (I2). The copy
 * read back for step 3 is wiped before returning: for a plain-text export it is every seed.
 */
object ExportFileWriter {

    /** Fixed text for a failed write — never the exception's message, which can carry a path (I2). */
    const val WRITE_FAILED_MESSAGE =
        "The file couldn't be saved, so this export did not complete. If a file was left at " +
            "the place you chose, it is empty or incomplete — delete it, then export again."

    /** Write-only, create if missing, **truncate** what is there. */
    internal const val TRUNCATING_WRITE_MODE = "wt"

    fun write(contentResolver: ContentResolver, destination: Uri, bytes: ByteArray): Boolean =
        write(
            bytes,
            openForWrite = { contentResolver.openOutputStream(destination, TRUNCATING_WRITE_MODE) },
            openForReadBack = { contentResolver.openInputStream(destination) },
        )

    /**
     * [openForWrite] or [openForReadBack] returning `null` (the provider declined), anything
     * throwing — on open, on write, on the flush/sync/close where a full disk usually surfaces,
     * or on the read-back — and a read-back that differs from [bytes] in length or content are
     * all a failed write.
     */
    fun write(
        bytes: ByteArray,
        openForWrite: () -> OutputStream?,
        openForReadBack: () -> InputStream?,
    ): Boolean {
        return try {
            val stream = openForWrite() ?: return false
            stream.use {
                it.write(bytes)
                it.flush()
                syncToStorage(it)
            }
            readsBackAs(bytes, openForReadBack)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * `fsync` for a destination that is a regular file — which is what a `content://` or
     * `file://` stream is underneath when the provider stores documents on disk. A failure here
     * (out of space, I/O error) throws and fails the write. A provider that hands out a pipe or
     * socket instead has nothing to sync; for it the read-back is the only check there is.
     */
    private fun syncToStorage(stream: OutputStream) {
        if (stream !is FileOutputStream) return
        val descriptor = stream.fd
        if (OsConstants.S_ISREG(Os.fstat(descriptor).st_mode)) {
            Os.fsync(descriptor)
        }
    }

    private fun readsBackAs(expected: ByteArray, openForReadBack: () -> InputStream?): Boolean {
        val stream = openForReadBack() ?: return false
        // One byte more than expected, so a document with a leftover tail reads as "too long"
        // without the whole tail being pulled into memory.
        val readBack = ByteArray(expected.size + 1)
        try {
            var length = 0
            stream.use {
                while (length < readBack.size) {
                    val count = it.read(readBack, length, readBack.size - length)
                    if (count < 0) break
                    length += count
                }
            }
            if (length != expected.size) return false
            for (index in expected.indices) {
                if (readBack[index] != expected[index]) return false
            }
            return true
        } finally {
            readBack.fill(0)
        }
    }
}
