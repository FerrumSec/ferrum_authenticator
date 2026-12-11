package com.ferrumsec.authenticator

import android.content.ContentResolver
import android.net.Uri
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
 * available. So: `true` means every byte was handed to the provider and the stream closed
 * cleanly; anything else is `false`, and the caller must not record or report a backup.
 *
 * The bytes are opaque here (I3) and nothing is logged, including the failure (I2).
 */
object ExportFileWriter {

    /** Fixed text for a failed write — never the exception's message, which can carry a path (I2). */
    const val WRITE_FAILED_MESSAGE =
        "The file couldn't be saved, so this export did not complete. If a file was left at " +
            "the place you chose, it is empty or incomplete — delete it, then export again."

    fun write(contentResolver: ContentResolver, destination: Uri, bytes: ByteArray): Boolean =
        write(bytes) { contentResolver.openOutputStream(destination) }

    /**
     * [openStream] returning `null` (the provider declined) or anything throwing — on open, on
     * write, or on the flush/close where a full disk usually surfaces — is a failed write.
     */
    fun write(bytes: ByteArray, openStream: () -> OutputStream?): Boolean {
        return try {
            val stream = openStream() ?: return false
            stream.use {
                it.write(bytes)
                it.flush()
            }
            true
        } catch (_: Exception) {
            false
        }
    }
}
