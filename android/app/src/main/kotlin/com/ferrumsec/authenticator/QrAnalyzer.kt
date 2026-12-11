package com.ferrumsec.authenticator

import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.nio.ByteBuffer
import java.util.concurrent.Executor

/**
 * Getting a camera frame's luminance (Y) plane into the shape ZXing's [PlanarYUVLuminanceSource]
 * expects: `width * height` bytes, one row straight after another.
 *
 * A camera plane is not stored that way. Its rows are `rowStride` bytes apart, and `rowStride` is
 * whatever the device's camera HAL found convenient — often the width rounded up to a multiple of
 * 16, 32 or 64. Reading the buffer as if `rowStride == width` (what this app used to do) shears
 * every row after the first sideways by the padding, and no QR code survives that; whether it
 * happens depends on the phone and the analysis resolution, which is why scanning could work on
 * one device and never on another. The last row is also allowed to stop at `width` instead of
 * running to a full `rowStride`, so the buffer can be shorter than `rowStride * height`.
 *
 * Plain byte copying — nothing here interprets the image (I3).
 */
object LuminancePlane {

    /**
     * Returns the `width * height` luminance bytes of a plane laid out with [rowStride] bytes
     * between row starts and [pixelStride] bytes between pixels (always 1 for the Y plane of
     * Android's `YUV_420_888`; honoured anyway). Reads from [buffer]'s current position without
     * moving it.
     *
     * @throws IllegalArgumentException if the geometry is impossible or [buffer] holds fewer
     *   bytes than that geometry needs.
     */
    fun toPackedBytes(buffer: ByteBuffer, rowStride: Int, pixelStride: Int, width: Int, height: Int): ByteArray {
        require(width > 0 && height > 0) { "empty image" }
        require(pixelStride >= 1) { "pixel stride must be at least 1" }
        val rowBytes = (width - 1) * pixelStride + 1
        require(rowStride >= rowBytes) { "row stride is smaller than a row" }
        val needed = rowStride.toLong() * (height - 1) + rowBytes
        require(buffer.remaining() >= needed) { "plane buffer is smaller than its geometry" }

        val source = buffer.duplicate()
        val base = source.position()
        val packed = ByteArray(width * height)

        if (pixelStride == 1 && rowStride == width) {
            source.get(packed, 0, packed.size)
            return packed
        }

        if (pixelStride == 1) {
            for (row in 0 until height) {
                source.position(base + row * rowStride)
                source.get(packed, row * width, width)
            }
            return packed
        }

        val rowBuffer = ByteArray(rowBytes)
        for (row in 0 until height) {
            source.position(base + row * rowStride)
            source.get(rowBuffer, 0, rowBytes)
            val rowStart = row * width
            for (column in 0 until width) {
                packed[rowStart + column] = rowBuffer[column * pixelStride]
            }
        }
        return packed
    }
}

/**
 * Carries strings decoded on the camera analyzer thread over to the main thread, where
 * everything that reacts to a scan — Compose state, navigation, the vault — has to run. Calling
 * `NavController.navigate` from the analyzer thread throws (Lifecycle's main-thread check) part
 * way through the navigation; that is the bug that kept a scanned QR code from ever reaching
 * Confirm entry.
 *
 * [close] is called when the camera view leaves the screen: anything the analyzer decodes after
 * that — or decoded before it but not yet delivered — is dropped, so a frame still in flight
 * can't call into a screen that is gone.
 */
class MainThreadRelay(
    private val mainExecutor: Executor,
    private val onDecoded: (String) -> Unit,
) {
    @Volatile
    private var closed = false

    val isClosed: Boolean get() = closed

    /** Safe from any thread. */
    fun post(decoded: String) {
        if (closed) return
        mainExecutor.execute {
            if (!closed) onDecoded(decoded)
        }
    }

    fun close() {
        closed = true
    }
}

/**
 * On-device QR decoding for the Add-account "by QR" path (FR-AC-1), via CameraX's
 * [ImageAnalysis] use case and ZXing's [MultiFormatReader] — an open-source decoder, per
 * `android-platform-security`'s explicit "not Google ML Kit, not Play Services" rule (I6). This
 * class only ever produces a raw string from camera frames; it never interprets that string
 * itself — [onDecoded] hands it on towards `core/ffi`'s `parseOtpauth` (I3).
 *
 * [onDecoded] runs on whatever thread CameraX runs this analyzer on — not the main thread. The
 * screens don't pass their own callback here; they pass a [MainThreadRelay]'s `post`.
 */
class QrAnalyzer(private val onDecoded: (String) -> Unit) : ImageAnalysis.Analyzer {

    private val reader = MultiFormatReader().apply {
        setHints(mapOf(DecodeHintType.TRY_HARDER to true))
    }

    override fun analyze(image: ImageProxy) {
        val decoded = try {
            decodeOrNull(image)
        } finally {
            image.close()
        }
        // Outside the try above on purpose. Only a failure to *decode this frame* is something to
        // shrug off and retry on the next one; an exception from the callback is a bug in
        // whatever consumes scans, and it used to vanish into a `catch (_: Exception)` here.
        if (decoded != null) {
            onDecoded(decoded)
        }
    }

    /**
     * The text of the QR code in this frame, or `null` if there isn't one that decodes — which
     * is most frames, while the user is still aiming. ZXing reports that by throwing
     * (`NotFoundException`, `ChecksumException`, `FormatException`), and a frame whose plane
     * geometry doesn't add up is rejected by [LuminancePlane] the same way; either way the
     * answer is "nothing in this frame", and the next frame gets its own attempt.
     */
    private fun decodeOrNull(image: ImageProxy): String? {
        return try {
            val yPlane = image.planes[0]
            val luminance = LuminancePlane.toPackedBytes(
                buffer = yPlane.buffer,
                rowStride = yPlane.rowStride,
                pixelStride = yPlane.pixelStride,
                width = image.width,
                height = image.height,
            )
            val source = PlanarYUVLuminanceSource(
                luminance,
                image.width,
                image.height,
                0,
                0,
                image.width,
                image.height,
                false,
            )
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
        } catch (_: Exception) {
            null
        }
    }
}
