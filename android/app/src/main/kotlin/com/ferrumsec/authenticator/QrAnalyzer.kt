package com.ferrumsec.authenticator

import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer

/**
 * On-device QR decoding for the Add-account "by QR" path (FR-AC-1), via CameraX's
 * [ImageAnalysis] use case and ZXing's [MultiFormatReader] — an open-source decoder, per
 * `android-platform-security`'s explicit "not Google ML Kit, not Play Services" rule (I6). This
 * class only ever produces a raw string from camera frames; it never interprets that string
 * itself — [onDecoded] hands it straight to `core/ffi`'s `parseOtpauth` (I3).
 */
class QrAnalyzer(private val onDecoded: (String) -> Unit) : ImageAnalysis.Analyzer {

    private val reader = MultiFormatReader().apply {
        setHints(mapOf(DecodeHintType.TRY_HARDER to true))
    }

    override fun analyze(image: ImageProxy) {
        try {
            val yPlane = image.planes[0]
            val yBuffer = yPlane.buffer
            val data = ByteArray(yBuffer.remaining())
            yBuffer.get(data)

            val source = PlanarYUVLuminanceSource(
                data,
                image.width,
                image.height,
                0,
                0,
                image.width,
                image.height,
                false,
            )
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            val result = reader.decodeWithState(bitmap)
            onDecoded(result.text)
        } catch (_: NotFoundException) {
            // No QR code in this frame — expected on most frames while the user is still aiming
            // the camera; just wait for the next one.
        } catch (_: Exception) {
            // Any other ZXing decode failure for this single frame: same as above, try the next
            // frame rather than surfacing per-frame noise as a user-facing error.
        } finally {
            image.close()
        }
    }
}
