package com.ferrumsec.authenticator

import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter

/**
 * FR-OR-5: draws one entry's `otpauth://` URI (from
 * [uniffi.ferrum_ffi.VaultHandle.entryOtpauthUri]) as a QR code image, entirely on-device via
 * ZXing's `QRCodeWriter` — the same open-source library [QrAnalyzer] already uses to *decode*
 * scans, not Google ML Kit or Play Services (I6 excludes both, for encoding the same as
 * decoding). This is drawing a known-good string the shell never typed or edited, not parsing
 * untrusted input or doing cryptography (I3) — `content` already came straight out of `core/ffi`.
 */
object QrCodeGenerator {

    fun generate(content: String, sizePx: Int = 512): ImageBitmap {
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
        val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.RGB_565)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                bitmap.setPixel(x, y, if (matrix.get(x, y)) AndroidColor.BLACK else AndroidColor.WHITE)
            }
        }
        return bitmap.asImageBitmap()
    }
}
