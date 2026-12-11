package com.ferrumsec.authenticator

import android.graphics.ImageFormat
import android.graphics.Rect
import android.media.Image
import android.os.Looper
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageInfo
import androidx.camera.core.ImageProxy
import androidx.core.content.ContextCompat
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import java.nio.ByteBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The scanning pipeline between "the camera produced a frame" and "the screen is told what the QR
 * code says", tested without a camera: synthetic frames (a real QR code rendered by ZXing, laid
 * out in memory the way a camera lays a luminance plane out) fed to the real [LuminancePlane],
 * [QrAnalyzer] and [MainThreadRelay].
 *
 * Three defects kept a scanned code from ever reaching Confirm entry, and each has its tests here:
 * - the analyzer read the plane as if `rowStride == width`, so on devices that pad rows nothing
 *   ever decoded;
 * - it delivered the decoded string on the analyzer thread, where navigation throws;
 * - and it caught that exception itself, so the failure was silent.
 */
@RunWith(AndroidJUnit4::class)
class QrFrameDecodingInstrumentedTest {

    private val otpauthUri =
        "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    // --- Fixtures ---------------------------------------------------------------------------

    /** A [width] x [height] luminance image, tightly packed, with a QR code for [text] in the middle. */
    private fun qrLuminance(text: String, width: Int, height: Int, qrSize: Int = 240): ByteArray {
        require(qrSize <= width && qrSize <= height)
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, qrSize, qrSize)
        val pixels = ByteArray(width * height) { WHITE }
        val left = (width - qrSize) / 2
        val top = (height - qrSize) / 2
        for (y in 0 until qrSize) {
            for (x in 0 until qrSize) {
                if (matrix.get(x, y)) pixels[(top + y) * width + left + x] = BLACK
            }
        }
        return pixels
    }

    /**
     * Lays [packed] out as a camera Y plane with [rowStride] bytes per row: each row's pixels,
     * then padding — deliberately *not* blank padding, so reading it as image data is visibly
     * wrong. With [shortLastRow] the final row stops at [width], as the platform allows.
     */
    private fun asPaddedPlane(
        packed: ByteArray,
        width: Int,
        height: Int,
        rowStride: Int,
        shortLastRow: Boolean = false,
    ): ByteBuffer {
        val size = if (shortLastRow) rowStride * (height - 1) + width else rowStride * height
        val plane = ByteArray(size) { index -> if (index % 2 == 0) BLACK else WHITE }
        for (row in 0 until height) {
            System.arraycopy(packed, row * width, plane, row * rowStride, width)
        }
        return ByteBuffer.wrap(plane)
    }

    private fun decode(luminance: ByteArray, width: Int, height: Int): String {
        // Same reader configuration as QrAnalyzer, so "doesn't decode" below means it wouldn't
        // have decoded in the app either.
        val reader = MultiFormatReader().apply { setHints(mapOf(DecodeHintType.TRY_HARDER to true)) }
        val source = PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)
        return reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
    }

    /** A camera frame for [QrAnalyzer]: just enough [ImageProxy] to carry one luminance plane. */
    private class FakeFrame(
        private val frameWidth: Int,
        private val frameHeight: Int,
        private val frameRowStride: Int,
        private val luminance: ByteBuffer,
    ) : ImageProxy {
        var closeCount = 0
            private set

        override fun close() {
            closeCount += 1
        }

        override fun getCropRect(): Rect = Rect(0, 0, frameWidth, frameHeight)
        override fun setCropRect(rect: Rect?) = Unit
        override fun getFormat(): Int = ImageFormat.YUV_420_888
        override fun getHeight(): Int = frameHeight
        override fun getWidth(): Int = frameWidth
        override fun getImageInfo(): ImageInfo = throw UnsupportedOperationException("not used by QrAnalyzer")

        @ExperimentalGetImage
        override fun getImage(): Image? = null

        override fun getPlanes(): Array<ImageProxy.PlaneProxy> = arrayOf(
            object : ImageProxy.PlaneProxy {
                // Not named `rowStride`: inside this object that would resolve to this getter.
                override fun getRowStride(): Int = frameRowStride
                override fun getPixelStride(): Int = 1
                override fun getBuffer(): ByteBuffer = luminance
            },
        )
    }

    // --- LuminancePlane: honouring rowStride ----------------------------------------------------

    @Test
    fun paddedRows_areDroppedExactly_leavingTheOriginalImage() {
        val width = 5
        val height = 3
        val packed = ByteArray(width * height) { (it + 1).toByte() }
        val plane = asPaddedPlane(packed, width, height, rowStride = 8)

        assertArrayEquals(packed, LuminancePlane.toPackedBytes(plane, rowStride = 8, pixelStride = 1, width = width, height = height))
    }

    @Test
    fun aLastRowShorterThanTheStride_isRead_notRejected() {
        // The buffer legitimately ends at the last pixel of the last row, not at a full stride.
        val width = 5
        val height = 3
        val packed = ByteArray(width * height) { (it + 1).toByte() }
        val plane = asPaddedPlane(packed, width, height, rowStride = 8, shortLastRow = true)
        assertEquals(8 * 2 + 5, plane.remaining())

        assertArrayEquals(packed, LuminancePlane.toPackedBytes(plane, rowStride = 8, pixelStride = 1, width = width, height = height))
    }

    @Test
    fun whenStrideEqualsWidth_theBytesComeThroughUnchanged() {
        val width = 4
        val height = 4
        val packed = ByteArray(width * height) { (it * 3).toByte() }

        assertArrayEquals(
            packed,
            LuminancePlane.toPackedBytes(ByteBuffer.wrap(packed), rowStride = width, pixelStride = 1, width = width, height = height),
        )
    }

    @Test
    fun aPixelStrideAboveOne_isHonouredToo() {
        // Row layout "p0 x p1 x p2", stride 8: every second byte is another channel's.
        val width = 3
        val height = 2
        val plane = byteArrayOf(
            1, 99, 2, 99, 3, 99, 99, 99,
            4, 99, 5, 99, 6,
        )

        assertArrayEquals(
            byteArrayOf(1, 2, 3, 4, 5, 6),
            LuminancePlane.toPackedBytes(ByteBuffer.wrap(plane), rowStride = 8, pixelStride = 2, width = width, height = height),
        )
    }

    @Test
    fun readingStartsAtTheBuffersPosition_andDoesNotMoveIt() {
        val width = 2
        val height = 2
        val buffer = ByteBuffer.wrap(byteArrayOf(50, 50, 50, 1, 2, 77, 3, 4, 77))
        buffer.position(3)

        assertArrayEquals(
            byteArrayOf(1, 2, 3, 4),
            LuminancePlane.toPackedBytes(buffer, rowStride = 3, pixelStride = 1, width = width, height = height),
        )
        assertEquals("the caller's buffer must be left where it was", 3, buffer.position())
    }

    @Test
    fun aPlaneTooSmallForItsGeometry_isRejected_notReadPastTheEnd() {
        assertThrows(IllegalArgumentException::class.java) {
            LuminancePlane.toPackedBytes(ByteBuffer.wrap(ByteArray(20)), rowStride = 8, pixelStride = 1, width = 5, height = 3)
        }
        assertThrows(IllegalArgumentException::class.java) {
            LuminancePlane.toPackedBytes(ByteBuffer.wrap(ByteArray(64)), rowStride = 4, pixelStride = 1, width = 5, height = 3)
        }
        assertThrows(IllegalArgumentException::class.java) {
            LuminancePlane.toPackedBytes(ByteBuffer.wrap(ByteArray(64)), rowStride = 8, pixelStride = 1, width = 0, height = 3)
        }
    }

    @Test
    fun aQrCodeInAPaddedPlane_decodes_onceTheStrideIsHonoured() {
        val width = 300
        val height = 260
        val plane = asPaddedPlane(qrLuminance(otpauthUri, width, height), width, height, rowStride = 320)

        val packed = LuminancePlane.toPackedBytes(plane, rowStride = 320, pixelStride = 1, width = width, height = height)

        assertEquals(otpauthUri, decode(packed, width, height))
    }

    @Test
    fun theSamePaddedPlane_readTheOldWay_neverDecodes() {
        // What the analyzer used to do: hand ZXing the whole buffer and call its row length
        // `width`. Every row after the first is shifted by the padding, and there is no QR code
        // left to find. This is why the bug was device-dependent — and why this test's fixture is
        // a fair one: the same bytes decode in the test above.
        val width = 300
        val height = 260
        val plane = asPaddedPlane(qrLuminance(otpauthUri, width, height), width, height, rowStride = 320)
        val wholeBuffer = ByteArray(plane.remaining()).also { plane.duplicate().get(it) }

        assertThrows(NotFoundException::class.java) { decode(wholeBuffer, width, height) }
    }

    // --- QrAnalyzer ---------------------------------------------------------------------------

    @Test
    fun analyzer_decodesAFrameWhoseRowsArePadded_andClosesTheFrame() {
        val width = 300
        val height = 260
        val frame = FakeFrame(width, height, 320, asPaddedPlane(qrLuminance(otpauthUri, width, height), width, height, 320))
        val decoded = mutableListOf<String>()

        QrAnalyzer { decoded += it }.analyze(frame)

        assertEquals(listOf(otpauthUri), decoded)
        assertEquals("every frame must be closed exactly once or the camera stalls", 1, frame.closeCount)
    }

    @Test
    fun analyzer_decodesAFrameWhoseLastRowIsShort() {
        val width = 300
        val height = 260
        val plane = asPaddedPlane(qrLuminance(otpauthUri, width, height), width, height, 320, shortLastRow = true)
        val decoded = mutableListOf<String>()

        QrAnalyzer { decoded += it }.analyze(FakeFrame(width, height, 320, plane))

        assertEquals(listOf(otpauthUri), decoded)
    }

    @Test
    fun analyzer_onAFrameWithNoQrCode_saysNothing_andClosesTheFrame() {
        val width = 300
        val height = 260
        val blank = ByteArray(width * height) { WHITE }
        val frame = FakeFrame(width, height, width, ByteBuffer.wrap(blank))
        val calls = AtomicInteger(0)

        QrAnalyzer { calls.incrementAndGet() }.analyze(frame)

        assertEquals("no QR code in the frame is the normal case, not an event", 0, calls.get())
        assertEquals(1, frame.closeCount)
    }

    @Test
    fun analyzer_onAFrameWithImpossibleGeometry_skipsIt_withoutThrowing() {
        // A per-frame decode failure of the "this frame is unusable" kind: swallowed, next frame.
        val frame = FakeFrame(300, 260, 320, ByteBuffer.wrap(ByteArray(100)))
        val calls = AtomicInteger(0)

        QrAnalyzer { calls.incrementAndGet() }.analyze(frame)

        assertEquals(0, calls.get())
        assertEquals(1, frame.closeCount)
    }

    @Test
    fun analyzer_doesNotSwallowAnExceptionFromTheCallback() {
        // The bug: `navController.navigate` threw inside the callback, the analyzer's
        // `catch (_: Exception)` ate it, and scanning silently did nothing forever after.
        val width = 300
        val height = 260
        val frame = FakeFrame(width, height, 320, asPaddedPlane(qrLuminance(otpauthUri, width, height), width, height, 320))
        val failure = IllegalStateException("thrown by whatever consumes the scan")

        val thrown = assertThrows(IllegalStateException::class.java) {
            QrAnalyzer { throw failure }.analyze(frame)
        }

        assertSame("the callback's own exception must come out of analyze() untouched", failure, thrown)
        assertEquals("and the frame is still closed", 1, frame.closeCount)
    }

    // --- MainThreadRelay: decoded strings reach the screen on the main thread -----------------------

    @Test
    fun relay_deliversOnTheMainThread_whateverThreadDecoded() {
        val mainExecutor = ContextCompat.getMainExecutor(ApplicationProvider.getApplicationContext())
        val deliveredOn = AtomicReference<Thread?>()
        val delivered = AtomicReference<String?>()
        val done = CountDownLatch(1)
        val relay = MainThreadRelay(mainExecutor) { raw ->
            deliveredOn.set(Thread.currentThread())
            delivered.set(raw)
            done.countDown()
        }

        val analyzerThread = Thread({ relay.post(otpauthUri) }, "fake-analyzer")
        analyzerThread.start()

        assertTrue("the decoded string was never delivered", done.await(5, TimeUnit.SECONDS))
        assertEquals(otpauthUri, delivered.get())
        assertSame(
            "navigation and Compose state are main-thread-only; this is the fix for the scan " +
                "that never reached Confirm entry",
            Looper.getMainLooper().thread,
            deliveredOn.get(),
        )
    }

    @Test
    fun analyzerRunningOffTheMainThread_stillReachesItsConsumerOnTheMainThread() {
        // The two pieces as the scan screens wire them: QrAnalyzer(relay::post).
        val width = 300
        val height = 260
        val frame = FakeFrame(width, height, 320, asPaddedPlane(qrLuminance(otpauthUri, width, height), width, height, 320))
        val mainExecutor = ContextCompat.getMainExecutor(ApplicationProvider.getApplicationContext())
        val deliveredOn = AtomicReference<Thread?>()
        val delivered = AtomicReference<String?>()
        val done = CountDownLatch(1)
        val relay = MainThreadRelay(mainExecutor) { raw ->
            deliveredOn.set(Thread.currentThread())
            delivered.set(raw)
            done.countDown()
        }
        val analyzer = QrAnalyzer(relay::post)

        Thread({ analyzer.analyze(frame) }, "fake-analyzer").start()

        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertEquals(otpauthUri, delivered.get())
        assertSame(Looper.getMainLooper().thread, deliveredOn.get())
    }

    @Test
    fun relay_onceClosed_dropsLateFrames_includingOnesAlreadyOnTheirWay() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val mainExecutor = ContextCompat.getMainExecutor(ApplicationProvider.getApplicationContext())
        val calls = AtomicInteger(0)
        val relay = MainThreadRelay(mainExecutor) { calls.incrementAndGet() }

        // Posted from the main thread itself, so it cannot run until this block returns — by
        // which time the camera view has "left the screen".
        instrumentation.runOnMainSync {
            relay.post(otpauthUri)
            relay.close()
        }
        relay.post(otpauthUri) // and one decoded after the close
        instrumentation.waitForIdleSync()

        assertTrue(relay.isClosed)
        assertEquals("a frame in flight must not call into a screen that is gone", 0, calls.get())
    }

    private companion object {
        const val BLACK: Byte = 0x00
        const val WHITE: Byte = -1
    }
}
