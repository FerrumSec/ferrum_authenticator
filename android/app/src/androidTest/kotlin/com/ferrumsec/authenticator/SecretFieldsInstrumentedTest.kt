package com.ferrumsec.authenticator

import android.graphics.Color
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.ferrumsec.authenticator.ui.SecretFieldKeyboard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Two small properties of how the shell handles a secret on screen: the keyboard a secret is
 * typed on must not learn it ([SecretFieldKeyboard]), and the picture of a secret is painted
 * over when it is done with ([QrCodeGenerator.wipe]).
 */
@RunWith(AndroidJUnit4::class)
class SecretFieldsInstrumentedTest {

    @Test
    fun aSecretField_asksForAKeyboardThatDoesNotLearnOrCorrect() {
        val options = SecretFieldKeyboard.options

        // Password is what tells the keyboard not to add what is typed to its dictionary.
        assertEquals(KeyboardType.Password, options.keyboardType)
        assertEquals(false, options.autoCorrectEnabled)
        // A Base32 key is upper-case and an otpauth:// link is not a sentence: no "helpful"
        // capitalisation either.
        assertEquals(KeyboardCapitalization.None, options.capitalization)
    }

    @Test
    fun aQrCode_isPaintedOver_whenItIsWiped() {
        val image = QrCodeGenerator.generate("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example", sizePx = 96)
        val bitmap = image.asAndroidBitmap()

        fun darkPixels(): Int {
            var dark = 0
            for (x in 0 until bitmap.width) for (y in 0 until bitmap.height) {
                if (bitmap.getPixel(x, y) != Color.WHITE) dark += 1
            }
            return dark
        }
        assertTrue("a QR code has dark modules to begin with", darkPixels() > 100)

        QrCodeGenerator.wipe(image)

        assertEquals("nothing of the code is left in the picture", 0, darkPixels())
    }

    @Test
    fun wipingTwice_isHarmless() {
        val image = QrCodeGenerator.generate("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP", sizePx = 64)

        QrCodeGenerator.wipe(image)
        QrCodeGenerator.wipe(image)

        assertEquals(Color.WHITE, image.asAndroidBitmap().getPixel(10, 10))
    }
}
