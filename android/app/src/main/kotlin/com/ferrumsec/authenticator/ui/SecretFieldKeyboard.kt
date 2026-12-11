package com.ferrumsec.authenticator.ui

import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType

/**
 * How every field that takes a secret asks for its keyboard: the Base32 setup key, a pasted list
 * of `otpauth://` links, and the export and import passphrases.
 *
 * An ordinary text field gets an ordinary learning keyboard, and what is typed into it can end
 * up in the keyboard's own dictionary and suggestions — outside this app, and outside anything
 * the app can ever clear. A password-type field tells the keyboard not to learn from it, suggest
 * for it or correct it. That is a request the keyboard honours, not something the app can
 * enforce; every mainstream keyboard does.
 *
 * This says nothing about whether the text is *shown*: masking is the field's
 * `visualTransformation`, and the setup key and the pasted list stay readable on purpose — a
 * Base32 key typed blind cannot be checked against its source.
 */
internal object SecretFieldKeyboard {
    val options = KeyboardOptions(
        capitalization = KeyboardCapitalization.None,
        autoCorrectEnabled = false,
        keyboardType = KeyboardType.Password,
    )
}
