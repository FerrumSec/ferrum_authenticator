package com.ferrumsec.authenticator

import java.security.Key

/**
 * A [KeystorePlatform] a test scripts: what `KeyStore.getKey` does on each call, which Android
 * version it claims to be, and whether the Keystore "is answering". Each field can be changed
 * between readings — a Keystore that fails once and answers the next time is the case the
 * three-valued reading exists for.
 */
internal class FakeKeystorePlatform(
    override var sdkInt: Int = 33,
    var answers: Boolean = true,
    var onLoadKey: (alias: String) -> Key? = { null },
) : KeystorePlatform {
    var loadKeyCalls = 0
    var probeCalls = 0

    override fun loadKey(alias: String): Key? {
        loadKeyCalls += 1
        return onLoadKey(alias)
    }

    /** What the probe does; by default it reports [answers]. A test may make it throw. */
    var onProbe: () -> Boolean = { answers }

    override fun answersNow(): Boolean {
        probeCalls += 1
        return onProbe()
    }
}
