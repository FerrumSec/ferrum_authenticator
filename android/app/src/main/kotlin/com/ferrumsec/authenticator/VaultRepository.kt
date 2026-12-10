package com.ferrumsec.authenticator

import android.content.Context
import java.io.File
import uniffi.ferrum_ffi.VaultHandle

/** The app-private path `core/ffi`'s `VaultHandle` opens/writes (task requirement #5). */
object VaultPaths {
    private const val VAULT_FILE_NAME = "vault.ferrumvault"

    fun vaultFile(context: Context): File = File(context.filesDir, VAULT_FILE_NAME)
}

/**
 * Thin holder for the single `VaultHandle` of the unlocked session. All parsing/crypto still
 * happens only in `core` (I3) — this class never does more than hold the handle and forward calls.
 */
class VaultRepository(private val context: Context) {

    @Volatile
    private var handle: VaultHandle? = null

    fun isOpen(): Boolean = handle != null

    /** Opens (or starts a fresh, empty) vault at [VaultPaths.vaultFile] using 32 raw [vaultKey] bytes. */
    fun open(vaultKey: ByteArray) {
        close()
        handle = VaultHandle(VaultPaths.vaultFile(context).absolutePath, vaultKey)
    }

    fun requireHandle(): VaultHandle =
        handle ?: error("Vault is not open — call open(vaultKey) after a successful unlock")

    /** Closes the native handle and drops this process's reference to it (I2/I5: nothing secret outlives the session). */
    fun close() {
        handle?.close()
        handle = null
    }
}
