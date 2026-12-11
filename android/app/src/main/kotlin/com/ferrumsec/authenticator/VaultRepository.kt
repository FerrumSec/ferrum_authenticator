package com.ferrumsec.authenticator

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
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
 *
 * Whether a handle is held is the app's one source of truth for "is the vault open":
 * [AppViewModel.isLocked] is derived from [isOpen], never tracked beside it. The handle therefore
 * lives in Compose snapshot state, so anything that reads [isOpen] while composing is recomposed
 * the moment the vault opens or closes. Snapshot state is safe to read from any thread, which the
 * `Dispatchers.IO` callers of [requireHandle] rely on; [open] and [close] are called on the main
 * thread only.
 */
class VaultRepository(private val vaultFile: File) {

    /** Production: the app's own vault at [VaultPaths.vaultFile]. */
    constructor(context: Context) : this(VaultPaths.vaultFile(context))

    private var handle: VaultHandle? by mutableStateOf(null)

    fun isOpen(): Boolean = handle != null

    /** Opens (or starts a fresh, empty) vault at this repository's file using 32 raw [vaultKey] bytes. */
    fun open(vaultKey: ByteArray) {
        close()
        handle = VaultHandle(vaultFile.absolutePath, vaultKey)
    }

    fun requireHandle(): VaultHandle =
        handle ?: error("Vault is not open — call open(vaultKey) after a successful unlock")

    /** Closes the native handle and drops this process's reference to it (I2/I5: nothing secret outlives the session). */
    fun close() {
        handle?.close()
        handle = null
    }

    /**
     * Closes the vault and deletes its file — and the core's temporary file beside it
     * (`<name>.tmp`, where an interrupted atomic save can leave ciphertext). Only ever called to
     * erase a vault that can no longer be opened; see `AppViewModel.eraseUnopenableVault`.
     * `true` only if the file system then says, positively, that the vault file is not there.
     */
    fun deleteVaultFile(): Boolean {
        close()
        File(vaultFile.path + TEMP_FILE_SUFFIX).delete()
        vaultFile.delete()
        return FilePresence.of(vaultFile) == Presence.ABSENT
    }

    private companion object {
        /** Must match `core/ffi`'s `TEMP_FILE_SUFFIX` (`vault_handle.rs`). */
        const val TEMP_FILE_SUFFIX = ".tmp"
    }
}
