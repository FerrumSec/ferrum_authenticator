//
//  VaultPaths.swift
//  FerrumAuthenticator
//
//  Sprint S3: picks the one app-private path the on-device vault file lives
//  at. This is pure path/filesystem bookkeeping — no vault parsing, no
//  crypto (that's `VaultHandle`, via `ffi`); invariant I3 doesn't apply to
//  "where is the file," only to what's done with its bytes.
//
//  `Application Support` (not `Documents`) is used deliberately: it is not
//  exposed to the user via the Files app / iTunes file sharing the way
//  `Documents` is, which matters even though the file itself is encrypted
//  and the vault key never lives in it (defense in depth, not the primary
//  control — the primary control is the hardware-backed key in the
//  Keychain, `VaultKeyStore`, `ThisDeviceOnly`).
//

import Foundation

enum VaultPathsError: Error, Equatable {
    case applicationSupportDirectoryUnavailable
}

enum VaultPaths {
    /// The vault file's name within its own per-bundle-ID subdirectory of
    /// Application Support. `.ferrumvault` matches the extension
    /// `FORMAT.md` documents for the exported file — the on-device file and
    /// an exported file share one format (see `FORMAT.md` §1), so reusing
    /// the extension here is deliberate, not a copy-paste accident.
    static let vaultFileName = "vault.ferrumvault"

    /// Resolves (and creates, if missing) the directory the vault file
    /// lives in, then returns the file's own URL inside it. The
    /// `applicationSupportDirectory` parameter exists purely so tests can
    /// point this at an isolated temporary directory instead of the app's
    /// real one — production call sites never pass it.
    static func vaultFileURL(
        fileManager: FileManager = .default,
        applicationSupportDirectory: URL? = nil
    ) throws -> URL {
        let baseDirectory: URL
        if let applicationSupportDirectory {
            baseDirectory = applicationSupportDirectory
        } else {
            baseDirectory = try fileManager.url(
                for: .applicationSupportDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
        }

        let bundleID = Bundle.main.bundleIdentifier ?? "com.funwayhq.FerrumAuthenticator"
        let vaultDirectory = baseDirectory.appendingPathComponent(bundleID, isDirectory: true)

        if !fileManager.fileExists(atPath: vaultDirectory.path) {
            try fileManager.createDirectory(at: vaultDirectory, withIntermediateDirectories: true)
        }

        // Best-effort belt-and-suspenders: exclude the directory from OS
        // backups even though the file inside it is already ciphertext the
        // vault key (Keychain, ThisDeviceOnly) never travels alongside —
        // this isn't what makes D7/I9's "seeds never ride OS backups" true
        // (the Keychain accessibility class is), it's an extra layer that
        // costs nothing to add. A failure here is not fatal to opening the
        // vault, so it's deliberately not thrown.
        var mutableDirectory = vaultDirectory
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try? mutableDirectory.setResourceValues(resourceValues)

        return vaultDirectory.appendingPathComponent(vaultFileName)
    }
}
