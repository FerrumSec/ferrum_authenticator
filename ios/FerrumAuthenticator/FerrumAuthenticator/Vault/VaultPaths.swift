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
//  2026-12-11: also answers "is there a vault file?" (`vaultFilePresence`)
//  and removes it (`removeVaultFile`), for `DeviceVaultFacts` and
//  `VaultEraser`. Neither creates anything, and "absent" is only ever
//  reported when the file system itself said "no such file" — a lookup
//  that failed for any other reason is `.unknown`, because the two
//  decisions resting on this (first run; erase) must not be taken on a
//  guess.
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
        let vaultDirectory = try vaultDirectoryURL(
            fileManager: fileManager,
            applicationSupportDirectory: applicationSupportDirectory,
            creatingApplicationSupport: true
        )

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

    /// The directory the vault file lives in. Creates nothing unless
    /// `creatingApplicationSupport` is set, and then only the system's own
    /// Application Support directory, never the vault's.
    private static func vaultDirectoryURL(
        fileManager: FileManager,
        applicationSupportDirectory: URL?,
        creatingApplicationSupport: Bool
    ) throws -> URL {
        let baseDirectory: URL
        if let applicationSupportDirectory {
            baseDirectory = applicationSupportDirectory
        } else {
            baseDirectory = try fileManager.url(
                for: .applicationSupportDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: creatingApplicationSupport
            )
        }
        let bundleID = Bundle.main.bundleIdentifier ?? "com.ferrumsec.authenticator"
        return baseDirectory.appendingPathComponent(bundleID, isDirectory: true)
    }

    /// Whether the vault file exists, without creating the directory it
    /// would live in. `.absent` only when the file system reported "no
    /// such file" (which a missing directory is, too); every other failure
    /// is `.unknown`.
    static func vaultFilePresence(
        fileManager: FileManager = .default,
        applicationSupportDirectory: URL? = nil
    ) -> VaultFilePresence {
        do {
            let file = try vaultDirectoryURL(
                fileManager: fileManager,
                applicationSupportDirectory: applicationSupportDirectory,
                creatingApplicationSupport: false
            ).appendingPathComponent(vaultFileName)
            _ = try fileManager.attributesOfItem(atPath: file.path)
            return .present
        } catch {
            return isNoSuchFile(error) ? .absent : .unknown
        }
    }

    /// Removes the vault file, together with anything else in its
    /// directory whose name begins with the vault file's — the core writes
    /// each save to a temporary file of that kind first, and an
    /// interrupted save can leave one behind. Nothing else is touched.
    /// "Already gone" is success; any other failure is thrown.
    static func removeVaultFile(
        fileManager: FileManager = .default,
        applicationSupportDirectory: URL? = nil
    ) throws {
        let directory = try vaultDirectoryURL(
            fileManager: fileManager,
            applicationSupportDirectory: applicationSupportDirectory,
            creatingApplicationSupport: false
        )
        let names: [String]
        do {
            names = try fileManager.contentsOfDirectory(atPath: directory.path)
        } catch where isNoSuchFile(error) {
            return
        }
        for name in names where name.hasPrefix(vaultFileName) {
            do {
                try fileManager.removeItem(at: directory.appendingPathComponent(name))
            } catch where isNoSuchFile(error) {
                continue
            }
        }
    }

    /// Whether `error` is the file system saying the item does not exist,
    /// in any of the forms Foundation reports that.
    static func isNoSuchFile(_ error: Error) -> Bool {
        let error = error as NSError
        switch error.domain {
        case NSCocoaErrorDomain:
            return error.code == NSFileNoSuchFileError || error.code == NSFileReadNoSuchFileError
        case NSPOSIXErrorDomain:
            return error.code == Int(ENOENT)
        default:
            return false
        }
    }
}
