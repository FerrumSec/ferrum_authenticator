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
//  2026-12-11 (owner's decision): the vault file is held to the strictest
//  data-protection class, `FileProtectionType.complete` — its contents can
//  be read only while the iPhone is unlocked, not merely "after the first
//  unlock since boot" as the default class allows. It is ciphertext either
//  way; this is one more layer under it.
//
//  How: with file attributes, not the app-wide data-protection entitlement
//  (the provisioning must not change). The class is set on the vault's
//  *directory*, because every save is a new file — the core writes
//  `vault.ferrumvault.tmp` beside the vault and renames it over — and a
//  new file takes the class of the directory it is created in. A vault
//  file and a leftover temporary file that are already there are raised
//  to it as well. All of it happens in `vaultFileURL`, which is called on
//  every unlock, just before the core opens the file.
//
//  Why `.complete` and not a weaker class — every moment this app touches
//  the file, and why the iPhone is unlocked then:
//
//  - Unlock (`VaultHandle` reads the file): straight after the user's own
//    Face ID / passcode, with the app in the foreground.
//  - Every save (add, edit, delete, favourite, reorder, a new HOTP code,
//    an import's merge), including the core's read-back of what it sealed
//    and the temporary file and rename: each is the direct result of a
//    tap in the foreground app. Nothing saves from the background, on a
//    timer, or on lock — locking only lets go of the handle.
//  - Export: does not touch the vault file at all; the core seals what it
//    already holds in memory.
//  - Erase (`removeVaultFile`): a confirmed tap on the Lock screen, and
//    only directory operations — a listing and unlinks — which do not
//    need the file's contents.
//  - The device-facts check at launch and before each unlock
//    (`vaultFilePresence`): reads attributes only, never contents. File
//    metadata is not covered by the protection class, so this answers
//    "present" for a vault file whose contents cannot be read right now.
//
//  And if the iPhone locks in the middle of one of these — the class key
//  is discarded about ten seconds after the phone locks — the read or the
//  write fails with an ordinary I/O error: the unlock reports "couldn't
//  read", a save reports its failure and, being atomic, leaves the vault
//  file as it was. In no case is "cannot read" taken for "no vault":
//  `vaultFilePresence` reports absence only for "no such file", and so
//  does the core when it opens the vault.
//
//  The Simulator and macOS do not store protection classes (setting one is
//  refused or ignored there), so the request is best-effort, like the
//  backup exclusion beside it, and what was actually obtained can be read
//  back with `reportedProtection`. Only a real iPhone enforces it.
//

import Foundation

enum VaultPathsError: Error, Equatable {
    case applicationSupportDirectoryUnavailable
}

/// What identifies one particular vault file on disk without reading it:
/// its file number, its size and when it was last written. Every save by
/// the core is a new file renamed into place, so any change to the vault
/// changes at least the first of these.
struct VaultFileIdentity: Equatable, Sendable {
    var fileNumber: UInt64?
    var size: UInt64?
    var modified: Date?
}

enum VaultPaths {
    /// The vault file's name within its own per-bundle-ID subdirectory of
    /// Application Support. `.ferrumvault` matches the extension
    /// `FORMAT.md` documents for the exported file — the on-device file and
    /// an exported file share one format (see `FORMAT.md` §1), so reusing
    /// the extension here is deliberate, not a copy-paste accident.
    static let vaultFileName = "vault.ferrumvault"

    /// The data-protection class the vault's directory, and so every file
    /// created in it, is held to: readable only while the iPhone is
    /// unlocked.
    static let fileProtection = FileProtectionType.complete

    /// Asks for the item at a path to be held to `fileProtection`, and
    /// says whether it now is. A parameter of `vaultFileURL` so a test can
    /// see what is asked for on platforms that store no protection classes.
    typealias FileProtectionRequest = (_ path: String) -> Bool

    /// Resolves (and creates, if missing) the directory the vault file
    /// lives in, then returns the file's own URL inside it. The
    /// `applicationSupportDirectory` parameter exists purely so tests can
    /// point this at an isolated temporary directory instead of the app's
    /// real one — production call sites never pass it.
    ///
    /// Also where the directory is excluded from backup and, with every
    /// vault file already in it, held to `fileProtection` — see the file
    /// header. Both are requests the platform may not honour (the
    /// Simulator stores no protection classes); neither failing stops the
    /// vault from opening.
    static func vaultFileURL(
        fileManager: FileManager = .default,
        applicationSupportDirectory: URL? = nil,
        requestingProtection request: FileProtectionRequest? = nil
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

        protect(
            vaultDirectory: vaultDirectory,
            fileManager: fileManager,
            request: request ?? { requestProtection(ofItemAtPath: $0, fileManager: fileManager) }
        )

        return vaultDirectory.appendingPathComponent(vaultFileName)
    }

    // MARK: File protection

    /// Holds the vault directory to `fileProtection` — first, so that
    /// whatever is created in it from here on inherits the class — and
    /// then every file already in it that is the vault's: the vault file
    /// itself, written before the directory was protected, and a
    /// temporary file an interrupted save left behind. Nothing else in the
    /// directory is touched. Returns whether every request was honoured.
    @discardableResult
    static func protect(
        vaultDirectory directory: URL,
        fileManager: FileManager = .default,
        request: FileProtectionRequest
    ) -> Bool {
        var allHeld = request(directory.path)
        let names = (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? []
        for name in names.sorted() where name.hasPrefix(vaultFileName) {
            if !request(directory.appendingPathComponent(name).path) {
                allHeld = false
            }
        }
        return allHeld
    }

    /// The real request: sets `fileProtection` on the item unless it has
    /// it already, and answers from what the file system then reports —
    /// not from the call having returned, which on a platform that ignores
    /// protection classes proves nothing.
    static func requestProtection(ofItemAtPath path: String, fileManager: FileManager = .default) -> Bool {
        if reportedProtection(ofItemAtPath: path, fileManager: fileManager) == fileProtection {
            return true
        }
        do {
            try fileManager.setAttributes([.protectionKey: fileProtection], ofItemAtPath: path)
        } catch {
            return false
        }
        return reportedProtection(ofItemAtPath: path, fileManager: fileManager) == fileProtection
    }

    /// The protection class the file system reports for the item, or `nil`
    /// when it reports none or the item cannot be looked up. Attributes
    /// only: this works on a file whose contents are locked away.
    static func reportedProtection(
        ofItemAtPath path: String,
        fileManager: FileManager = .default
    ) -> FileProtectionType? {
        let value = (try? fileManager.attributesOfItem(atPath: path))?[.protectionKey]
        if let protection = value as? FileProtectionType {
            return protection
        }
        return (value as? String).map(FileProtectionType.init(rawValue:))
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

    /// Where the vault file is, or would be — the same location
    /// `vaultFileURL` resolves, without creating, excluding or protecting
    /// anything on the way. For looking, not for opening.
    static func vaultFileLocation(
        fileManager: FileManager = .default,
        applicationSupportDirectory: URL? = nil
    ) throws -> URL {
        try vaultDirectoryURL(
            fileManager: fileManager,
            applicationSupportDirectory: applicationSupportDirectory,
            creatingApplicationSupport: false
        ).appendingPathComponent(vaultFileName)
    }

    /// Which file the vault file is right now — enough to tell, later,
    /// whether it is still the same one. Attributes only, never contents;
    /// `nil` when there is no vault file or it cannot be looked up.
    static func vaultFileIdentity(
        fileManager: FileManager = .default,
        applicationSupportDirectory: URL? = nil
    ) -> VaultFileIdentity? {
        guard let file = try? vaultFileLocation(
            fileManager: fileManager,
            applicationSupportDirectory: applicationSupportDirectory
        ), let attributes = try? fileManager.attributesOfItem(atPath: file.path) else {
            return nil
        }
        return VaultFileIdentity(
            fileNumber: (attributes[.systemFileNumber] as? NSNumber)?.uint64Value,
            size: (attributes[.size] as? NSNumber)?.uint64Value,
            modified: attributes[.modificationDate] as? Date
        )
    }

    /// Whether the vault file exists, without creating the directory it
    /// would live in. `.absent` only when the file system reported "no
    /// such file" (which a missing directory is, too); every other failure
    /// is `.unknown`.
    ///
    /// Looks at the file's attributes and never at its contents, so a
    /// vault file that exists but cannot be read — the iPhone is locked
    /// and the file is held to `fileProtection`, or the file's permissions
    /// forbid it — is `.present`, and a lookup that is itself refused is
    /// `.unknown`. Neither is ever `.absent`.
    static func vaultFilePresence(
        fileManager: FileManager = .default,
        applicationSupportDirectory: URL? = nil
    ) -> VaultFilePresence {
        do {
            let file = try vaultFileLocation(
                fileManager: fileManager,
                applicationSupportDirectory: applicationSupportDirectory
            )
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
