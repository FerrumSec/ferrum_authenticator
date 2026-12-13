//
//  SecretHolders.swift
//  FerrumAuthenticator
//
//  Where the shell keeps anything that carries a seed, a passphrase or key
//  bytes while a screen needs it — and how all of it is given up the moment
//  the vault locks.
//
//  The rule (2026-12-11, shell-side half of "seeds are not wiped on lock"):
//  such a value lives in one of the holders below, never in plain `@State`,
//  and every holder registers itself with a `SecretHolderRegistry`.
//  `VaultSession.lock()` — the one place in the shell where "the vault is
//  locking" is handled — calls `wipeAll()` on that registry before anything
//  else. So the wipe is an ordinary, synchronous method call on live
//  objects: it does not wait for SwiftUI to tear a screen down, and it
//  reaches a holder inside a sheet that is still animating away. When a
//  screen goes away without a lock, its holders go with it (they are the
//  screen's `@StateObject`s) and screens that can tell they are gone also
//  wipe explicitly.
//
//  One deliberate exception: an `otpauth://` link that has been opened and
//  has not yet reached Confirm entry is held by `DeepLinkCoordinator`,
//  which is not a holder and is not wiped by a lock (owner's decision,
//  2026-12-11 — see that file).
//
//  What "wipe" can honestly mean differs by type:
//
//  - Bytes (`WipeableBytes`, and so `SecretBytes` and the vault key in
//    `ReleasedVaultKey`) are overwritten with zeros, in place, in memory
//    this process allocated itself — including under a `Data` that was
//    handed out sharing that memory.
//  - A Swift `String` (a passphrase, a typed or pasted secret, an
//    `otpauth://` link, the `secretBase32` inside an `FfiEntryDraft`)
//    cannot be overwritten: it is immutable, may be shared, and may live
//    in several copies. For these, wiping means dropping the last
//    reference the shell holds. The storage is then freed, not zeroed.
//    That is the most Swift allows, and nothing here claims more.
//
//  No UI, no Keychain, no core: everything in this file is tested without a
//  device (`SecretHolderTests`).
//

import Combine
import Foundation

/// Something that holds a seed, a passphrase or key bytes outside the core
/// and can give it up.
@MainActor
protocol SecretHolder: AnyObject {
    /// Gives up what is held: bytes are overwritten, everything else is
    /// dropped. Safe to call any number of times.
    func wipe()
}

/// Every live `SecretHolder`, held weakly. `VaultSession.lock()` wipes them
/// all; a holder that has been deallocated simply is not there any more.
@MainActor
final class SecretHolderRegistry {
    /// The app's one registry. There is one vault per process, so there is
    /// one set of things to wipe when it locks; tests make their own.
    static let shared = SecretHolderRegistry()

    private struct Entry {
        weak var holder: (any SecretHolder)?
    }

    private var entries: [ObjectIdentifier: Entry] = [:]

    init() {}

    func register(_ holder: any SecretHolder) {
        entries = entries.filter { $0.value.holder != nil }
        entries[ObjectIdentifier(holder)] = Entry(holder: holder)
    }

    /// Wipes every holder that is still alive.
    func wipeAll() {
        for entry in entries.values {
            entry.holder?.wipe()
        }
        entries = entries.filter { $0.value.holder != nil }
    }

    /// How many registered holders are still alive.
    var liveHolderCount: Int {
        entries.values.filter { $0.holder != nil }.count
    }
}

// MARK: - Text

/// A passphrase, a typed secret key or a pasted list: text behind a field.
/// Wiping drops it (see the file header: a `String` cannot be overwritten).
@MainActor
final class SecretText: ObservableObject, SecretHolder {
    @Published var text = ""

    /// How often text has been wiped out of this holder. A field that is
    /// drawn from the holder and stays on screen after a wipe takes this
    /// as its identity (`.id(holder.wipes)`), so that the wipe replaces
    /// the field itself: a text view keeps its own undo history, and the
    /// text that was wiped must not be something "undo" can bring back
    /// (the pasted list — `PlainListImportView`). Not published by
    /// itself: it only ever changes together with `text`, which is.
    private(set) var wipes = 0

    init(registry: SecretHolderRegistry = .shared) {
        registry.register(self)
    }

    func wipe() {
        if !text.isEmpty {
            wipes &+= 1
            text = ""
        }
    }
}

// MARK: - One value

/// One seed-bearing value a screen is showing, such as the `otpauth://`
/// link behind "Show QR code". Wiping drops it.
@MainActor
final class SecretValue<Value>: ObservableObject, SecretHolder {
    @Published private(set) var value: Value?

    init(registry: SecretHolderRegistry = .shared) {
        registry.register(self)
    }

    func hold(_ value: Value) {
        self.value = value
    }

    func wipe() {
        if value != nil {
            value = nil
        }
    }
}

// MARK: - Values waiting on a screen

/// Names one value in a `SecretSlots` without carrying anything of it —
/// what goes into a navigation path instead of the value itself.
struct SecretToken: Hashable, Sendable {
    private let id = UUID()
}

/// Values handed from one screen to the next — a scanned or typed account
/// waiting on Confirm entry. The navigation path carries only a
/// `SecretToken`; the value stays here, where the lock can reach it, and is
/// released when the screen that needed it goes away.
@MainActor
final class SecretSlots<Value>: ObservableObject, SecretHolder {
    @Published private var values: [SecretToken: Value] = [:]

    init(registry: SecretHolderRegistry = .shared) {
        registry.register(self)
    }

    func hold(_ value: Value) -> SecretToken {
        let token = SecretToken()
        values[token] = value
        return token
    }

    func value(for token: SecretToken) -> Value? {
        values[token]
    }

    /// Drops the one value `token` names.
    func release(_ token: SecretToken) {
        if values[token] != nil {
            values[token] = nil
        }
    }

    func wipe() {
        if !values.isEmpty {
            values = [:]
        }
    }

    var count: Int { values.count }
}

// MARK: - Bytes

/// Bytes that can really be overwritten: a buffer this object allocated
/// and owns, so there is no copy-on-write to make "overwrite" silently mean
/// "overwrite a copy". `wipe()` zeroes it in place; so does releasing the
/// object, before the memory is given back.
///
/// `data` hands the bytes out *without copying them*: whoever holds that
/// `Data` — the core for the length of one call, a file document while a
/// save sheet is open — is looking at this same buffer, keeps it alive,
/// and sees zeros once `wipe()` has run. That is deliberate. One limit of
/// `Data` itself applies and is not hidden: a `Data` of 14 bytes or fewer
/// always stores its bytes inline, as a copy of its own, so sharing only
/// holds for anything longer — which the 32-byte vault key and any
/// exported file are.
///
/// What this cannot reach either: copies the *receiver* makes. The core
/// copies the key into its own memory; the system writes a document out
/// through its own buffers. Those are theirs.
final class WipeableBytes: @unchecked Sendable {
    /// Owned by this object; `nil` only when there are no bytes at all.
    private let base: UnsafeMutableRawPointer?
    /// How many bytes are held. Not secret, and unchanged by `wipe()`.
    let count: Int
    private let stateLock = NSLock()
    private var wiped = false

    /// Copies `bytes` into a buffer of this object's own. What was passed
    /// in stays the caller's to overwrite or drop.
    init<Bytes: ContiguousBytes>(copying bytes: Bytes) {
        var count = 0
        var base: UnsafeMutableRawPointer?
        bytes.withUnsafeBytes { source in
            guard let address = source.baseAddress, source.count > 0 else { return }
            let buffer = UnsafeMutableRawPointer.allocate(byteCount: source.count, alignment: 1)
            buffer.copyMemory(from: address, byteCount: source.count)
            base = buffer
            count = source.count
        }
        self.count = count
        self.base = base
    }

    deinit {
        if let base {
            _ = memset_s(base, count, 0, count)
            base.deallocate()
        }
    }

    /// The UTF-8 bytes of `text`. The `String` itself is the caller's to
    /// drop; it cannot be overwritten.
    static func utf8(of text: String) -> WipeableBytes {
        var text = text
        return text.withUTF8 { WipeableBytes(copying: UnsafeRawBufferPointer($0)) }
    }

    /// The bytes as a `Data` that shares this buffer (see the type's own
    /// comment for the one case in which `Data` copies regardless). The
    /// `Data` keeps this object, and with it the buffer, alive for as long
    /// as it — or any copy sharing its storage — exists, so it can never
    /// be left pointing at freed memory; it reads as zeros after `wipe()`.
    var data: Data {
        guard let base else { return Data() }
        return Data(bytesNoCopy: base, count: count, deallocator: .custom { [self] _, _ in
            // Nothing to free here: the buffer is this object's, released
            // in `deinit`. Capturing `self` is the point — it is what
            // keeps the buffer alive under the `Data`.
            _ = self
        })
    }

    /// Reads the buffer where it is, without handing out a `Data`.
    func withUnsafeBytes<Result>(_ body: (UnsafeRawBufferPointer) throws -> Result) rethrows -> Result {
        try body(UnsafeRawBufferPointer(start: base, count: count))
    }

    /// Overwrites the buffer with zeros, in place. Everything sharing it
    /// through `data` reads zeros from here on.
    func wipe() {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !wiped else { return }
        wiped = true
        if let base {
            _ = memset_s(base, count, 0, count)
        }
    }

    var isWiped: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return wiped
    }
}

extension Array where Element == UInt8 {
    /// Overwrites every byte with zero, in place. Call it on the variable
    /// that owns the array: a copy made elsewhere is not reached.
    mutating func overwriteWithZeros() {
        withUnsafeMutableBytes { buffer in
            if let base = buffer.baseAddress, buffer.count > 0 {
                _ = memset_s(base, buffer.count, 0, buffer.count)
            }
        }
    }
}

extension Data {
    /// Overwrites every byte with zero. In place when this is the only
    /// reference to the storage — which is the case for a local variable
    /// nobody else was handed; otherwise it is this variable's own copy
    /// that is zeroed and the shared storage is left to its other owner.
    mutating func overwriteWithZeros() {
        if !isEmpty {
            resetBytes(in: startIndex..<endIndex)
        }
    }
}

/// Seed-bearing bytes a screen holds until they have been used — the
/// plain-text export between the core producing it and the save sheet
/// taking it. Wiping overwrites them.
@MainActor
final class SecretBytes: ObservableObject, SecretHolder {
    @Published private var bytes: WipeableBytes?

    init(registry: SecretHolderRegistry = .shared) {
        registry.register(self)
    }

    /// Takes over `bytes`, overwriting whatever was held before.
    func hold(_ bytes: WipeableBytes) {
        self.bytes?.wipe()
        self.bytes = bytes
    }

    /// The held bytes, sharing their buffer (see `WipeableBytes.data`);
    /// `nil` when nothing is held.
    var data: Data? { bytes?.data }

    var isHolding: Bool { bytes != nil }

    func wipe() {
        if let bytes {
            bytes.wipe()
            self.bytes = nil
        }
    }
}
