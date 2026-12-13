//
//  ImportSizeLimit.swift
//  FerrumAuthenticator
//
//  The one size limit every import shares (owner's limit, 2026-12-11:
//  8 MiB), applied *before* the shell takes the content into memory. The
//  core enforces the same number on what it is handed, but that is too late
//  for the shell itself: each importer used to load the whole picked file
//  with `Data(contentsOf:)` first, whatever its size — a 2 GB file was read
//  in full before anything could refuse it (PRD T-07, "size and count
//  limits").
//
//  No real export comes anywhere near this: a `.ferrumvault` file or a
//  third-party export of a few hundred accounts is tens of kilobytes.
//
//  This is a size check and a bounded read, nothing more — the bytes are
//  not inspected here (I3).
//

import Foundation

enum ImportSizeLimit {
    /// 8 MiB. The largest file, and the largest pasted text (as UTF-8),
    /// an import accepts.
    static let maximumBytes = 8 * 1024 * 1024

    /// The one message for anything over the limit, file or pasted text.
    /// "8 MB" is how Files shows it; the limit itself is a little above
    /// that, so nothing Files calls 8 MB or less is refused.
    static let tooLargeMessage = "That is more than Ferrum will import at once (the limit is 8 MB), so nothing was imported."

    struct TooLarge: Error, Equatable {}

    /// Reads the file at `url` if, and only if, it is no larger than
    /// `maximumBytes`.
    ///
    /// The size the file system reports is checked first, so an oversized
    /// file is refused without a byte of it being read. The read itself is
    /// bounded as well — it stops one byte past the limit — so a file
    /// whose reported size is missing or wrong (a file provider that has
    /// not downloaded it yet, a file still being written) still cannot
    /// bring more than the limit into memory.
    ///
    /// The caller holds the security scope for `url`.
    static func read(contentsOf url: URL, maximumBytes: Int = maximumBytes) throws -> Data {
        if let reported = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, reported > maximumBytes {
            throw TooLarge()
        }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var data = Data()
        while data.count <= maximumBytes {
            guard let chunk = try handle.read(upToCount: maximumBytes + 1 - data.count), !chunk.isEmpty else {
                break
            }
            data.append(chunk)
        }
        guard data.count <= maximumBytes else {
            throw TooLarge()
        }
        return data
    }

    /// Reads the file at `url` as UTF-8 text, under the same limit —
    /// what the third-party importers do with a picked export file, whose
    /// contents are that app's secrets in the clear. `nil` when the bytes
    /// are not UTF-8.
    ///
    /// The bytes read are overwritten before this returns. The `String`
    /// they were decoded into is the caller's: it can only be dropped, and
    /// is, when the import function that asked for it returns.
    static func readText(contentsOf url: URL, maximumBytes: Int = maximumBytes) throws -> String? {
        var data = try read(contentsOf: url, maximumBytes: maximumBytes)
        return decodeUTF8(overwriting: &data)
    }

    /// Decodes `data` as UTF-8 and overwrites it with zeros, whether or
    /// not it decoded.
    static func decodeUTF8(overwriting data: inout Data) -> String? {
        defer { data.overwriteWithZeros() }
        return String(data: data, encoding: .utf8)
    }

    /// The same limit for text the user pasted, measured as the UTF-8 the
    /// core will receive.
    static func check(text: String, maximumBytes: Int = maximumBytes) throws {
        guard text.utf8.count <= maximumBytes else {
            throw TooLarge()
        }
    }
}
