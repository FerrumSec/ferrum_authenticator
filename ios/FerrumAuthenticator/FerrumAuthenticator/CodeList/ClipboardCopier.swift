//
//  ClipboardCopier.swift
//  FerrumAuthenticator
//
//  Sprint S3, FR-CD-2: one-tap copy. Per `ios-platform-security`'s
//  clipboard recipe exactly — `UIPasteboard` has no separate "mark as
//  sensitive" boolean the way Android's `ClipDescription` does; on iOS,
//  `.localOnly` (keep off Universal Clipboard / Handoff / iCloud sync to
//  other devices) plus `.expirationDate` (auto-clear) together are what
//  "flagged sensitive where the OS supports it" means on this platform —
//  this is the full extent of what iOS exposes here, not a partial
//  implementation of some larger sensitive-clipboard API that doesn't
//  exist.
//
//  Invariant I2: this is one of the only two legitimate places a code
//  leaves the vault boundary going to the clipboard at all (export and
//  show-QR, neither built this sprint, are the other two seed-adjacent
//  exits) — never call `UIPasteboard` from anywhere else in this shell.
//

import UIKit
import UniformTypeIdentifiers

enum ClipboardCopier {
    /// How long a copied code survives on the pasteboard before iOS clears
    /// it automatically (FR-CD-2: "expires after 60 seconds where the OS
    /// allows").
    static let expiryInterval: TimeInterval = 60

    static func copy(code: String, now: Date = Date()) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: code]],
            options: [
                .expirationDate: now.addingTimeInterval(expiryInterval),
                .localOnly: true,
            ]
        )
    }
}
