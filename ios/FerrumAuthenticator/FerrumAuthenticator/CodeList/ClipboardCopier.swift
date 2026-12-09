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
//  Sprint S4, FR-ST-1: the expiry was S3's hardcoded 60s constant; it's now
//  a parameter so callers can pass `AppSettings.clipboardExpiry.seconds`,
//  making the Settings screen's "Clear clipboard" row take effect on the
//  very next copy, no restart needed. The default stays 60s so any call
//  site that doesn't pass one explicitly keeps S3's exact prior behavior.
//

import UIKit
import UniformTypeIdentifiers

enum ClipboardCopier {
    /// FR-CD-2's original default, kept as the fallback for any call site
    /// that doesn't have a live `AppSettings` to read from.
    static let defaultExpiryInterval: TimeInterval = 60

    static func copy(code: String, expiryInterval: TimeInterval = defaultExpiryInterval, now: Date = Date()) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: code]],
            options: [
                .expirationDate: now.addingTimeInterval(expiryInterval),
                .localOnly: true,
            ]
        )
    }
}
