---
name: ios-platform-security
description: Concrete Swift/SwiftUI APIs for hardware-backed keys, biometric lock, screenshot/switcher privacy, clipboard, QR scanning, and accessibility on iOS. Use alongside the ios-shell-engineer agent whenever implementing lock, key storage, clipboard, camera, or accessibility code for the iOS shell.
---

# iOS platform security patterns

This is the "how" that pairs with the `ios-shell-engineer` agent's rules and the `invariant-gates`
skill's "what." Load this one when you're about to write the actual Swift, not just plan the task.

## Hardware-backed vault key (I5)

- Generate the vault key's wrapping key in the Secure Enclave with `SecKeyCreateRandomKey`, class
  `kSecAttrKeyClassPrivate`, `kSecAttrTokenID: kSecAttrTokenIDSecureEnclave`.
- Gate access with `SecAccessControlCreateWithFlags`. Use `.biometryCurrentSet` (not `.biometryAny`)
  so a newly enrolled fingerprint/face invalidates the old access control automatically — this is
  what FR-LK-4 asks for, and it's a one-line flag choice, not custom invalidation logic.
- Add `.userPresence` (or `.biometryCurrentSet` combined with a passcode fallback) so a device with
  biometrics disabled still requires the passcode — never silently skip authentication.
- Store the Secure Enclave key reference itself in the Keychain (`kSecClass: kSecClassKey`,
  `kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) — `ThisDeviceOnly` is what
  keeps it out of iCloud Keychain sync (D7/I9's "no OS backups" rule applies to Keychain sync too,
  not just file-level backup exclusion).
- Authenticate with `LAContext.evaluateAccessControl` (ties the prompt to the specific access
  control you set, rather than a generic `LAPolicy` check) before releasing the key to decrypt.

## App lock and auto-lock (FR-LK-1, FR-LK-2, FR-LK-5)

- Use `LAContext.evaluatePolicy(.deviceOwnerAuthentication, ...)` for the lock screen itself — this
  policy falls back to the device passcode automatically when biometrics fail or aren't available,
  satisfying FR-LK-1 without separate fallback code.
- Auto-lock: observe `UIApplication.willResignActiveNotification` to start the idle timer (or lock
  immediately, per the "immediately" default) and `UIApplication.didBecomeActiveNotification` to
  re-check it. Resigning active fires on the app switcher and on an incoming call/notification
  center swipe alike — both must re-lock.
- Re-authentication for export/show-QR/delete (FR-LK-5) is a fresh `evaluatePolicy` call scoped to
  that action, not a check of "is the app currently unlocked" — the two are deliberately different
  gates in the PRD.

## Switcher and screenshot privacy (FR-LK-3)

- iOS has no `FLAG_SECURE` equivalent — screenshots cannot be blocked outright (the PRD states this
  as accepted residual risk under T-05). What you can and must do:
  - Blank the app-switcher snapshot: in `applicationDidEnterBackground` (or on
    `willResignActiveNotification`), swap the visible view for a privacy overlay (a plain branded
    view with no codes/secrets) before the system captures the snapshot, then swap back in
    `didBecomeActiveNotification`.
  - Detect `UIApplication.userDidTakeScreenshotNotification` to react (e.g. show a warning) — this
    is detection, not prevention; don't present it to the user as if it blocks the capture.
  - For the one deliberately sensitive view (show-QR, FR-OR-5), set
    `UITextField.isSecureTextEntry`-style capture protection isn't applicable to QR images; instead
    rely on re-authentication plus the screenshot-notification warning, and state the limitation
    rather than implying iOS blocks capture there.

## Clipboard (FR-CD-2)

- Copy with `UIPasteboard.general.setItems([[UTType.plainText.identifier: code]], options: [
  .expirationDate: Date().addingTimeInterval(60), .localOnly: true])` — `expirationDate` auto-clears
  the pasteboard entry, `localOnly` keeps it out of Universal Clipboard / Handoff sync to other
  devices, which matters as much as the expiry for a seed-derived code.

## QR scanning (FR-AC-1)

- Use `AVCaptureMetadataOutput` with `metadataObjectTypes = [.qr]` (the system's on-device
  detector) — not a third-party or cloud-backed scanning SDK (I6). Decode happens entirely on-
  device before the raw string is ever passed to the `ffi` crate's `parse_otpauth`.
- Request camera permission with a clear purpose string in `Info.plist`
  (`NSCameraUsageDescription`) and show the explanation screen *before* the system prompt appears,
  per the PRD's first-run flow — asking cold produces worse permission-grant rates and isn't what
  the PRD specifies anyway.

## Accessibility (FR-AX-1, FR-AX-2)

- Code list rows: don't let VoiceOver read "123456" as a six-digit number in one breath. Set
  `.accessibilityLabel` to a spelled-out, spaced string (e.g. "1 2 3 4 5 6") so it's read digit by
  digit, and add a second `.accessibilityValue` or combined label for time-left as text (e.g. "18
  seconds remaining"), never relying on the countdown ring's color/motion alone.
- Use `.dynamicTypeSize` and test up to `.accessibility5` (the largest accessibility size) — check
  the code list specifically, since it's the one screen with the least layout slack.
- Respect `UIAccessibility.isReduceMotionEnabled` before running the time-left ring animation or any
  onboarding motion; fall back to a static or discrete-step indicator.

## SwiftUI state hygiene

- Don't hold a decrypted secret or vault key in `@State`/`@StateObject` any longer than the view
  that needs it is alive, and never in anything that SwiftUI might persist (`@SceneStorage`,
  `@AppStorage`) — those are backed by the defaults database and user activity state, not memory
  wiped on lock. Codes (the 6–8 digit output) are fine in view state per the architecture's I2 rule;
  the seed and vault key are not.
