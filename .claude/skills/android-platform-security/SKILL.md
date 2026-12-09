---
name: android-platform-security
description: Concrete Kotlin/Compose APIs for hardware-backed keys, biometric lock, screenshot/switcher privacy, clipboard, QR scanning, and accessibility on Android. Use alongside the android-shell-engineer agent whenever implementing lock, key storage, clipboard, camera, or accessibility code for the Android shell.
---

# Android platform security patterns

This is the "how" that pairs with the `android-shell-engineer` agent's rules and the
`invariant-gates` skill's "what." Load this one when you're about to write the actual Kotlin, not
just plan the task.

## Hardware-backed vault key (I5)

- Generate the vault key's wrapping key via `AndroidKeyStore` with
  `KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT or PURPOSE_DECRYPT)`, setting
  `setUserAuthenticationRequired(true)` and, on API 30+,
  `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)` so the
  passcode fallback (FR-LK-1) is enforced by the keystore itself, not just app logic.
- Call `setIsStrongBoxBacked(true)` where the device reports `PackageManager.FEATURE_STRONGBOX_KEYSTORE`,
  with a fallback path (catch `StrongBoxUnavailableException`) to a non-StrongBox hardware key — the
  PRD's "StrongBox where present" phrasing means this must degrade gracefully, not require it.
- **`setInvalidatedByBiometricEnrollment(true)` does not reliably work on a key that also allows
  `AUTH_DEVICE_CREDENTIAL`.** Confirmed during S2 (both the implementing agent and
  `security-invariant-reviewer`, independently): on a key built with both flags, `KeyInfo
  .isInvalidatedByBiometricEnrollment()` reads back `false` — the passcode fallback defeats the
  enrollment-invalidation guarantee, so FR-LK-4 silently doesn't fire. See the
  `android-two-key-fr-lk4` memory for the full writeup. **Use two keys, not one:**
  1. The normal unlock key — passcode-fallback allowed (`AUTH_BIOMETRIC_STRONG or
     AUTH_DEVICE_CREDENTIAL`), used to actually wrap/unwrap the vault key. This is what S2 already
     built; keep it as-is.
  2. A second, biometric-only key (`AUTH_BIOMETRIC_STRONG` alone, no device-credential fallback),
     set with `setInvalidatedByBiometricEnrollment(true)`. Its only job is detection: attempt an
     operation with it whenever a biometric prompt is used, and catch
     `KeyPermanentlyInvalidatedException` as the real signal that enrollment changed. On that
     signal, force a passcode re-auth (and regenerate key 2) before the next biometric unlock is
     allowed — this is what actually satisfies FR-LK-4 without weakening key 1's passcode fallback.
- Exclude the keystore entry and any app-private vault file from Auto Backup: set
  `android:allowBackup="false"` on the application, or scope an explicit backup rules XML
  (`android:fullBackupContent`) that excludes the vault file by path — this is the concrete
  mechanism behind D7/T-09 ("seeds never ride OS backups").

## App lock and auto-lock (FR-LK-1, FR-LK-2, FR-LK-5)

- Use `BiometricPrompt` with `BiometricManager.Authenticators.BIOMETRIC_STRONG or
  DEVICE_CREDENTIAL` so the system handles the passcode fallback — don't build a custom PIN entry
  screen as the fallback; the OS one is what FR-LK-1 means by "falling back to the device passcode."
- Auto-lock: use `ProcessLifecycleOwner` (not a per-Activity `onStop`) to detect the whole app going
  to background, since a per-Activity signal fires on internal navigation too and will false-trigger
  the lock. Start the idle timer (or lock immediately) on `ON_STOP`, cancel it on `ON_START`.
- Re-authentication for export/show-QR/delete (FR-LK-5) is a separate `BiometricPrompt` invocation
  scoped to that action — don't conflate it with "is the app currently unlocked."

## Switcher and screenshot privacy (FR-LK-3)

- Set `window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)`
  on every `Activity`/Compose screen that can show a code or a secret — this blocks both screenshots
  and the recent-apps thumbnail in one call on Android, unlike iOS where the two need separate
  handling. Apply it in `onCreate` before the first frame, not reactively.
- Double-check `FLAG_SECURE` survives screen recomposition and navigation between Compose
  destinations that share one Activity — it's a Window-level flag, not a per-composable one, so a
  single-Activity Compose app needs it set once at the Activity hosting all sensitive screens, and
  explicitly cleared only on screens that are genuinely safe to capture (e.g. onboarding).

## Clipboard (FR-CD-2)

- On API 33+, set `ClipDescription.EXTRA_IS_SENSITIVE` to `true` on the `ClipData` before calling
  `ClipboardManager.setPrimaryClip` — this suppresses the clipboard-content preview the OS shows by
  default.
- Android's clipboard API has no built-in expiry. Implement it yourself: schedule a check (e.g. via
  `Handler.postDelayed` while the app is foregrounded, or a `WorkManager` one-shot if background
  execution is acceptable under the no-background-work non-functional target) that clears the
  clipboard only if it still holds the code you set — check `ClipboardManager.primaryClip` content
  before clearing, since the user may have copied something else since.

## QR scanning (FR-AC-1)

- Use `CameraX` (`ImageAnalysis` use case) with an open-source decoder such as ZXing's
  `MultiFormatReader` run against the analyzed frame's luminance data — not Google ML Kit's barcode
  scanning (closed SDK) and not Play Services' scanner (I6 explicitly excludes both in the PRD).
- Request `CAMERA` permission at runtime with `ActivityResultContracts.RequestPermission`, showing
  the explanation screen before the system dialog, matching the PRD's first-run flow.
- Decode entirely within the app process before handing the raw string to the `ffi` crate's
  `parse_otpauth` — CameraX/ZXing produce the string, they never touch vault data.

## Accessibility (FR-AX-1, FR-AX-2)

- Code list rows: set `Modifier.semantics { contentDescription = "1 2 3 4 5 6" }` (spaced digits) on
  the code text so TalkBack reads it digit by digit, and expose time-left as a separate
  `contentDescription` string (e.g. "18 seconds remaining"), not just the countdown ring's visual
  progress.
- Respect `LocalDensity` / font-scale from `Configuration.fontScale` — test the code list at the
  largest system font size for clipping, same screen the PRD calls out as the tightest layout.
- Check `Settings.Global.ANIMATOR_DURATION_SCALE` (or `LocalAccessibilityManager`/
  `ReduceMotion`-equivalent on the Compose version in use) before animating the time-left ring or
  onboarding transitions; fall back to a static or discrete-step indicator when the user has reduced
  animations at the system level.

## Compose state hygiene

- Don't put a decrypted secret or vault key in `rememberSaveable` — it's backed by the saved-instance
  state `Bundle`, which can be written to disk by the OS (e.g. for process restoration), defeating
  the "wipe on lock" invariant (I2). Plain `remember` (in-memory only, cleared on process death) is
  the ceiling for anything secret; codes (the 6–8 digit output) are fine there, the seed and vault
  key are not.
