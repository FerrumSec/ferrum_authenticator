# App Store & Google Play listing

Draft store-listing copy and the metadata fields each console asks for, grounded in the PRD's
confirmed decisions (D1–D8) and "Release, distribution and business model" section. Everything
marked **[NEEDS INPUT]** is a real decision or asset only the team can supply — it is not
guessable from the repo, and this file doesn't invent a placeholder value for it. Everything else
is ready to paste into App Store Connect / Google Play Console as a first draft; adjust tone to
taste, but keep the factual claims (no account, no network, no data collected, open source, free)
exactly as worded — they're load-bearing per the PRD's privacy/compliance section and the
app's own invariants (I1–I9).

Character counts below are the hard limits each console enforces at the time of writing (2026) —
re-check before submitting, both consoles tighten these without much notice.

---

## Shared facts (both stores)

| Field | Value |
| --- | --- |
| App name | Ferrum Authenticator |
| Developer / publisher | **Tele Spark Ltd** (FerrumSec is a division of it). Apple Developer team `8FVJS5JRHD`, confirmed by the owner on 2026-12-26. **[NEEDS INPUT]**: the Google Play Console account is likely Tele Spark Ltd too, not confirmed |
| Bundle ID / Package name | `com.ferrumsec.authenticator` (same on both platforms) |
| Version | 1.0 (marketing version); Android `versionName` `1.0.0`, `versionCode` 1 |
| Category | Primary: Utilities. Secondary (if offered): Productivity |
| Price | Free — no ads, no in-app purchases, no account (D6) |
| License | MIT, full source at `https://github.com/FerrumSec/ferrum_authenticator` (D5) |
| Support URL | `https://authenticator.ferrumsec.com/` (owner, 2026-12-26) |
| Support email | `enquiries@telespark.co.uk` (owner, 2026-12-26) |
| Privacy policy URL | `https://authenticator.ferrumsec.com/privacy/` (live, checked 2026-12-26). It gives the support address |
| Marketing / website URL | `https://authenticator.ferrumsec.com/` (live) |

---

## Description copy

### Short tagline / subtitle

Use verbatim or adapt — this is the one line shown next to the icon on both stores.

> **Your codes never leave your phone.**

Alternates, if a different angle is wanted:
- "Offline two-factor codes, open source."
- "No account. No cloud. Just your codes."

### Full description (both stores accept long-form; App Store caps at 4000 characters, Google Play "full description" also caps at 4000)

```
Ferrum Authenticator generates your two-factor codes without ever needing an account, a network
connection, or a reason to trust a stranger's server.

YOUR CODES NEVER LEAVE THIS PHONE
No account. No cloud. No network access. Every code is generated and stored only on your device —
Ferrum has no server to send anything to, even if it wanted to. The Android build ships without
the internet permission at all, so this isn't a promise, it's enforced by the operating system.

ADD ACCOUNTS YOUR WAY
Scan a QR code, type a setup key by hand, or bring your accounts over from Google Authenticator,
Aegis, 2FAS, Ente, or Proton Pass with a built-in importer.

LOCKED TO YOU
Face ID, Touch ID, fingerprint, or your device passcode unlocks the app — nothing is visible
before you authenticate. Codes are hidden in the app switcher, and Android blocks screenshots of
every screen that shows a code or secret.

BACK UP ON YOUR OWN TERMS
Export your whole vault to one encrypted file, protected by a passphrase only you know. Your
codes never ride your phone's automatic cloud backup — the encrypted export is the only way they
leave the device, and only when you choose to.

BUILT TO BE CHECKED, NOT JUST TRUSTED
Ferrum Authenticator is free and open source (MIT license). The entire app — the cryptography,
the parsing, every line that touches your codes — is public and auditable on GitHub. An
authenticator that can't be inspected is asking for trust it hasn't earned; this one doesn't ask.

FULLY ACCESSIBLE
Full screen-reader support (VoiceOver and TalkBack), codes read digit by digit, support for your
system's largest text size and reduced-motion settings.

WHAT IT DOESN'T DO (ON PURPOSE)
No account to sign up for. No ads. No analytics or crash-reporting SDKs watching you. No paid
tier. No way for Ferrum to see your codes, your accounts, or that you even use this app.

A note on backups: because Ferrum holds no data at all, we cannot recover a lost code or reset a
forgotten export passphrase. Export regularly, and keep that file somewhere safe. The key that
protects your vault is tied to your phone's own screen lock, so removing that lock makes the vault
unopenable — export a backup before you change it.

Ferrum Authenticator supports standard TOTP and HOTP codes (RFC 6238 / RFC 4226) and works with
any service that offers two-factor authentication through an authenticator app.
```

### Keywords (App Store "Keywords" field, 100 characters, comma-separated, no spaces after commas to save room)

```
2fa,authenticator,totp,hotp,otp,two factor,mfa,security,offline,privacy,open source,backup codes
```
(96 characters — fits, with 4 to spare. Recount before submitting if this list changes; App Store
Connect rejects it outright over the 100-character limit rather than silently truncating.)

### Google Play "short description" (80 characters max)

```
Offline, open-source two-factor codes. No account, no cloud, no tracking.
```
(73 characters — fits with room to spare.)

---

## App Store Connect — fields and where this task leaves them

| Field | Draft value / status |
| --- | --- |
| App name (30 char max) | `Ferrum Authenticator` (20 chars — fits) |
| Subtitle (30 char max) | `Offline 2FA codes, open source` (30 chars — fits exactly; recount before submitting, since the limit is enforced strictly) |
| Promotional text (170 char, editable without a new build) | Reuse the short tagline + one line, e.g. "Your codes never leave your phone. Free, open source, and offline by design — no account, no ads, no tracking." |
| Description | See "Full description" above |
| Keywords | See above — 96/100 chars, fits |
| Support URL | `https://authenticator.ferrumsec.com/` (owner, 2026-12-26) |
| Marketing URL | `https://authenticator.ferrumsec.com/` |
| Primary category | Utilities |
| Secondary category | Productivity (optional) |
| Age rating | Answer Apple's questionnaire as "None" for every content category (violence, mature themes, gambling, etc.) — v1 has no such content. Expected result: 4+. |
| Copyright | `2026 Tele Spark Ltd` — proposed, now that a company publishes the app; confirm. `LICENSE` says "Ferrum Authenticator contributors", which covers the source code |
| App Privacy (privacy "nutrition label") | **Data Not Collected** — per the PRD's privacy/compliance table, nothing is collected or transmitted. Walk through Apple's privacy questionnaire answering "No" to every data-collection category (contact info, identifiers, usage data, diagnostics, etc.) — the app genuinely has no way to collect any of it (D8, no `INTERNET` capability, no analytics SDK) |
| Encryption / export compliance | The app brings its own implementation of standard algorithms (Argon2id, XChaCha20-Poly1305) and uses it only to protect the user's own vault and export files. Answer in App Store Connect: **standard encryption algorithms instead of, or in addition to, Apple's**; distribution in France: **No**. App Store Connect confirmed on 2026-12-26 that these answers need no document. It also offers the `Info.plist` key again; it stays out, so that the questions are asked for each build and France cannot be added without them. For France it asks for the French encryption declaration (ANSSI). The app no longer declares itself exempt (owner, 2026-12-26: `ITSAppUsesNonExemptEncryption` removed; TestFlight builds 1 and 2 still carry it, so **neither is to be submitted for release**). Still to check with an export adviser: whether the app is exempt after all, and whether a yearly US self-classification report is required. This isn't legal advice |
| Availability | All countries except **France** at launch (owner, 2026-12-26); add France once the declaration is approved |
| Bundle ID | `com.ferrumsec.authenticator` (already set in the Xcode project) |
| SKU | `com.ferrumsec.authenticator`, the same as the bundle ID (owner, 2026-12-26; internal only, cannot be changed after the app record is created) |
| Build | Upload via Xcode/`xcodebuild` once a release-signed archive exists — not yet built this session |
| Screenshots | See "Screenshots and graphics" below |
| App icon (1024×1024, no alpha, no rounded corners — App Store applies the mask) | Export from the Quar Animator "Ferrum Suite" design file per `assets/README.md` / `quar-design-source` skill, not hand-drawn |
| TestFlight beta info | PRD calls for a TestFlight beta "two sprints before v1.0" — not yet started |

---

## Google Play Console — fields and where this task leaves them

| Field | Draft value / status |
| --- | --- |
| App name (30 char max) | `Ferrum Authenticator` (20 chars) |
| Short description (80 char max) | See above |
| Full description (4000 char max) | See "Full description" above |
| App category | Tools (Play's closest equivalent to Utilities) |
| Tags | 2FA / Authenticator-adjacent tags as offered by Play Console's own tag picker at submission time |
| Contact details (email required; website/phone optional) | Email `enquiries@telespark.co.uk`; website `https://authenticator.ferrumsec.com/` |
| Privacy policy URL | `https://authenticator.ferrumsec.com/privacy/` — same page as the App Store one |
| Package name | `com.ferrumsec.authenticator` (already set in `build.gradle.kts`) |
| Content rating questionnaire | Answer every category "No"/"None" — no violence, no user-generated content, no gambling, no location sharing. Expected result: Everyone / PEGI 3 |
| Target audience | Not designed for children; set minimum age appropriately (PRD has no age-specific content, but this app manages security credentials — an adult-oriented utility is the honest answer, not a children's-app declaration) |
| Data safety section | **No data collected, no data shared.** Walk through every category (location, personal info, financial info, messages, photos/videos, audio, files, app activity, device/other IDs) and answer "No data collected" for all of them — matches the App Store privacy label and is true per D8 (no `INTERNET` permission at all in the manifest) |
| Ads | Declare "No, this app does not contain ads" |
| Government app / COVID-19 app declarations | No (not applicable) |
| Store listing — Data safety "why collected" exceptions | None needed; nothing is collected |
| Pricing & distribution | Free; select all countries unless there's a reason to restrict (none identified in the PRD) |
| App signing | Use Play App Signing (Google-recommended default). Upload with the upload key: `android/release-bundle.sh`, see `android/README.md` |
| Release track | Start on a closed testing track per the PRD's "two sprints before v1.0" beta plan, then promote to production |
| Feature graphic (1024×500 JPG/PNG, required) | Not yet created — see "Screenshots and graphics" |
| App icon (512×512 PNG, 32-bit with alpha) | Same source as the App Store icon, exported from Quar at this size |
| Screenshots | See below |

---

## Screenshots and graphics

**A first set now exists in `docs/stores/`** (2026-12-11; the folder is git-ignored, so it is on the
owner's Mac and not in the repository): 8 App Store images
(6.9" and 6.5"), 7 Play phone images, the Play feature graphic, and a reviewer kit with demo
QR codes and review notes. The screens in it are 3x exports from the Quar design file, at the
owner's suggestion, not captures from a build — `stores/README.md` lists what has to be checked
or decided before they are submitted (design-versus-build differences, the real company names in
the design's demo accounts, iPad, Android wording on two screens).

The original requirement still stands for anything the design and the shipped app disagree on: a
store screenshot must show what the app really looks like.

**Minimum required, both stores**, captured on both platforms:

1. Code list with a few example accounts (use obviously-fake demo entries, e.g. "Demo Service" /
   "you@example.com" — never a real seed or a real service's QR code in a published screenshot)
2. Add account (QR scan or manual entry screen)
3. App lock / unlock screen, showing Face ID / Touch ID / fingerprint prompt framing
4. Export screen, showing the "encrypted file, passphrase-protected" framing
5. Settings/About screen, showing the open-source/no-account/no-network messaging if it's visible
   in the UI copy

**Sizes:**

| Store | Requirement |
| --- | --- |
| App Store | iPhone 6.9" display (required), iPhone 6.5" (recommended for older-device coverage), no iPad screenshots: 1.0 is iPhone only (owner's decision, 2026-12-11). Apple accepts captures straight from Simulator/device, PNG or JPEG, no alpha channel |
| Google Play | Phone screenshots: 2–8 images, 16:9 or 9:16, min 320px, max 3840px on the long edge. Feature graphic: exactly 1024×500, no transparency |

`FLAG_SECURE` blocks `adb shell screencap` on every screen of this app, on both the emulator and
real hardware (it's an OS-level block, not a hardware one — see the `project_test_devices`
memory). Two ways around it for marketing screenshots only: Android Studio's own "Take Screenshot"
layout-inspector capture (reads the surface directly, not via `screencap`), or a temporary local
build with that `FLAG_SECURE` call removed, used only to take screenshots and never shipped or
distributed.

---

## Privacy policy page

Both stores require a **live, public URL** before submission — this can't be only a file in the
repo. Suggested minimal content for that page, matching the PRD's privacy/compliance section
exactly:

```
Privacy Policy — Ferrum Authenticator

Ferrum Authenticator collects no personal data and transmits none, because version 1 has no
network connection at all — the Android build does not request the internet permission, and
nothing in this app can send data anywhere even if it wanted to.

What the app stores: your two-factor account entries (issuer, account name, and secret key),
encrypted on your device and protected by your device's biometric or passcode lock. This data
never leaves your device except when you explicitly export it to an encrypted backup file that
you control, or display it as a QR code to move it elsewhere yourself.

The camera is used only to scan QR codes when adding an account. Camera frames are processed
on-device and are never stored or transmitted.

We do not use analytics, crash-reporting, or advertising SDKs of any kind.

Because we hold no data, we cannot recover a lost account entry or a forgotten export passphrase.
Please export and back up your vault regularly.

This app is open source. You can review exactly what it does at:
https://github.com/FerrumSec/ferrum_authenticator

Questions about this policy: enquiries@telespark.co.uk
```

The page is live at `https://authenticator.ferrumsec.com/privacy/` (website repo
`ferrumauth-web`, `privacy/index.html`). It gives the support address
`enquiries@telespark.co.uk` since 2026-12-26.

---

## Support page

The PRD calls for "in-app help, a public issue tracker and one support address." The support address is
`enquiries@telespark.co.uk`. The issue tracker is
`https://github.com/FerrumSec/ferrum_authenticator/issues`. The support page is the website's home
page, `https://authenticator.ferrumsec.com/` (owner, 2026-12-26). What it has to say:

- It states plainly, per the PRD's "support boundary": *"Ferrum holds no data, so it cannot recover
  lost codes or reset a forgotten export passphrase."* This sentence should appear on the support
  page, the privacy policy, and ideally the in-app About/Export screens too — it protects both the
  user's expectations and the support burden.
- The same pages state the screen-lock rule (owner's decision, 2026-12-11): *"If you remove this
  phone's screen lock, Ferrum can no longer open your vault. Keep a backup."* The vault key is
  bound to the device lock by design (Android permanently invalidates such keys when the lock is
  removed; on iPhone it is not yet known whether the key survives). It is in the website's FAQ
  (deployed 2026-12-11) and in the description above, and goes into both apps on the lock-setup
  step of onboarding and on the Export screen — "A backup is the only way to get your accounts
  back if this phone is lost, reset, or its screen lock is removed." — using "passcode" on iPhone.

---

## Open items before either store submission

Everything in this list blocks a real submission; nothing else in this file does:

- [x] Apple Developer Program account: Tele Spark Ltd, team `8FVJS5JRHD` (owner, 2026-12-26)
- [ ] **[NEEDS INPUT]** Google Play Console account: confirm it is Tele Spark Ltd's and that the owner
      can create apps in it
- [x] App Store Connect app record created (owner, 2026-12-26)
- [x] Support email address: `enquiries@telespark.co.uk` (owner, 2026-12-26)
- [x] Privacy policy hosted at a live URL: `https://authenticator.ferrumsec.com/privacy/`
- [x] Support address on that page and on the terms page (deployed 2026-12-26)
- [x] Support page: `https://authenticator.ferrumsec.com/` (owner, 2026-12-26)
- [x] Support section on the website's home page, which is the support URL: email, issue tracker and
      the "cannot recover lost codes" sentence (deployed 2026-12-26)
- [x] GitHub repository made public (owner, 2026-12-26)
- [ ] Real screenshots from a finished build, both platforms (see sizes above)
- [ ] App icon exported at both platforms' required sizes from the Quar Animator source (not
      hand-drawn) — confirm an icon already exists in `assets/` at the right resolution, or export
      one
- [x] Android `versionName` is `1.0.0`, and release bundles are signed with an upload key
      (2026-12-26)
- [ ] Export compliance (App Store): the "exempt" answer was withdrawn by the owner on 2026-12-26.
      Untick France in Pricing and Availability, answer the encryption questions as in the table
      above, and submit build 3 or later — this file is not a legal opinion on that question
- [ ] Decide D1's name check against existing trademarks/store listings — the PRD's own launch
      checklist flags this as still open as of this writing; a store submission under a
      conflicting name can be rejected or (worse) accepted and then taken down later
