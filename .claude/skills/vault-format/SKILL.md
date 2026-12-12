---
name: vault-format
description: The Ferrum vault entry model, on-disk file layout, merge rules on import, and field mapping to otpauth:// and CXF 1.0. Use whenever touching the vault, crypto, import, or ffi crates, or anything that reads/writes a .ferrumvault file or an otpauth:// URI.
---

# Vault format

One format serves three jobs — the on-device vault, the `.ferrumvault` export file, and (later) the
sync blob. The file's shape is the same in all three; what differs is the key that encrypts the
payload and how that key is protected. `FORMAT.md` at the repo root is the frozen, authoritative
specification, with every decision taken since the freeze recorded in its §10; this skill is a
summary pointing to it. Where the two differ, `FORMAT.md` is right and this file needs fixing.

## Entry fields

| Field | Type | Notes |
| --- | --- | --- |
| `id` | UUID | Stable across devices; the merge key |
| `type` | `totp` or `hotp` | |
| `issuer`, `account` | Text | Shown in the list; editable. At most 255 characters each |
| `secret` | Base32 text | Never editable after creation, never logged. At most 1,024 characters as stored (640 bytes) |
| `algorithm` | `SHA1`, `SHA256`, or `SHA512` | Default `SHA1` |
| `digits` | 6 to 8 | Default 6 |
| `period` | Seconds | TOTP only; default 30 |
| `counter` | Integer | HOTP only; persisted, survives app kill |
| `note`, `favorite`, `sort` | Text, flag, number | Organisation only. `note` at most 4,096 characters |
| `created_at`, `updated_at` | Unix seconds | `updated_at` decides merge precedence |
| `ext` | Map | Unknown fields must survive a round trip unchanged |

Those are the fields of a **live** entry. A **deleted** entry is not an entry with a flag: deleting
replaces it with a *tombstone*, which is exactly `{ "id": …, "deleted_at": … }` — no secret, no
issuer, no account, no note, no parameters, no unknown fields (decided 2026-12-11, `FORMAT.md` §3a).
In the Rust model these are `vault::Entry` (which has no `deleted_at`) and `vault::Tombstone`. A
tombstone is kept 90 days for a future sync — the app drops older ones when it opens the vault —
and never leaves the device: an export carries none. A pre-release file's old-shape tombstone (the
whole entry with `deleted_at` set) still opens, as its `id` and `deleted_at` only.

## File layout

```json
{
  "format": "ferrum-vault",
  "version": 1,
  "vault_id": "<uuid>",
  "slots": [
    { "type": "passphrase", "kdf": "argon2id", "m_kib": 65536, "t": 3, "p": 4,
      "salt": "<16 bytes>", "wrapped_key": "<bytes>" }
  ],
  "cipher": "xchacha20-poly1305",
  "nonce": "<24 bytes>",
  "payload": "<ciphertext of the entries document>"
}
```

- The payload decrypts to one JSON document: `{ "schema": 1, "entries": [...] }`. **`schema` is
  checked like `version`** (owner's decision of 2026-12-11, `FORMAT.md` §3): the reader accepts the
  JSON integer `1` and nothing else — another number, `1.0`, `"1"`, `null` or no `schema` at all is
  refused (`VaultError::UnsupportedSchema`) on every open path: the device vault, an import, and
  the read-backs. A refused payload is never rewritten, so it is never relabelled `schema: 1`.
  Across the FFI it is `FfiVaultError::UnsupportedVersion` ("made by a newer version of Ferrum") —
  never `Tampered`, which is what leads the shells to offer to erase the vault.
- An `id` appears once in a file this version writes. The **device** reader settles a file where
  one does not (`FORMAT.md` §3b) instead of refusing it or carrying the contradiction, so that
  nothing that could show a code is dropped and no entry's deletion is forgotten: two live entries
  under one `id` are one account only if they show the same codes (same type, secret, algorithm,
  digits, period, counter) — each compared with every earlier entry under that `id`; otherwise the
  later one is kept under a new `id` that nothing in the file has, live or deleted; a live entry
  beats its own tombstone; two tombstones are one.
- **Length limits** (owner's decisions of 2026-12-11, `FORMAT.md` §3a): `issuer` and `account` at
  most 255 characters, `note` at most 4,096, `secret` at most 1,024 — one rule for all four, where
  a character is one **Unicode scalar value of the string as stored** (no normalising, no
  trimming; `vault::TextField`). For the secret that is 640 bytes decoded: every secret this app
  stores is in the canonical spelling (upper case, no whitespace, no padding), where 640 bytes are
  exactly 1,024 characters, so code holding the decoded bytes checks `<= 640`
  (`vault::draft_over_limit`); only a foreign `.ferrumvault` entry is stored as spelled, and there
  the text itself is counted. A shell's secret field is inside the limit if it holds at most 1,024
  characters that are neither whitespace nor `=`. An entry an import takes is at most 99,615 bytes. They hold at every way in —
  links, typed entries, `add_entry`, `update_entry`, every importer — and a text is never cut: the
  call is refused or the record skipped. They are not applied when the device vault is opened or
  saved; an edit that passes an already-long field back unchanged is accepted. A shell field
  limited in UTF-16 code units is always inside the limit; one limited in grapheme clusters is not.
- At rest on-device, `slots` is empty — the vault key's only stored form is the shell's own copy,
  wrapped under a hardware-bound key in the platform key store (a platform blob, not part of this
  format).
- An export's payload is encrypted under a random key generated for that export alone, and the
  export adds exactly one `passphrase` slot wrapping that key — never the device's vault key, which
  never appears in a vault-format file (writer-side decision of 2026-12-11, recorded in `FORMAT.md` §10; the
  file's shape and its readers are unchanged). A later phase adds `recovery` and per-device slots
  without touching the payload shape.
- Header fields are authenticated together with the payload (AEAD associated data) — slots and
  parameters must not be swappable without detection.
- The export passphrase is normalised to Unicode NFC before the key is derived from it, when writing
  and when reading (decided 2026-12-11, `FORMAT.md` §4a). Anything that counts its characters (the
  12-character minimum, the strength estimate) counts the NFC form.
- Argon2id: 64 MiB, 3 passes, 4 lanes (RFC 9106 memory-constrained profile) is what the writer
  uses. The parameters are stored in the file so they can rise later without breaking old files; a
  reader uses what the slot records, up to a ceiling of 256 MiB, 10 passes and 16 lanes, and refuses
  a slot above that, or with a zero, or with less than 8 KiB of memory per lane (`m_kib` < 8 × `p`:
  Argon2id is not defined there), before deriving anything.
- An import is bounded (reader limits of 2026-12-11, `FORMAT.md` §10): a `.ferrumvault` file — and
  any third-party file — is at most 8 MiB and yields at most 5,000 accounts (live entries;
  tombstones are not counted). The on-device vault is not subject to either limit; it is never
  refused for its size. The export writer refuses to produce a file over either limit, so a backup
  this version writes is one it can read back.
- What is written is read back first (`FORMAT.md` §5b). A save opens what it sealed and compares
  every field of every entry, the tombstones and everything carried, before it replaces the file.
  An export opens the file it made through its own passphrase slot and compares it with the vault
  before returning it; a failure is an error, never a file.
- Every write uses a fresh nonce; every export uses a fresh salt.
- Readers reject an unknown top-level `version`. Unknown fields anywhere else are preserved, not
  dropped — this is what makes I9 ([[invariant-gates]]) possible. "Anywhere else" is four levels:
  the top-level object, each slot (and whole slots of an unknown type, which are carried and never
  used), the payload document, and each live entry. `vault::open_vault` returns all of it
  (`VaultContents`, with the upper three levels in `Carried`) and `vault::seal_vault` writes all of
  it back; never rebuild a file from the entries alone. Three things to know (`FORMAT.md` §7):
  - unknown **top-level** fields are *not authenticated* (they sit outside the frozen AEAD header
    and outside the payload) — never rely on one;
  - an **export** takes the entries and the payload-level unknown fields, not the device file's
    slots or top-level fields; an **import** takes entries only, each with its own unknown fields
    **up to 64 KiB** of them (see the merge rules below);
  - nothing carried may use a name this version writes itself, at any level — the seal path strips
    such keys (that collision is what once made vaults unopenable).

## Merge rules on import

An import adds and restores; it **never deletes or hides** a live entry (decided 2026-12-11,
`FORMAT.md` §6).

1. Match by `id` against a live entry. The entry with the newer `updated_at` wins.
2. No live `id` match, but same `secret` + `issuer` + `account` as a live entry: keep the existing
   entry, count it as a duplicate (don't silently overwrite, don't silently drop the incoming one).
   A tombstone never matches — a deleted account can always be added or imported again.
3. Deleted entries: an incoming entry whose `id` has a tombstone here is **restored**, whatever the
   timestamps say (rule 2 is checked first); its `updated_at` becomes the time of the import if
   that is later. A tombstone in the imported file does nothing — it is not applied, not kept and
   not counted.
4. Entries imported from a third-party app (not a `.ferrumvault` file) always get a new `id` —
   they're new to this merge graph.
5. Report counts of added / updated / skipped back to the caller — every import flow (FR-IM-1
   through FR-IM-5) needs this for its result screen. A restored entry counts as added.

Before the merge, the live entries of an imported **`.ferrumvault`** file are checked
(`import::check_ferrumvault_entries`; `FORMAT.md` §6 rules 6 and 7, both of 2026-12-11). The
on-device vault is never checked this way.

6. An entry must be one a code can come from: a Base32 `secret` of at least one byte, `digits` 6–8,
   a TOTP `period` (if given) of 15–300 seconds, and texts within their limits (above). A missing
   `period` is 30 and a missing HOTP `counter` is 0, as on the device — neither is a reason to
   skip. What a name *says* is not checked — a vault can hold an account with a blank name, and its
   own backup must bring it back. `add_entry` applies this same check
   (`import::ferrumvault::why_not_an_account`), and a test over every combination of edge values
   holds the rule to "taken exactly when the app can show a code for it": **don't add a rule here
   that drops something a device can hold.**
   `created_at`/`updated_at` are clamped into 0…time-of-import and the entry is taken: a future
   `updated_at` would otherwise win every later merge against its `id`.
7. An entry's unknown fields are kept only up to **64 KiB** (owner's decision). Size = bytes of
   the unknown members as one compact JSON object, **every number counted as 24 bytes** so that any
   implementation gets the same answer (`vault::unknown_fields_size`; exact rules in `FORMAT.md`).
   Measured on the entry as read (a repeated name counts once, with its last value), not on the
   file's bytes; about 2,600 numbers fill the cap whatever their values. Over the cap the entry is
   **skipped**, never imported with the fields dropped — so a later version's backup restored here
   loses that whole account, not just its extra fields.

An entry that fails 6 or 7 takes no part in the merge: it replaces nothing, restores nothing, is no
one's duplicate, and is reported as skipped (position, sanitised name, fixed reason). The writer
keeps its side: a vault with an entry over the cap or with a text over its limit — only a later
version, or a vault from before the limits, can hold one — is not exported, since this version's
import would bring the backup back one account short. (A long text can be found in
`list_entries()` and shortened by an edit; then the vault exports. An over-limit secret cannot be
edited — that account has to be removed.) Still unbounded: the vault's total size across imports.

## Mapping to other formats

| Ferrum field | `otpauth://` URI | CXF 1.0 `totp` credential |
| --- | --- | --- |
| `issuer` | `issuer` parameter and label prefix | `issuer` |
| `account` | Label | `username` |
| `secret` | `secret` | `secret`, Base32 |
| `algorithm` | `algorithm` | `algorithm`, lower case |
| `digits` | `digits` | `digits` |
| `period` | `period` | `period` |

CXF 1.0 has no HOTP credential type (per the spec section reviewed for the PRD) — HOTP entries are
excluded from CXF exports and must be counted in the export report, not silently dropped.

## Supported import sources (v1)

`.ferrumvault` (own format), Google Authenticator's migration QR batches, plain `otpauth://` lists
(one URI per line, bad lines listed separately from good ones), CXF 1.0 JSON, and plaintext exports
from Aegis, 2FAS, Ente Auth, and Proton Authenticator. Every format needs fixture files in the test
suite — see [[otp-rfc-conformance]] for the testing approach shared across parsers.
