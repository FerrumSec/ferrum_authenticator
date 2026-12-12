# Ferrum vault file format

**Status: frozen as of sprint S2.** This file is the authoritative, byte-level
specification for the Ferrum vault/export file format. It is implemented by
the `core/vault` and `core/crypto` Rust crates and is not re-implemented
anywhere else — per invariant I3, the iOS and Android shells never parse this
format or perform cryptography themselves; they call into `core/vault`
through the `ffi` crate's UniFFI surface.

If this document and the code ever disagree, that is a bug to fix (in
whichever one is wrong), not a cue to improvise a third interpretation. Any
change to this format after this sprint needs an explicit, deliberate
decision — see the PRD's invariant I9 ("old files stay readable") and risk R8
("the vault format is frozen with a mistake in it").

**Recorded decisions since the freeze.** Twelve, all dated 2026-12-11.
(1) An export's payload is encrypted under a random key generated for that
export, and its `passphrase` slot wraps that key — no longer the on-device
vault key. This is a writer-side change only: the file's shape, every field
in it, and what a reader does are unchanged, and files written before it
still open. (2) A reader bounds what an export file can make it do: the file
is at most 8 MiB, holds at most 5,000 live entries, and its passphrase
slot's Argon2id parameters are at most 256 MiB, 10 passes and 16 lanes; and
the writer does not produce an export over the first two. (3) Fields this
version does not recognise are kept at every level when a vault is opened
and saved again — the code now does what this document always said — and
what an export and an import do with them is written down. (4) A deleted
entry leaves only its `id` and the time of the delete (a *tombstone*), not
its secret or anything else; importing a backup that still has the entry
restores it; an import never deletes. (5) An export passphrase is normalised
to Unicode NFC before the key is derived from it. (6) A payload whose
`schema` is not `1` is refused, like a file whose `version` is not `1` — it
used to be read unchecked. (7) An imported entry keeps its unknown fields,
up to 64 KiB of them; an entry with more is skipped. (8) An imported entry
is checked before it is merged: one no code could come from is skipped, and
a date later than the import is taken as the time of the import. (9) What
the third review of the code found unwritten: Argon2id's own lower bound on
memory, the read-back of an export, and what the on-device reader does with
an `id` that appears more than once. (10) An entry's `issuer` and `account`
are at most 255 characters and its `note` at most 4,096, wherever an entry
is made, changed or imported. (11) What a second pass of that review found:
an HOTP entry without a `counter` is imported (at counter 0), the rule for a
repeated `id` is restated so that it cannot lose a code or a deletion, and
rule 7's wording is made exact. (12) An entry's `secret` is at most 1,024
characters as stored — 640 bytes — like the three text limits and by the
same rule. §10 holds the full record of all twelve; the format is still
frozen, and nothing has been released under it yet.

## 1. Scope: one format, three jobs

The same JSON shape serves:

1. **The on-device vault** — the encrypted store the app reads and writes
   while running. Its vault key is kept by the shell, outside this format,
   wrapped under a hardware-bound key (Secure Enclave on iOS, Android
   Keystore/StrongBox on Android); the file itself carries **no key slots**.
2. **The `.ferrumvault` export file** — the same shape, with exactly one
   `passphrase` slot added so the file can be decrypted with a passphrase
   instead of a hardware key. Its payload is encrypted under a random key
   generated for that one export, and the slot wraps that key (§5).
3. **The future sync blob (phase 3, not implemented yet)** — the same shape
   again, eventually with `recovery` and per-device slots. Nothing in phase 3
   changes the payload's shape; only the slot list grows.

The file's shape is the same in all three. What differs is *which key
encrypts the payload and how that key is protected*:

- The on-device file's payload is encrypted under the device's vault key.
  That key never appears in a vault-format file; its only stored form is a
  copy the shell keeps outside this format, wrapped under a hardware-bound
  key in the platform key store.
- An export's payload is encrypted under a random key generated for that
  export alone. The export's `passphrase` slot wraps *that* key — never the
  device's vault key — so no two exports share a payload key, and an export
  carries nothing that opens the on-device file or any other export.

The payload itself — the actual list of entries — has the same document
shape and is sealed with the same cipher and the same header authentication
in every case.

This document calls the key a given file's payload is encrypted under that
file's **payload key**. For the on-device file the payload key is the
device's vault key; for an export it is that export's own key.

## 2. Top-level file shape

The file is a single JSON object, UTF-8 encoded, with no leading BOM:

```json
{
  "format": "ferrum-vault",
  "version": 1,
  "vault_id": "3fae9e0a-8c1e-4b1a-9c2a-6f6a6a9b7e21",
  "slots": [],
  "cipher": "xchacha20-poly1305",
  "nonce": "base64 text, 24 raw bytes",
  "payload": "base64 text, ciphertext of the entries document"
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `format` | string | Always the literal `"ferrum-vault"`. A reader that sees any other value rejects the file as foreign/corrupt (`VaultError::UnsupportedFormat`). |
| `version` | integer | The file format's version. This document describes version `1`, the only version this code reads or writes. **A reader rejects any other value outright** (`VaultError::UnsupportedVersion`) rather than guessing at a different layout — see §7. |
| `vault_id` | string (UUID) | Identifies this vault across re-seals (stable for the lifetime of one on-device vault or one export). Used by a future sync phase; not otherwise interpreted by this version. The caller (the shell, via `ffi`) generates this once per vault and passes the same value to every subsequent seal. |
| `slots` | array of slot objects | Empty in an on-device, at-rest file this version creates; a slot found in one (of a type a later version added) is written back unchanged and never used (§4b). Exactly one `passphrase`-type slot for an export file. See §4. |
| `cipher` | string | Always the literal `"xchacha20-poly1305"` in this version. A reader that sees any other value rejects the file (`VaultError::UnsupportedCipher`). |
| `nonce` | string | Base64 (standard alphabet, `A`–`Z`/`a`–`z`/`0`–`9`/`+`/`/`, padded with `=`) encoding of the 24 raw bytes used as the XChaCha20-Poly1305 nonce for `payload`. |
| `payload` | string | Base64 (same alphabet) encoding of the ciphertext: the encrypted entries document (§3) with its 16-byte Poly1305 authentication tag appended. |

Any JSON key on this top-level object that isn't one of the seven above is
preserved verbatim on a read-then-write round trip (not dropped) — this is
how a field a later version adds survives being opened and re-saved by an
*earlier* version that doesn't understand it. See §7 for the full
forward-compatibility rule, including what "verbatim" covers and what
becomes of such a key when a vault is exported or a file is imported.

**Such a key is not authenticated.** It lies outside the encrypted payload
and outside the five header fields that are authenticated with it (§5a,
which is frozen). Anyone who can write the file can add, change or remove an
unknown top-level key and the file still opens. A later version must
therefore not put anything there whose integrity matters; this version only
carries such keys and never acts on one.

Implementation note: `core::vault::VaultFile` models exactly this shape;
unrecognized fields land in `VaultFile::ext` via `#[serde(flatten)]`, and
from there in `vault::Carried::file_fields`, which `vault::seal_vault` writes
back.

## 3. The payload document

`payload`, once base64-decoded and decrypted (§5), is itself one JSON
document:

```json
{
  "schema": 1,
  "entries": [ /* live entries and tombstones, see §3a */ ]
}
```

`schema` is the payload document's own version number, independent of the
outer file's `version` — this lets the entry list's shape evolve across
releases without forcing a bump of the whole file format. This version
writes `schema: 1`, always, and **reads `schema: 1` only**:

- A payload is read only if its `schema` member is the JSON integer `1`.
- Any other value is refused: another integer, a number that is not written
  as an integer (`1.0`, `1.5`, `1e0`), a negative number, a string (`"1"`),
  `true`, `null`, an array or an object. So is a payload with **no**
  `schema` member. (A payload that is not a JSON object, or that has two
  `schema` members, is malformed — `VaultError::Malformed` — like any other
  payload that is not one.)
- The refusal is `VaultError::UnsupportedSchema(n)`, where `n` is the
  integer the payload gave if it is from 0 to 2⁶⁴−1 (reported as 100,000 if
  it is that or more), and 0 otherwise — which includes an integer of 2⁶⁴ or
  more: this reader does not read a number that large as an integer. It is the payload-level
  counterpart of `VaultError::UnsupportedVersion` (§7) and means the same
  to the person holding the phone: *this was made by a newer version of
  Ferrum*. It is never reported as a failure to authenticate — the payload
  did authenticate; this version simply must not guess at what is in it.
- The check is made on the decrypted payload **before anything else in it
  is read**, on every path that opens a file: the on-device vault
  (`vault::open_vault`), an import (`vault::open_vault_with_passphrase`),
  and the two read-backs of what has just been sealed (a save's, and an
  export's — §5b).
- A payload that is refused is **never rewritten**. Nothing is returned
  from it, so nothing can be saved from it: the on-device file stays byte
  for byte as it was, and an import of such a file changes nothing. In
  particular a payload of another schema is never saved again as
  `schema: 1`.

This is the owner's decision of 2026-12-11 (§10), and it replaces what this
section said until then — that an unknown `schema` was "not currently
rejected by this version's reader". Every file this code base has ever
written says `schema: 1` (§10 says how that was checked), so the rule
refuses no file that exists.

What is still left open, deliberately: a later version introducing
`schema: 2` must decide, at that point, whether to also bump the outer
`version` or to handle more than one payload schema under one file version.
What is settled is what *this* version does when it meets such a payload.

Unrecognized keys on the payload document itself (not inside `entries`) are
preserved when the vault is opened and saved again, like the top-level
file's unknown fields — and, unlike those, they are encrypted and
authenticated, being part of the payload. They are also written into an
export of the vault (they are part of what the vault holds); they are not
taken from a file that is imported (§7).

Implementation note: `vault::Carried::payload_fields`.

### 3a. The elements of `entries`: live entries and tombstones

Each element of `entries` is a JSON object, of one of two kinds. What tells
them apart is `deleted_at`: an element **without** a `deleted_at` (or with
`"deleted_at": null`) is a **live entry** — an account — and has the fields
of the table below. An element **with** a `deleted_at` is a **tombstone**,
the marker a deleted entry leaves behind, described after the table.

A live entry:

| Field | JSON type | Rust type | Meaning |
| --- | --- | --- | --- |
| `id` | string (UUID) | `Uuid` | Stable across devices and across re-saves; the merge key (§6). Required. |
| `type` | string: `"totp"` or `"hotp"` | `EntryType` | Selects time-based or counter-based codes. Required. |
| `issuer` | string, optional | `Option<String>` | Shown in the list; editable. Omitted (not `null`) when absent. **At most 255 characters** (see "Length limits" below). |
| `account` | string | `String` | Shown in the list; editable. Required. **At most 255 characters.** |
| `secret` | string | `String` | The shared secret, as Base32 text (RFC 4648), the same text `otpauth://` URIs use in their `secret` parameter. **Never editable after creation. Never logged, under any build configuration (I2).** Required. **At most 1,024 characters as stored — 640 bytes decoded** (see "Length limits" below). This app stores it in its canonical spelling: upper case, no whitespace, no padding. |
| `algorithm` | string: `"SHA1"`, `"SHA256"`, or `"SHA512"` | `Algorithm` | Defaults to `"SHA1"` when the key is absent. |
| `digits` | integer, 6–8 | `u32` | Defaults to `6` when absent. |
| `period` | integer (seconds) | `Option<u64>` | TOTP only; omitted/ignored for HOTP entries. Not defaulted by this crate on read — a caller generating codes should treat an absent `period` on a `totp` entry as `30`, matching the `otpauth://` convention (`uri::DEFAULT_PERIOD_SECS`), but this crate stores exactly what it's given. |
| `counter` | integer | `Option<u64>` | HOTP only; omitted/ignored for TOTP entries. **An HOTP entry without one is at counter 0**, on the device and when it is imported (§6 rule 6). Persisted so it survives an app kill — this crate stores whatever value the caller supplies and never increments it itself; incrementing and persisting the next value is the caller's job (mirroring `otp::next_hotp`'s explicit-counter design one layer up). |
| `note` | string, optional | `Option<String>` | Free text. Organization only. **At most 4,096 characters.** |
| `favorite` | boolean | `bool` | Defaults to `false` when absent. |
| `sort` | integer | `i64` | Defaults to `0` when absent. Organization only; no particular unit or scale is implied. |
| `created_at` | integer (Unix seconds) | `i64` | Required. |
| `updated_at` | integer (Unix seconds) | `i64` | Required. Decides merge precedence (§6). |
| `deleted_at` | — | — | Never present on a live entry (a `null` is read as absent and is not written back). Its presence is what makes an element a tombstone; see below. |
| *(anything else)* | any | captured in `Entry::ext` | Any JSON key on a live entry that isn't one of the above is preserved verbatim on a round trip, not dropped. This is what lets an entry field added by a later release survive being opened and re-saved by this version. It travels with the entry: into an export, and through an import (§7). |

**A tombstone** is exactly two fields (decided 2026-12-11; §10):

```json
{ "id": "3c0f0f6e-2f0b-4a4e-9a55-0d6f3c1f8a10", "deleted_at": 1765400000 }
```

| Field | JSON type | Rust type | Meaning |
| --- | --- | --- | --- |
| `id` | string (UUID) | `Uuid` | The `id` the entry had. Required. |
| `deleted_at` | integer (Unix seconds) | `i64` | When it was deleted. Required; this is also the tombstone's only timestamp — it has no `updated_at`. |

- **Deleting an entry writes this and nothing else.** The entry's `secret`,
  `issuer`, `account`, `note`, parameters, timestamps and unknown fields do
  not survive the delete: the file the delete writes does not contain them,
  and the program that deleted the entry no longer holds them.
- **A reader takes only these two fields from an element that has a
  `deleted_at`, and discards everything else on it** — known fields and
  fields it does not recognise alike. This is the one place where §7's
  "unknown fields are preserved" does not apply: a tombstone is defined to
  hold nothing else, so that nothing of a deleted account can ride along
  under any name. (A later version that needs to record more about a
  deletion must put it somewhere an earlier reader preserves, such as the
  payload level.) It is also how a file from before this rule — in which a
  deleted entry was the whole entry, secret included, with `deleted_at` set;
  only pre-release builds wrote such files — still opens: each such element
  is read as its `id` and `deleted_at`, and the rest of it is gone from the
  file at the next save.
- A `deleted_at` that is not an integer, a tombstone whose `id` is missing
  or not a UUID, and any element in which a key this version reads appears
  twice, make the payload malformed: the file does not open. Nothing is
  resolved by guessing.
- **A tombstone exists so that a later sync can tell "deleted here" from
  "never seen here".** It is kept for 90 days. This version enforces that
  when it opens the on-device vault: tombstones whose `deleted_at` is more
  than 90 days in the past are dropped then, and are gone from the file at
  the next save.
- **A tombstone stays on the device.** It is not written into an export, and
  a tombstone found in an imported file does nothing (§6).

Implementation note: `core::vault::Entry` models the live-entry table
field-for-field (it has no `deleted_at`); unknown keys land in `Entry::ext:
BTreeMap<String, serde_json::Value>` via `#[serde(flatten)]`.
`core::vault::Tombstone` is the two-field marker.
`vault::VaultContents::purge_expired_tombstones` applies the 90 days; the
`ffi` crate, which has the clock, calls it when it opens a vault.

**Length limits** (the owner's decisions of 2026-12-11; §10). Four fields
of an entry hold text, and each has a limit:

| Field | At most |
| --- | --- |
| `issuer` | 255 characters |
| `account` | 255 characters |
| `note` | 4,096 characters |
| `secret` | 1,024 characters — which is 640 bytes of secret |

One rule covers all four:

- **A character is one Unicode scalar value of the string as it is
  stored** — a code point other than a surrogate; what a JSON parser
  yields after undoing its escapes. Nothing is normalised or trimmed before
  counting. It is not a byte (`é` is 1, `東` is 1, `👍` is 1), not a UTF-16
  code unit (`👍` is 1, not 2), and not what a person would call a letter:
  `e` followed by a combining accent is 2, and an emoji made of several
  joined code points counts each of them.
- **The limits hold at every way in.** An entry is not made with a longer
  field from a link or from typed fields, an edit cannot make a field
  longer than its limit, and an imported record with a longer one — from
  any format, this one included — is skipped and reported (§6). **Nothing
  is ever shortened to fit.**
- **They are not applied to the on-device vault when it is opened or
  saved.** A vault that already holds a longer field — written before the
  limits, or by a later version with higher ones — opens, shows its codes
  and saves with every character kept; an edit that passes such a field
  back unchanged is accepted, so the entry's other fields can still be
  changed, and a long text can be shortened. (A secret cannot be edited at
  all, so an entry with a longer one is as it is until it is removed.)
  What cannot be done with such a vault is exporting it: see §6.

**The secret's limit, exactly.** A secret is Base32 text, and what is
counted is that text as stored, like any other field: every character of
it, including whitespace, lower-case letters and `=` padding if it was
stored with any. 1,024 characters of Base32 are 5,120 bits — 640 bytes — so:

- a secret within the limit decodes to at most **640 bytes**;
- the **canonical spelling** — upper case, no whitespace, no padding, which
  is how this app stores every secret it reads from a link, a typed entry
  or another app's export — of a secret of *n* bytes is ⌈8*n*/5⌉ characters:
  exactly 1,024 for 640 bytes, 1,026 for 641. For a secret in that
  spelling, "at most 1,024 characters" and "at most 640 bytes" are the same
  test, and an implementation holding the decoded bytes may apply the
  second;
- only an entry of an imported `.ferrumvault` file is stored as the file
  spells it. There the text is counted as it is: a 640-byte secret written
  with a space in it is 1,025 characters, and is over. No real secret is
  anywhere near long enough for the spelling to decide (§10). (The
  interface's `add_entry` likewise stores the secret of the draft it is
  handed as that draft spells it, and counts it so. Both apps only hand it
  a draft made from a link or from typed fields, whose secret is in the
  canonical spelling already.)

The limit is on the stored text rather than on the decoded length alone
because only that bounds what a secret adds to a file: Base32 text may have
whitespace between its letters, and a ten-byte secret can be spelled with a
megabyte of it.

For someone writing a field in front of this format:

- a *text* field that admits at most 255 (or 4,096) **UTF-16 code units**
  is always within the limit, since a string never has more scalar values
  than code units; one that counts user-perceived characters (grapheme
  clusters) is not, since one of those can be many scalar values;
- a *secret* field — which accepts spaces and lower case, and whose
  contents are stored without them — is within the limit if it holds at
  most **1,024 characters that are neither whitespace nor `=`**. No
  decoding is needed to check that.

In a file, each scalar value is at most 6 bytes of JSON (a control
character written `\u00XX`; anything else is at most 4 bytes of UTF-8), so
the four fields together are at most (255 + 255 + 4,096 + 1,024) × 6 =
33,780 bytes of an entry.

### 3b. An `id` appears once

Every element of `entries` has an `id`, and in a file this version writes
each `id` appears exactly once: on one live entry, or on one tombstone.
Every operation on an entry is by `id`, so a payload in which one `id`
means two things is a contradiction the vault would otherwise carry through
every save (a delete used to leave two tombstones for such an entry; a
restore left one of them beside the entry it had just restored).

A reader of the **on-device vault** (`vault::open_vault`) does not refuse
such a file — it is the user's only copy — and does not carry the
contradiction either. It settles it, the same way every time, so that
**nothing that could show a code is dropped, and no entry's deletion is
forgotten**. The live entries are taken in the order they are in the file:

1. **The first live entry with a given `id` keeps it.**
2. **A later live entry with an `id` already seen is compared with every
   entry that came under that `id` before it** (not only the first). Two
   entries *show the same codes* if they have the same `type`, `secret` (as
   stored), `algorithm`, `digits`, `period` and `counter`. `algorithm` and
   `digits` are compared as read, so an absent one is its default (§3a);
   for `period` and `counter`, an absent member and a present one are
   different.
   - If it shows the same codes as one of them, the two are **one account,
     saved twice**: the one with the later `updated_at` is kept (the earlier
     in the file, if they are equal), in the earlier one's position and
     under the `id` the earlier one has by now. What the other was called,
     its note and its unknown fields go with it; no code does.
   - Otherwise it is **another account** — it shows codes no entry before
     it under that `id` shows, were it only for another digit count — and
     it is kept, whole, under another `id` (rule 3).
3. **An entry that needs another `id`** gets the first of `id ⊕ 1`,
   `id ⊕ 2`, … (the number XORed into the last four bytes of the `id`,
   big-endian) that is **not the `id` of any element of the payload** — a
   live entry or a tombstone, before it or after it in the file — and has
   not been given to another entry by this rule. So it can never be taken
   for an entry that really has that `id`, and never stands where a
   deleted entry's tombstone is.
4. **A tombstone whose `id` is on a live entry of the file is dropped:** the
   entry is in the file as an account, and is one. (An `id` given by rule 3
   is never a tombstone's, so this is only ever an entry's own marker —
   never another entry's.)
5. **Two tombstones with one `id`** are one, with the later `deleted_at`,
   in the first one's position.

Nothing here is random, so the same file always opens as the same vault,
and the first save writes the settled state, in which every `id` is on one
live entry or one tombstone. An **imported** file is not settled: its
tombstones are ignored anyway, and its live entries are merged one at a
time by the rules of §6, which leave each `id` live at most once.

Chosen while the review of 2026-12-11 was being implemented, and restated
after its second pass (§10); the owner's to revise.

## 4. Slots

`slots` is an array; each element is a JSON object with at least a `type`
key:

```json
{ "type": "passphrase", "kdf": "argon2id", "m_kib": 65536, "t": 3, "p": 4,
  "salt": "base64 text, 16 raw bytes",
  "wrapped_key": "base64 text, 24+32+16 raw bytes" }
```

Exactly one slot type exists in this version: `passphrase`. `recovery` and
per-device slots are a later phase and are not implemented by this crate —
see §4b for how a slot of a type this version doesn't recognize is still
handled safely.

### 4a. The `passphrase` slot

| Field | JSON type | Meaning |
| --- | --- | --- |
| `type` | string | Always `"passphrase"` for this slot type. |
| `kdf` | string | Always `"argon2id"` in this version — the only key derivation function this codebase implements (invariant I4). |
| `m_kib` | integer | Argon2id memory cost, in kibibytes. This version writes `65536` (64 MiB, RFC 9106's memory-constrained profile). Stored per-slot (not implied by the code) so a later release can raise it without invalidating files sealed under the current value — a reader uses what this field says, not a hardcoded constant, when deriving the unwrapping key, up to a ceiling of `262144` (256 MiB) above which it refuses the file (§5, §10). |
| `t` | integer | Argon2id iteration count ("time cost"). This version writes `3`. A reader accepts up to `10`. |
| `p` | integer | Argon2id parallelism ("lanes"). This version writes `4`. A reader accepts up to `16`. |
| `salt` | string | Base64 encoding of 16 raw salt bytes, freshly generated for *every* export — never reused, never derived from anything predictable. |
| `wrapped_key` | string | Base64 encoding of this file's wrapped payload key (§1, §5), computed as described below. For an export that is the key generated for that export, not the on-device vault key. |

**`wrapped_key`'s internal layout.** Unlike the top-level file, a slot object
has no separate `nonce` field of its own — `wrapped_key` is **self-contained**:

```
wrapped_key = nonce (24 raw bytes) || ciphertext

where ciphertext = XChaCha20-Poly1305-seal(
    key = Argon2id(UTF-8(NFC(passphrase)), salt, m_kib, t, p, output_len = 32),
    nonce = the 24 bytes above (freshly random, independent of the
            top-level file's own nonce),
    aad = empty,
    plaintext = this file's 32-byte payload key
)
```

`ciphertext` is therefore `32 + 16 = 48` bytes (the 32-byte payload key plus
its 16-byte Poly1305 tag), making `wrapped_key` `24 + 48 = 72` raw bytes
before base64 encoding. This design keeps the slot's on-disk shape exactly
the fields in the table above — no extra `nonce` key needed — while still
giving the key-wrap step its own fresh nonce, independent of the payload's
nonce.

**The passphrase's bytes.** What Argon2id is given is the passphrase
normalised to Unicode Normalization Form C (NFC, UAX #15) and then encoded
as UTF-8 — when the slot is written and when it is read (decided 2026-12-11;
§10). Nothing else is done to it: no trimming, no case folding, no
compatibility normalisation (NFKC) — characters that are merely similar
stay different. NFC makes the same passphrase the same bytes whether an
accented character arrived as one code point (`é`, U+00E9) or as a letter
and a combining mark (`e` + U+0301), which differs between platforms and
input methods. There is no fallback to the bytes as typed. The length rule
for an export passphrase (at least 12 characters) counts the code points of
this NFC form.

*Known gap, recorded deliberately:* NFC is defined by the Unicode version of
the normaliser a build contains. For every character assigned in that
version the result can never change (Unicode's normalisation stability
policy). A code point that is still unassigned in it passes through
unchanged, and a later Unicode version could assign that code point a
decomposition — so a passphrase containing a character newer than the build
that wrote the slot could, in principle, normalise differently in a later
build. There is no field recording the Unicode version, for the same reason
there is none for the Argon2 version (below).

To unwrap: check `m_kib`/`t`/`p` against the reader's limits (§5) and
refuse the file, without deriving anything, if any of them is zero or above
its ceiling; base64-decode `salt` and `wrapped_key`; split `wrapped_key` into
its first 24 bytes (the nonce) and the rest (the ciphertext); derive the
32-byte unwrapping key via Argon2id with the NFC-normalised passphrase and
this slot's own `salt`/`m_kib`/`t`/`p`; XChaCha20-Poly1305-open the ciphertext with that key,
that nonce, and an empty AAD; the 32-byte plaintext is the payload key that
opens this file's `payload` (§5).

**Argon2 version.** The Argon2 algorithm itself has a "version" byte (`0x10`
for the original, `0x13`/19 decimal for the current one) independent of
`m_kib`/`t`/`p`. This crate always uses `0x13` and does not store it in the
slot — there is no field for it in the table above, matching the slot shape
in `vault-format`/the PRD exactly. A future release that needed to change
this would have no stored indicator to key off of when reading an older
slot; this is flagged here deliberately as a known gap in this version's
forward-compatibility story for this one sub-parameter, not an oversight to
silently work around.

Implementation note: `core::crypto::wrap_key_with_passphrase` and
`core::crypto::unwrap_key_from_passphrase` implement exactly this — both
derive through `crypto::derive_key`, which is where the passphrase is
normalised (`crypto::normalize_passphrase`); `core::vault`'s
`Slot::from_passphrase`/`Slot::as_passphrase` convert between that crate's raw
byte struct and this JSON shape.

### 4b. Unknown slot types

Because a later phase can add a new slot type (`recovery`, a per-device slot)
**without bumping the file's top-level `version`** (§7 makes clear that only
the outer `version` number is a hard compatibility gate — new slot types are
explicitly called out in the PRD as additive, not version-bumping), a reader
of this version must not crash or silently drop a slot whose `type` it
doesn't recognize. This crate's `Slot` type captures every field of every
slot object generically (`type` plus a map of everything else) so that:

- A slot this version doesn't understand round-trips unchanged if the file is
  opened and re-saved (I9) — and so does a field this version doesn't
  understand inside a slot whose type it knows. Slots are part of the
  authenticated header (§5a), so a carried slot cannot be altered, removed or
  added to without the file failing to open.
- A slot is never copied from one file into another. An export has exactly
  its own `passphrase` slot (§2): the slots of the on-device vault it was
  made from wrap *that* file's payload key, which is not the export's, and
  are left behind. An import takes no slot from the imported file.
- This version simply skips any slot whose `type` isn't `"passphrase"` (or
  that claims to be `"passphrase"` but is missing/malformed one of the
  fields in §4a) when looking for a key to unwrap with a passphrase: it
  scans `slots` in order and uses the **first** one that parses as a
  well-formed `passphrase` slot. Per §1, an export is only ever expected to
  carry exactly one `passphrase` slot, so this does not attempt every
  passphrase slot in turn if the first one fails to *unwrap* (e.g. the
  passphrase is wrong) — a decrypt failure against the first well-formed
  passphrase slot found is reported as `VaultError::WrongPassphrase`
  without trying any further slots.

## 5. Encryption

| Parameter | Value |
| --- | --- |
| AEAD cipher | XChaCha20-Poly1305 (the extended-nonce variant of RFC 8439/ChaCha20-Poly1305; no authoritative RFC number exists for the "X" extension itself, but it has "rough consensus and running code" per libsodium, WireGuard, and multiple interoperable implementations — see the `chacha20poly1305` crate's own documentation). |
| Nonce length | 24 bytes, generated fresh (OS CSPRNG) for every seal of the payload. Nonce reuse under the same key is never acceptable and this crate never does it — every write gets its own `rand_core::OsRng`-sourced nonce. |
| Key derivation (passphrase slots only) | Argon2id, RFC 9106's memory-constrained profile: 64 MiB (`m_kib = 65536`), 3 passes (`t = 3`), 4 lanes (`p = 4`), 32-byte output, over the passphrase's NFC form (§4a). These are the only parameters this version's *writer* ever uses. A *reader* uses the `m_kib`/`t`/`p` recorded in the slot being unwrapped — so a future release can raise these parameters without invalidating files sealed under today's values — **up to a ceiling of 256 MiB (`m_kib` ≤ 262144), 10 passes (`t` ≤ 10) and 16 lanes (`p` ≤ 16), and never below what Argon2id is defined for: none of the three zero, and `m_kib` ≥ 8 × `p` (RFC 9106 §3.1 — at least 8 KiB of memory per lane)**. A slot with any of the three above its ceiling, or zero, or with `m_kib` < 8 × `p`, is refused (`VaultError::Kdf`, not `WrongPassphrase`) before any memory is allocated or any pass is run: these parameters are read from the file before anything in it has been authenticated (the key they derive is what authenticates the rest), so they cannot be allowed to ask for unbounded work. Decided 2026-12-11; see §10. |
| Vault key (the on-device file's payload key) | 256 bits (32 bytes) of OS CSPRNG output, generated once per vault **by the shell** (not by this crate) and never derived from anything else. The shell stores it only as a copy wrapped under a hardware-bound key (a Secure Enclave key on iOS, an Android Keystore key on Android) — that wrapped copy is a platform-specific blob outside this format — and hands the raw key to this crate for each on-device seal/open. It is never written into a vault-format file: not the on-device file (which has no slots) and, since 2026-12-11, not an export either (§10). |
| Export key (an export's payload key) | 256 bits (32 bytes), generated from the OS CSPRNG (`crypto::VaultKey::generate`) **fresh for every export** (by `vault::ExportKey::derive`, the only way an export's key is made, which `vault::seal_vault_for_export` calls), and wiped as soon as that export is sealed. The export's payload is encrypted under it, and the export's one `passphrase` slot wraps it under a passphrase-derived key (§4a). It is unrelated to the on-device vault key and to every other export's key, so two exports of the same vault share no key, and recovering one export's key opens only that export. The passphrase never becomes the payload key itself. |
| Salt (passphrase slots only) | 16 bytes, generated fresh (OS CSPRNG) for every export. Never reused across exports, even of the same vault. |

### 5a. Header authentication (associated data)

The top-level file's header fields — `format`, `version`, `vault_id`,
`slots`, and `cipher` — are authenticated together with the payload as the
AEAD's associated data (AAD) when sealing and opening the payload. `nonce`
and `payload` themselves are excluded from the AAD (they aren't "header
metadata", and tampering with `nonce` is already caught for free: decrypting
with a nonce different from the one used to seal fails to authenticate on
its own, with no extra mechanism needed).

**Nothing else at the top level is authenticated.** A top-level field this
version does not recognise (§2) is carried when the file is saved again but
is not part of the associated data — which is these five fields and is
frozen — and is not inside the payload: it can be added, changed or removed
by anyone who can write the file, undetected. Everything a slot holds,
including fields this version does not recognise, *is* authenticated (the
whole `slots` array is one of the five), and so is everything in the
payload.

This means an attacker who modifies *any* of `format`, `version`, `vault_id`,
`slots`, or `cipher` — for example, swapping in a different `passphrase`
slot, or changing the recorded Argon2id parameters — causes the payload to
fail to authenticate on open, exactly the same way a bit-flipped ciphertext
byte does. There is no way to tell, from the error alone, *which* of these
was tampered with, nor to distinguish tampering from "wrong key"/"wrong
passphrase" — this is deliberate (an oracle distinguishing failure causes
would help an attacker) and matches `crypto::CryptoError::Open`'s design.

**Byte-level construction of the AAD (internal implementation detail, not
itself written to the file):** the AAD bytes are produced by serializing a
JSON object with exactly these five keys, in exactly this order:
`format`, `version`, `vault_id`, `slots`, `cipher` — using `serde_json`'s
compact (no extra whitespace) encoding, with each `Slot` in the `slots` array
serialized as `type` followed by every other field of that slot in
ascending-by-key order (this crate stores a slot's non-`type` fields in a
`BTreeMap`, which iterates in sorted key order). Because only this Rust
implementation ever computes or checks this AAD (per invariant I3 — the
shells never touch cryptography), this byte layout only needs to stay
internally consistent across releases of this crate, not match any other
language's JSON serializer. It is treated as frozen anyway: changing how
this AAD is constructed, in any later release, would make every
previously-sealed file fail to open, which is exactly the kind of break I9
exists to prevent. If this ever needs to change, it needs a version bump and
an explicit migration path, not a quiet refactor.

### 5b. What is written is read back first

Neither writer hands over bytes it has not opened again.

- **A save of the on-device vault** (the `ffi` crate's `VaultHandle`) opens
  the bytes it has just sealed with the vault key and compares what comes
  out with what it meant to write: the live entries — every field of every
  one, unknown fields included, in the same order — the tombstones, and
  everything carried for a later version (§7). Only then does it replace
  the file (written beside it, flushed to stable storage, renamed over it).
  If anything differs, nothing is written and the file is as it was.
- **An export** (`vault::ExportKey::seal`) opens the file it has just
  sealed *as the person restoring it will*: it unwraps the file's own
  `passphrase` slot with the passphrase-derived key, decrypts the payload
  with the key that comes out, and compares the result with the vault it
  was made from — the same `vault_id`, exactly the live entries meant, no
  tombstones, the payload-level unknown fields, exactly one slot and no
  unknown top-level field. A failure is an error
  (`VaultError::Malformed`, with a fixed text) and **never a file**: a
  backup that cannot be restored is worse than no backup, because it is
  believed.

Both read-backs are subject to §3's check on `schema` like any other open.
They add no key derivation: the export's uses the passphrase-derived key it
already has.

## 6. Merge rules on import

These rules are implemented as a pure function,
`vault::merge_entries(existing: &VaultContents, incoming: &[Entry], now: i64) -> (VaultContents, MergeReport)`.
`existing` is the vault being imported into — its live entries, its
tombstones and everything it carries. `incoming` is the *live entries* of
what is being imported, and `now` is the time of the import (the function
has no clock and no other side effect). It does not care where `incoming`
came from.

**An import adds and restores. It never deletes or hides an entry that is
live in the vault** (decided 2026-12-11; §10).

1. **Match by `id` against a live entry.** If an incoming entry's `id` is
   that of a live entry in the vault, the one with the newer `updated_at`
   wins (replaces the other); otherwise the incoming one is skipped.
2. **No live entry has that `id`, but one has the same `secret` + `issuer`
   + `account`:** keep the existing entry; count the incoming one as a
   duplicate (skipped). Neither silently overwritten nor silently dropped —
   it's explicitly accounted for in the report. Only live entries are
   compared: a tombstone has no secret, issuer or account, so a deleted
   account is never a duplicate of anything, and adding or importing it
   again, from any source, adds it.
3. **Deleted entries.**
   - *An incoming entry whose `id` has a tombstone in the vault is
     restored*, whatever the timestamps say (and unless rule 2 applies — an
     account the user has already added back by hand is not restored a
     second time beside it). The tombstone is removed, the entry is live
     again exactly as the imported file has it, and its `updated_at` becomes
     the time of the import if that is later than its own: it changed in
     this vault now — after the delete, and after any export made while it
     was deleted. It is counted as added.
   - *A tombstone in the imported file does nothing.* It does not delete or
     hide the vault's entry of that `id`, however new it is; it is not kept
     in the vault; and it is not counted in the report. (`merge_entries` is
     not given the imported file's tombstones at all.)
   - The vault's other tombstones are left as they are.
4. **Entries imported from a third-party app (not a `.ferrumvault` file)
   always get a new `id`.** This is the *caller's* responsibility, applied
   **before** calling `merge_entries` — a pure function has no way to know
   whether `incoming` came from another Ferrum vault file (where `id`s are
   meaningful and should be matched as-is) or a third-party importer (where
   they are not). The `import` crate assigns fresh `Uuid::new_v4()` values
   to every entry it produces from a non-Ferrum source before the list is
   handed to `merge_entries`; such an entry is therefore either a duplicate
   under rule 2 or new.
5. **Report counts.** `merge_entries` returns a `MergeReport { added,
   updated, skipped }` — every import flow's result screen is expected to
   surface these three numbers. `added` includes restored entries.

An incoming entry none of rules 1–3 applies to is added.

**Nothing but entries is imported.** The vault's `vault_id` and everything
it carries for a later version (§7) come out of a merge exactly as they went
in. Of the imported file, only the live entries are used — each with its own
unknown fields, within rule 7; its top-level fields, its slots, its
payload-level fields and its tombstones are not brought into the vault.

Two more rules apply to the live entries of an imported **`.ferrumvault`
file** *before* they are given to `merge_entries`
(`import::check_ferrumvault_entries`; both decided 2026-12-11, §10). That a
file decrypts says that whoever imports it knows its passphrase, not that
this app wrote what is in it.

6. **An entry must be one a code can come from.** An entry is taken only if
   all of these hold — the rules a link or a manually typed entry must pass
   to become an account, and that every third-party importer already
   applies:
   - its `secret` is Base32 that decodes to at least one byte (spaces,
     lower case and missing padding allowed);
   - its `digits` is 6, 7 or 8;
   - if its `type` is `totp` and it has a `period`, the period is from 15
     to 300 seconds;
   - its `issuer` and its `account` are at most 255 characters each, its
     `note` at most 4,096 and its `secret`, as stored, at most 1,024 (§3a,
     which says what a character is). An entry with a longer one is
     skipped; nothing is ever cut. (The secret's length is checked before
     the secret is decoded.)

   Read as they are on the device, and never a reason to skip: a `totp`
   entry without a `period` (30 seconds) and a `hotp` entry without a
   `counter` (counter 0). What an `issuer`, an `account` or a `note` *says*
   is not checked either: a vault can hold an account with a blank name (it
   works, and can be renamed), and a backup of that vault must bring it
   back.

   These are also what `add_entry` holds a new account to, with the same
   code (`import::ferrumvault::why_not_an_account`) — so an account that
   can be added on a device is one this rule takes: **no account this
   version adds is refused by this rule when its backup is imported**.
   (That is this rule's promise, not the whole import's. Rule 2 still
   applies to what this rule takes, and at present it also compares the
   entries of one file with each other: of two accounts with the same
   `secret`, `issuer` and `account` — a pair the user kept with "Keep
   both" — the second is counted as a duplicate of the first, and the
   backup brings back one of them.) The test suite
   holds the rule to that from the other side as well: across every
   combination of values at and just outside each range, an entry is
   taken by this rule exactly when the app can show a code for it.

   **Dates.** `created_at` and `updated_at` are brought into the range from
   0 to the time of the import — a value later than the import becomes the
   time of the import, a negative one becomes 0 — and the entry is taken.
   A date is never a reason to skip an entry. Without this, an entry dated
   in the future would win rule 1 against everything edited before that
   date, on this import and on every later one; dated 2⁶³−1, for ever.
   Stored as changed at the moment it was imported, it wins the import it
   arrives in and nothing after it. (What this does not prevent: the same
   file imported again wins again. A file someone chooses to import is one
   whose accounts they are asking for.)
7. **An entry may carry at most 64 KiB of unknown fields.** The unknown
   fields of a live entry are taken with it (§7) if their *size* is at most
   65,536 bytes. An entry over that is **skipped** — never imported with
   its unknown fields dropped, which would lose them without saying so.

   The **size** of an entry's unknown fields is the number of bytes in
   their compact JSON form, with one departure that makes it the same in
   every implementation — every number counts as 24 bytes. Exactly: the
   unknown members of the entry, as one JSON object, where
   - an object is `{`, its members separated by `,`, and `}`; a member is
     its name (a string), `:`, and its value; an array is `[`, its elements
     separated by `,`, and `]`; there is no whitespace;
   - a string is two quotation marks around its characters, in which `"`
     and `\` count 2 bytes each, U+0008, U+0009, U+000A, U+000C and U+000D
     count 2 each (`\b` `\t` `\n` `\f` `\r`), any other character below
     U+0020 counts 6 (`\u00XX`), and every other character counts the bytes
     of its UTF-8 encoding (`/` and characters above U+007F are not
     escaped);
   - `true` and `null` count 4, `false` counts 5;
   - **a number counts 24**, whatever its value.

   An entry with no unknown fields has size 2 (`{}`). The order of the
   members does not matter. A number has a fixed size because writers
   differ in how they spell one (`100`, `100.0`, `1e2`) and the spelling is
   not preserved (§7); 24 is the longest spelling this implementation
   produces, so the size is never less than what the fields add to a file.

   **What is measured** is the entry *as this format reads it* (§7), before
   anything is merged (`vault::unknown_fields_size`) — not the bytes of the
   imported file:
   - an unknown member is one whose name is not in the entry table of §3a
     (`deleted_at` is in it: `"deleted_at": null` on a live entry is not an
     unknown field);
   - a name given more than once, at any depth, counts once, with the last
     value given — which is all that is kept of it. A file can therefore
     carry more bytes of unknown data than the cap and import: one member
     written a hundred times at 60,000 bytes each is 60,000 bytes here,
     and 60,000 bytes are stored;
   - whitespace, the order of members and the way a string was escaped in
     the file make no difference.

   **What "every number counts 24" costs:** a number takes 24 bytes of the
   cap however short it is written, and 25 with the comma after it. About
   2,600 numbers therefore fill the cap by themselves — an array of 2,621
   numbers under a one-letter name is 65,532 and comes in; one of 2,622
   zeros, 5,251 bytes as written with its name, is 65,557 and does not. Unknown data that
   is mostly short numbers is bounded at roughly a twelfth of what the cap
   suggests. That is the price of a rule every implementation computes
   alike, and it errs on the side of refusing.

An entry that fails rule 6 or rule 7 is **left out of the merge
altogether**: it does not replace the live entry with its `id` (rule 1),
does not bring a deleted entry back (rule 3), and is not what a duplicate
is measured against (rule 2). Whatever the vault holds under that `id`
stays exactly as it was. It is reported as skipped — by its position among
the file's live entries (counting from 1), its name, and what was wrong
with it — and the rest of the file is imported.

Neither rule applies to the on-device vault, which is never second-guessed
(§10). **The writer keeps its side of both**, so that a backup it writes
holds no entry its own import would skip for its size: a vault is not
exported
(`VaultError::Malformed`, before any key is derived) while some entry in it

- carries more than 64 KiB of unknown fields — which only a later version
  of the app can have written — or
- has an `issuer`, an `account`, a `note` or a `secret` over its limit
  (§3a) — which only a vault from before the limits, or from a later
  version, can hold.

In the second case the entry can be found and put right on the device: the
list of entries has every field but the secret, the limits are counted as
§3a says, and an edit that shortens a text is accepted. (An entry whose
*secret* is over the limit cannot be put right, only removed — and nothing
this version shows says which entry it is: the list of entries does not
carry the secret. No way into this version makes such an entry; only a
vault written before the limits, or by a later version with a higher one,
could hold it.) (An entry that fails rule 6 for another reason — a digit
count out of range, a secret that does not decode — cannot be added by
this app and shows no code; if a device file holds one, it is exported
with the rest, and the import skips and counts it.)

**What bounds what** (with the three text fields bounded):

- *One imported entry* is at most **99,615 bytes** as this implementation
  writes it — under 100,000: its four texts (at most 33,780 bytes, §3a; a
  secret, which needs two letters, cannot quite cost its full 6,144), its
  unknown fields (65,536, less the two braces they are not written with),
  and 311 bytes for everything else — the members' names, the `id`, and
  every number at its longest. A test builds that entry.
- *One import* is at most 8 MiB and 5,000 entries.
- *The vault* has no bound, and this is what remains unbounded: there is
  no limit on how many imports are made, on how many accounts they add up to, or on the size of the
  on-device file. A vault grown past 5,000 accounts, or past what seals to
  8 MiB — about a hundred accounts each at the cap on unknown fields will
  do it — opens, works and saves, and is not exported until it is smaller.

## 7. Versioning and forward compatibility

- **An unknown top-level `version` is rejected outright, and so is an
  unknown payload `schema` (§3).** This version's
  reader (`vault::open_vault`/`vault::open_vault_with_passphrase`) returns
  `VaultError::UnsupportedVersion` for any `version` other than `1`, and
  `VaultError::UnsupportedSchema` for any payload `schema` other than `1`,
  rather than attempting to guess at a different layout. A version bump is reserved
  for a change that this document's reader genuinely cannot handle safely
  (e.g., a payload document shape change that isn't just an additional
  field).
- **Unknown fields anywhere else are preserved on a round trip, not
  dropped.** When a vault file is opened and saved again — which is what the
  app does to the on-device vault on every change — everything this version
  does not recognise is written back as it was read, at four levels: the
  top-level file object, each slot object (and every slot whose `type` is
  unknown, whole), the payload document, and each live entry. This is what
  lets a future release add a field — or even a new slot *type* — without
  forcing every existing file to be rewritten or becoming unreadable by an
  older build that hasn't been updated yet. The four levels differ in what
  protects them, and in what happens on the two paths that write a *new*
  file from a vault rather than saving the same one:

  | Unknown… | Open → save (the on-device vault) | Authenticated? | Export of the vault | Import of a file |
  | --- | --- | --- | --- | --- |
  | top-level field (§2) | written back | **no** (§5a) | not written | not taken |
  | slot of an unknown type, or unknown field in a known slot (§4b) | written back; never used | yes (header) | not written — an export has only its own `passphrase` slot | not taken |
  | payload-level field (§3) | written back | yes (payload) | written | not taken |
  | field on a live entry (§3a) | written back | yes (payload) | written, with the entry — unless they exceed 64 KiB on some entry, in which case the vault is not exported (§6) | taken, with the entry, if they are at most 64 KiB; otherwise the entry is skipped (§6 rule 7) |

  Three things bound this rule:

  - *A tombstone holds no unknown fields.* Whatever else an element with a
    `deleted_at` carries is discarded when it is read (§3a).
  - *"As it was read" means as a JSON value.* Strings, booleans, `null`,
    arrays and objects come back the same; so does a number that is a whole
    number from −2⁶³ to 2⁶⁴−1 or an IEEE-754 double. Not preserved: the order
    of an object's keys, whitespace, the spelling of a number (`1e2` comes
    back as `100.0`), a repeated unknown key (the last one is kept), and the
    digits of a number outside those two kinds, which is rounded to the
    nearest double when first read and is stable from then on.
  - *A name this version writes itself is never written from what it
    carries*, at any level: the seven top-level keys (§2), `schema` and
    `entries` in the payload (§3), `type` in a slot (§4), and the entry
    table's names including `deleted_at` (§3a). A file this version read
    never holds such a field among its unknown ones — the real field takes
    the name — so this only guards the writer against being handed one;
    written, it would be a duplicated key, and the file could not be opened
    again.

  Implementation note: `vault::open_vault` returns everything a file holds
  as a `vault::VaultContents` — the live entries (each with `Entry::ext`),
  the tombstones, and a `vault::Carried` with the other three levels — and
  `vault::seal_vault` writes one back. The `ffi` crate's `VaultHandle` holds
  the `VaultContents` from open to save and, before it replaces the file,
  reads back what it sealed and refuses to write unless the entries and the
  carried fields are exactly what it meant to write (§5b).
- **New slot types are additive and do not require a version bump** (see
  §4b) — only a payload or header shape change that an old reader cannot
  safely skip over requires bumping `version`.
- **Golden files.** Starting from the first release that ships this format,
  a fixture vault file and a fixture export file from every released version
  should be kept in the test suite and opened by every later version's test
  suite, per invariant I9. There has been no release yet, and the owner has
  decided that every vault and backup written by a pre-release build is
  disposable: nothing in this version exists to migrate one. One golden
  export fixture already exists
  (`core/vault/tests/fixtures/s5_export_sample.ferrumvault`, written before
  the 2026-12-11 decisions in §10) and still opens unchanged. Two more files
  written by a pre-release build are kept beside it
  (`prerelease_export_with_full_entry_tombstone.ferrumvault` and
  `prerelease_device_vault_with_full_entry_tombstone.ferrumvault`), each
  holding a deleted entry in the old shape, to pin how §3a reads one. There
  is no golden on-device vault fixture from a release yet. The first release
  is expected to add one of each, written by that release's own build.

## 8. Mapping to other formats

| Ferrum field | `otpauth://` URI | CXF 1.0 `totp` credential |
| --- | --- | --- |
| `issuer` | `issuer` parameter and label prefix | `issuer` |
| `account` | Label | `username` |
| `secret` | `secret` | `secret`, Base32 |
| `algorithm` | `algorithm` | `algorithm`, lower case |
| `digits` | `digits` | `digits` |
| `period` | `period` | `period` |

CXF 1.0 has no HOTP credential type (per the spec section reviewed for the
PRD) — HOTP entries are excluded from CXF exports and must be counted in the
export report, not silently dropped. (This mapping is implemented by the
`uri` crate for `otpauth://` and by the `import` crate for CXF and the other
third-party formats — neither is this document's own code, but the field
correspondence is recorded here since it constrains both.)

## 9. What this crate deliberately does not do

- It does not talk to a platform key store. The at-rest vault key is
  whatever `crypto::VaultKey` the caller (the shell, via `ffi`) supplies on
  every call — obtaining and guarding that key between calls is the shell's
  job (Keychain/Secure Enclave on iOS, Keystore/StrongBox on Android),
  tracked by invariant I5, not this crate's.
- It does not implement `recovery` or per-device slots (phase 3) — only
  `passphrase`.
- It does not implement sync, or anything that reaches the network — this
  format's "sync blob" use case (§1) is a future phase's concern; this
  crate has no networking dependency and never will in the core's default
  build (invariant I1).
- It has no clock. The time of an import (§6) and the time against which a
  tombstone's 90 days are measured (§3a) are given to it by its caller.
- It does not decide *when* to seal or export, enforce re-authentication
  before export, or touch the clipboard/share sheet — those are shell-level
  UX and security decisions (invariant I2) built on top of this crate's pure
  `seal_vault`/`seal_vault_for_export`/`open_vault`/`open_vault_with_passphrase`
  functions.

## 10. Recorded decisions since the freeze

This format is frozen (see the status note at the top). Each entry below is
a deliberate decision by the project owner made after the freeze, written
down here so that a change to this document is never a silent edit.

### 2026-12-11 — an export is sealed under its own key

- **Before.** An export's payload was encrypted under the on-device vault
  key, and the export's `passphrase` slot wrapped that same key. Every
  export of a vault therefore shared one payload key, and that key was the
  hardware-protected device key: once a vault had been exported, its device
  key was only as strong as the weakest export passphrase ever used, and
  recovering the key from one export decrypted every other export of that
  vault.
- **Now.** Every export generates a fresh random 256-bit key
  (`crypto::VaultKey::generate`), encrypts the payload under it, wraps *that*
  key in the `passphrase` slot, and wipes it. The on-device vault key is
  never written into an export. Two exports of the same vault share no
  payload key (and, as before, no salt and no nonce).
- **What did not change.** The file's shape; every field in §2–§4; the
  cipher and key-derivation parameters in §5; the header authentication in
  §5a; `version`, which stays `1`; and everything a reader does. This is a
  writer-side change only: a reader cannot tell an export written before
  this decision from one written after it, and opens both the same way
  (`open_vault_with_passphrase`).
- **Files written before this date still open**, and the golden export
  fixture (`core/vault/tests/fixtures/s5_export_sample.ferrumvault`) is
  unchanged. The decision is not retroactive: an export written by an
  earlier build still holds the vault key of the device that wrote it,
  wrapped under that export's passphrase.

### 2026-12-11 — a reader bounds what an export file can make it do

- **Before.** A reader used whatever `m_kib`/`t`/`p` a passphrase slot
  recorded, read a file of any size, and returned any number of entries.
  The slot's parameters are used *before* anything in the file has been
  authenticated — the key they derive is what authenticates the rest — so a
  file needed no secret at all to demand unbounded work. Measured in the
  code review of 2026-12-11, on the code as it then stood: a 419-byte file
  whose slot asked for `m_kib = 1048576` made the reader allocate 1.07 GB,
  `2097152` made it allocate 2.15 GB, and `t = 300` kept it busy for
  12.7 s, each before the passphrase was found to be wrong — against 68 MB
  and 155 ms at the parameters in §5.
- **Now.** Reading an export — opening a file with a passphrase
  (`vault::open_vault_with_passphrase`) — has three limits, each enforced
  before the work it protects:
  1. **Size.** The file is at most **8 MiB** (8,388,608 bytes). Checked
     before the file is parsed. Over it: `VaultError::Malformed`.
  2. **Argon2id parameters.** `m_kib` is at most **262144** (256 MiB) and
     `t` at most **10**; `p` is at most **16**; none of the three is zero;
     and `m_kib` is at least 8 × `p` *(this last made explicit later the
     same day — see the entry on what the third review found, below)*.
     Checked before any memory is allocated or any pass is run
     (`crypto::Argon2Params::check_limits`, called by `crypto::derive_key`).
     Outside them: `VaultError::Kdf` — deliberately not `WrongPassphrase`,
     since no passphrase would open such a file here. This applies to the
     first well-formed `passphrase` slot (§4b); the reader does not go on to
     try another slot.
  3. **Entries.** The decrypted payload holds at most **5,000** entries,
     tombstones included. Checked before the entries are returned, and so
     before anything is merged into a vault. Over it:
     `VaultError::Malformed`. *(Amended the same day by the entry on deleted
     entries below: the limit counts live entries; tombstones, which an
     import ignores, are not counted.)*

  Every one of these refusals carries a fixed text that quotes nothing from
  the file.
- **Who decided what.** The size limit, the entry limit and the ceilings on
  `m_kib` and `t` are the project owner's decision. The ceiling of 16 on
  `p`, and refusing a zero in any of the three, were chosen while that
  decision was being implemented, to complete it (it named no value for
  lanes); they are recorded here as exactly that, and are the owner's to
  revise.
- **What did not change.** What is written: the writer still uses 64 MiB,
  3 passes and 4 lanes (§5) and nothing else, the file's shape and every
  field in §2–§4 are as they were, and `version` stays `1`. Every file this
  format's writer has produced with those parameters opens as before; the
  golden export fixture
  (`core/vault/tests/fixtures/s5_export_sample.ferrumvault`) is unchanged.
  There is still no *floor* of strength: a slot recording weaker
  parameters than §5's is opened, as before — weak parameters are a weakness
  of the file's writer, not a way to exhaust its reader. *(Corrected later
  the same day: "no floor" was never quite true. Argon2id itself is not
  defined below 8 KiB of memory per lane, and a slot with `m_kib` < 8 × `p`
  has always been refused — but by the Argon2id implementation, after this
  check had passed it, and under a different message. It is now part of
  this check. See the entry on what the third review found.)*
- **The on-device file is not subject to the size or entry limits.** It has
  no passphrase slot, so the Argon2id ceiling never applies to it, and
  `vault::open_vault` does not check its size or count its entries: the
  vault on the device is the user's only copy of their own data and is
  never refused for having grown.
- **What the ceiling means for later versions.** §5 stores the parameters
  in the slot so that they can rise. They can now rise only as far as the
  ceiling — four times today's memory, just over three times today's
  passes — and still be read by this version. A later version that needs
  more must ship a reader with a higher ceiling first, or accept that
  builds older than it refuse its exports.
- *(Closed the same day — see the entry on deleted entries below: the
  writer now refuses to produce an export its own reader would refuse.)*
  **Known gap: the writer does not enforce the reader's size and entry
  limits.** Nothing stops a vault growing past 5,000 entries (tombstones
  are entries, are exported, and are not yet purged), and an export of such
  a vault — or one that seals to more than 8 MiB — is written without
  complaint and then refused when it is imported. No realistic vault is
  near either number, but as it stands the first sign would be a backup
  that cannot be restored. Recorded here deliberately, not decided.
- **Other import formats.** The same size limit and the same limit on
  accounts apply to every third-party format the app imports (the `import`
  crate). Those are not this format and are not specified here.

### 2026-12-11 — unknown fields are kept at every level

- **Before.** This document said that a field this version does not
  recognise survives being opened and saved (§2, §3, §4b, §7). The code kept
  only the unknown fields of an entry. Opening a vault returned its entries
  and nothing else, and every save wrote a new file from those entries: an
  unknown top-level field, a slot of an unknown type, an unknown field in a
  known slot and an unknown payload-level field were all gone after the
  first save (reproduced in the review of 2026-12-11).
- **Decided (owner).** The code is brought up to the document: fields this
  version does not recognise are kept at every level when a vault is opened
  and saved again.
- **Now.** §7 states the rule and its table. Opening returns everything the
  file holds; the app keeps all of it from open to save; saving writes all
  of it back.
- **Written down while implementing this, because the document was silent
  or loose** — each is the owner's to revise:
  1. *An export is a new file, not a copy of the on-device one.* It carries
     the live entries (with their own unknown fields) and the unknown
     payload-level fields, because those are what the vault holds and a
     backup that dropped them would silently lose whatever a later version
     keeps there. It does not carry the on-device file's slots (they wrap
     that file's key, not the export's; §2 gives an export exactly one slot)
     or its unknown top-level fields (they describe that file, nothing
     authenticates them, and this version cannot know they are fit to leave
     the device).
  2. *An import takes entries only* (§6). A reader that does not understand
     a field cannot merge two vaults' values of it, and overwriting this
     vault's with the imported file's could destroy data a later version
     put here. Consequence: restoring a backup with this version does not
     bring back payload-level data a later version stored in it — the
     backup itself still holds it.
  3. *A tombstone is the exception* (§3a): it keeps no unknown fields.
  4. *What "verbatim" means* (§7): JSON values, with the stated limits for
     key order and for numbers that are neither 64-bit whole numbers nor
     doubles.
  5. *Nothing carried may use a name this version writes itself* (§7) — the
     guard that already existed for entries, at the three levels above
     them.
- **Unknown top-level fields are not authenticated**, and now say so (§2,
  §5a). §5a's associated data is the five header fields and is frozen; it
  was not changed. This was already true of the format; it only starts to
  matter now that such fields actually persist.
- **What did not change.** The file's shape, `version` (still `1`), the
  header authentication, and the payload's `schema` handling — still read
  without being checked and always written as `1`, exactly as §3 leaves it.
  A file with nothing unknown in it is read and written as before.
  *(Superseded later the same day, as far as `schema` goes: it is still
  always written as `1`, and is no longer read without being checked — see
  "a payload `schema` other than 1 is refused" below. The sentence is left
  as it was written.)*

### 2026-12-11 — a deleted entry leaves only its id and the time; an import restores, and never deletes

- **Before.** A deleted entry was the whole entry with `deleted_at` set: its
  secret stayed in the vault indefinitely and was written into every export.
  Duplicate detection (§6 rule 2) matched it, so an account the user had
  deleted could not be added again by import, and scanning its QR code again
  warned about an account they could not see. Importing a backup made
  before the delete reported "skipped" and showed nothing, because the
  tombstone was the newer of the two. An imported tombstone newer than a
  live entry deleted that entry.
- **Decided (owner).**
  1. A tombstone keeps only what a later sync needs to know the entry is
     gone: its `id` and when it was deleted. No secret, no issuer, no
     account, no note, no parameters. Deleting an entry writes that, and
     nothing else about the entry survives the delete, in memory or on disk
     (§3a).
  2. An explicit import of a `.ferrumvault` backup that still contains the
     account restores it, whatever the timestamps say, and the restored
     entry is a live entry in every respect (§6 rule 3).
  3. *Consequence, decided as such:* **an import never deletes or hides a
     live entry.** A tombstone arriving in an imported file is ignored;
     importing is for adding and restoring (§6).
  4. *Consequence, decided as such:* duplicate detection never matches a
     tombstone, so adding or importing a deleted account again, from any
     source, adds it (§6 rule 2).
  5. A file that still carries a full-entry tombstone — only pre-release
     builds wrote those — still opens; its tombstones lose their secrets at
     the next save (§3a).
- **Implementation choices made with this** — each stated here so that it is
  not implicit, and each the owner's to revise:
  1. *The 90 days are enforced.* A tombstone older than 90 days is dropped
     when the on-device vault is opened, and is gone from the file at the
     next save (§3a). Until now the window was documented and nothing
     applied it. The time comes from the device's clock; a tombstone dated
     in the future is kept until the clock passes it by 90 days.
  2. *An export carries no tombstones.* A backup is of accounts; an import
     ignores tombstones in any case (decision 3); and so no record of what
     was deleted, or when, leaves the device in a backup.
  3. *Tombstones do not count toward the 5,000-entry import limit*, which is
     now a limit on live entries (amending the reader-limits entry above).
     A file's tombstones are bounded by the 8 MiB size limit alone.
  4. *A tombstone keeps no unknown fields* (§3a), so that "nothing else"
     holds whatever a field is called.
  5. *A restored entry's `updated_at`* becomes the time of the import if
     that is later than its own (§6 rule 3), so that it reads as changed
     since any backup made while it was deleted. It follows that under rule
     1 the restored copy is the newest: imported later into another vault
     that still has the entry, it replaces a copy last changed before the
     restore — the restore is the most recent thing the user did to it.
  6. *Rule 2 is applied before a restore* (§6 rule 3): if the user has
     already added the same account back by hand, importing the old backup
     counts it as a duplicate rather than adding a second copy.
  7. *A tombstone in an imported file is not counted in the report* (§6
     rule 5): it is not an account, and "skipped" on the result screen means
     an account that was already there.
- **What "nothing survives" does not claim.** The delete replaces the vault
  file with a new one that lacks the entry (the atomic replace every save
  uses) and drops the entry from the program's state. It cannot scrub the
  previous file's blocks from flash storage; that is not specific to
  deletion. And a backup made *before* the delete still holds the account:
  that is what makes restoring it possible.

  (As first recorded, this paragraph also said that the freed memory was not
  overwritten, and that no secret was wiped from memory other than key
  material. That stopped being true later on 2026-12-11: a deleted entry's
  secret is now overwritten in memory when the entry is dropped, as is every
  seed the core holds once it goes out of use. Its issuer, account and note
  are not. This is a property of the implementation, not of the file format
  — nothing in §1–§9 depends on it — and it is described, with its limits,
  in `core/README.md`.)
- **The gap recorded above is closed at the writer.** `seal_vault_for_export`
  refuses to write an export this version's import would refuse: a vault
  with more than 5,000 live entries (checked before any key is derived), or
  one that seals to more than 8 MiB, gets `VaultError::Malformed` with a
  fixed text instead of a backup file. So a backup this version writes is
  one it can read back. What remains, precisely: such a vault cannot be
  exported as a `.ferrumvault` file at all until it is smaller (the
  plain-text and CXF exports are unaffected, and nothing stops a vault
  growing that large, since the on-device file has no limit); and the limits
  are this version's — a later version that lowered them could refuse a
  backup this one wrote.
- **What did not change.** The shape of a live entry; `version` (still
  `1`); and every file that holds no deleted entry, the golden export
  fixture among them, which reads and writes exactly as before.

### 2026-12-11 — an export passphrase is normalised to NFC

- **Before.** §4a said only `Argon2id(passphrase, …)`; the code hashed the
  passphrase's UTF-8 bytes as typed. The same visible passphrase typed with
  a precomposed accented character on one platform and a decomposed one on
  another derived different keys, and the backup failed to open as a wrong
  passphrase.
- **Decided (owner).** The passphrase is normalised to Unicode NFC before
  key derivation, when wrapping and when unwrapping (§4a). There is no
  fallback to the un-normalised bytes: no released file predates this.
- **Now.** §4a specifies the bytes. NFC only — nothing that looks different
  is folded together. The 12-character minimum for an export passphrase,
  and the strength estimate shown beside it, count the code points of the
  NFC form, so they give the same answer however the passphrase was typed.
- **Files written before this date** with a passphrase that is already NFC
  — every ASCII passphrase is — open exactly as before; the golden export
  fixture is one. A pre-release export whose passphrase was typed in a
  non-NFC form would no longer open with that same typing; pre-release
  files are disposable (§7).
- **Known gap.** The Unicode-version dependence described in §4a.

### 2026-12-11 — a payload `schema` other than 1 is refused

- **Before.** §3 said: "Unlike the outer file's `version`, an unknown
  payload `schema` is not currently rejected by this version's reader —
  there's only one schema that has ever existed." The reader did require a
  `schema` member that was a non-negative integer fitting in 32 bits (a
  payload without one, or with `"1"`, was malformed), and then ignored its
  value; the writer always wrote `1`. So a payload that said `schema: 7` — a later
  version's vault, whatever that version means by it — was read as if it
  were this version's, and **the first save relabelled it `schema: 1`**
  (reproduced in the third review of the code, 2026-12-11, on the on-device
  path: one `add_entry`, and the file said `1`).
- **Decided (owner).** An unknown payload `schema` is refused, like an
  unknown `version`. The reader accepts `schema` = 1 only; any other value,
  a missing `schema` and a `schema` that is not a JSON integer are refused
  on every open path — the on-device vault, a `.ferrumvault` import, and
  the read-backs — and a refused payload is never rewritten as `1`.
- **Now.** §3 states the rule. The refusal is its own error,
  `VaultError::UnsupportedSchema`, the counterpart of
  `VaultError::UnsupportedVersion`; across the `ffi` boundary both are
  `FfiVaultError::UnsupportedVersion`, which both shells show as "made by a
  newer version of Ferrum". It is never the authentication failure
  (`Tampered`) that, for the on-device vault, leads to the offer to erase
  it: a vault this version is too old to read is not a vault that is lost,
  and updating the app is what opens it.
- **This cannot strand an existing vault, and here is how that was
  checked.** (a) *The writer's history.* `git log -S` on the constant
  (`PAYLOAD_SCHEMA`) finds two commits, `e17e901` (which gave the `vault`
  crate its format) and `13577f5`. `core/vault/src/lib.rs` has nine
  committed revisions before this entry: the first (`eb2be6e`) is an empty
  stub that wrote no file at all, and in each of the eight since
  (`e17e901` to `c4fd747`) the constant is `1` and the only thing ever
  written under `schema` is that constant. No code in this repository has
  ever written another value, or omitted the member. (b) *The fixtures.*
  The golden export fixture and the two pre-release fixtures (§7) each
  decrypt to a payload whose `schema` is the JSON integer `1`; a test
  decrypts all three and says so
  (`every_file_this_code_base_has_written_says_schema_one`). (c) *Absence
  was never allowed.* This document has never let `schema` be omitted, and
  the reader refused a payload without one before this decision too (as
  malformed). It still does, now as `UnsupportedSchema(0)`.
- **What did not change.** What is written: `schema: 1`, always. The file's
  shape and `version`. Every file this code base has written opens as
  before.
- **What it means for later versions.** A version that writes `schema: 2`
  makes its vaults and its backups unreadable by this one — refused
  outright, with the "newer version" message, instead of half-understood.
  That is the point; it also means such a version cannot be rolled back to
  this one on a phone without losing access to the vault until it is
  updated again.

### 2026-12-11 — an imported entry keeps its unknown fields, up to 64 KiB of them

- **Before.** §6 and §7 said the unknown fields of an imported live entry
  are "taken, with the entry", with no bound but the 8 MiB limit on the
  whole file. The third review imported a backup of one account carrying
  as much unknown data as fits in an 8 MiB file — megabytes of it: the
  on-device vault file grew by that much, every later save rewrote all of
  it, and the next export — which writes what the vault holds, and whose
  file was now over 8 MiB — was refused. One import had made the vault
  impossible to back up.
- **Decided (owner).** Unknown fields on a `.ferrumvault` import are kept,
  capped at 64 KiB (65,536 bytes) per account. Within the cap they are
  taken with the entry as before. An entry over it is skipped and reported
  like any other skipped record — never imported with its unknown fields
  silently dropped. The cap applies to import only: the on-device open path
  does not second-guess a file sealed under the device key.
- **Now.** §6 rule 7, including the exact definition of the size that is
  capped. The definition is the owner's suggestion — the length in bytes of
  the unknown fields serialised as one compact JSON object, measured before
  merging — with one departure, made so that a different implementation
  reproduces it exactly: **every number counts as 24 bytes**. This format
  does not preserve how a number is spelled (§7: `1e2` comes back as
  `100.0`), and two correct JSON writers spell the same number at different
  lengths, so a size that counted a number's digits would depend on the
  implementation measuring it. 24 is the longest spelling this
  implementation writes for any number, so the size is an upper bound on
  what the fields add to a file, and the cap still bounds the growth it was
  decided to bound.
- **An entry over the cap takes no part in the merge.** It does not replace
  the live entry with its `id`, however new it claims to be; it does not
  restore a deleted one; it is not a duplicate of anything. The vault's
  entry of that `id`, live or deleted, is exactly as it was.
- **What else could put more than 64 KiB of unknown fields on one entry,
  and what an export does then.** In this version, nothing: an entry's
  unknown fields are never added to or edited, a third-party import brings
  none at all, and a `.ferrumvault` import is now capped. The one way left
  is the on-device file itself, written by a *later* version of the app
  (which may have its own, higher cap) and then opened by this one — which
  reads it, uses it and saves it with every byte kept. Asked to **export**
  such a vault, this version refuses (`VaultError::Malformed`, a fixed
  text, before any key is derived): the file it would write is one its own
  import would bring back with that account missing, and §10 already says a
  backup this version writes is one it can read back. The other ways out —
  the plain-text list and CXF — carry no unknown fields and are unaffected.
- **What the cap does not bound.** The total. Many entries of up to 64 KiB
  each can still fill one import's 8 MiB file, so one import can add as
  much unknown data as fits in such a file, and several imports can add
  more. The cap is per account, as decided.
- **What did not change.** The file's shape and `version`. What an export
  of a vault within the cap contains. The on-device open path.

### 2026-12-11 — an imported entry is checked before it is merged (closes a known gap)

- **Before.** Every third-party format the app imports has each record
  checked on the way in. Ferrum's own format — the one that can carry any
  value in any field — had none: the live entries of a `.ferrumvault` file
  that decrypted were merged as they came. The third review imported a
  backup holding entries with a period of 0, with 0 and 4,294,967,295
  digits, with a secret that is not Base32 and one that is empty, and with
  an `updated_at` of 2⁶³−1; all were stored, listed, and saved with the
  vault. None could ever show a code, and the last would have won every
  later merge against its `id`.
- **Now.** §6 rule 6: an imported entry must be one a code can come from,
  by the rules a link or a manual entry must pass; one that is not is
  skipped and reported, and the rest of the file is imported. A
  `created_at`/`updated_at` outside the range from 0 to the time of the
  import is brought into it, and the entry is taken.
- **Chosen while implementing it** (the owner's to revise):
  - *An entry is not skipped for a blank name*, although a link and a
    manual entry are refused for one. A vault can hold an account with a
    blank `account` — a third-party record named with nothing but spaces is
    imported as it is, and an edit stores the name it is given — so the
    rule would have made this app's own backup of such a vault come back
    one working account short. To make it a rule, those two ways in would
    have to be closed first.
  - *A future date is clamped, not refused, and not zeroed.* Refusing would
    lose accounts to a clock a few minutes fast on the phone the backup
    came from. Zeroing would make such a backup's newer copy lose rule 1 to
    the older one here.
- **The on-device open path is not changed by this.** A vault sealed under
  the device key is opened as it is.
- **What the app can show of it today.** The check works out, for each
  entry it skips, its position, its name and the rule it failed. The
  interface between the core and the two apps currently returns three
  counts for a `.ferrumvault` import and no rows, so a skipped entry is
  counted under "skipped" and that is all the person importing sees until
  that interface next changes.

### 2026-12-11 — what the third review found unwritten

Three rules that are properties of the reader or the writer and were not in
this document. None is the owner's decision; each was chosen to complete or
correct one, and is the owner's to revise.

- **Argon2id's lower bound on memory.** §5 and the entry on reader bounds
  said a slot's parameters are refused if above a ceiling or zero, and that
  there is "no floor". But Argon2id is not defined for less than 8 KiB of
  memory per lane, and a slot with `m_kib` < 8 × `p` was refused all along
  — by the Argon2id implementation, after the reader's own check had passed
  it. `m_kib` ≥ 8 × `p` is now part of that check (§5), refused like the
  others before any work is done and with the same fixed text. No file this
  writer produces is near it (65,536 against 32).
- **An export is read back before it is returned** (§5b). Until now only a
  save of the on-device vault was. An export's read-back opens the file by
  its own `passphrase` slot — so a slot that wraps some other key than the
  one the payload is under is caught — and compares the entries with the
  vault's, field by field. The save's read-back, which compared the
  *number* of entries, now compares the entries too.
- **An `id` used more than once in the on-device file** is settled when the
  file is opened (§3b), so that open and save converge on one state: live
  beats deleted, the same account saved twice is one account, two different
  accounts under one `id` are both kept (one under a new `id`), and two
  tombstones are one. It was considered whether to refuse such a file
  instead; it is the only copy of the user's accounts, and nothing in it is
  unreadable. *(Restated the same day, after the review's second pass found
  three cases in which the code and this text disagreed — see the last
  entry below. §3b is now the whole rule.)*

### 2026-12-11 — an entry's text fields are bounded

- **Before.** `issuer`, `account` and `note` had no length limit, and §6
  said so ("not checked"). The cap on unknown fields (above) does not apply
  to a field this version knows, so the same harm was one field away: the
  second pass of the third review imported one account with a 6 MB `note`
  — from a `.ferrumvault` file, and, needing no passphrase at all, from an
  Aegis file — and the on-device vault was then too large to export until
  that account was deleted.
- **Decided (owner).** `issuer` at most 255 characters, `account` at most
  255, `note` at most 4,096, at every way in. An imported entry over a
  limit is skipped and reported like any other skipped record, and never
  truncated; adding, editing, typing an entry by hand and reading a link
  refuse an over-limit field.
- **Now.** §3a ("Length limits", as it is now called) and §6 rule 6. Chosen while implementing it,
  and the owner's to revise:
  - *A character is a Unicode scalar value of the string as stored.* Not
    bytes: the limit would then be 63 emoji or 85 CJK characters, and would
    read as arbitrary to the person typing. Not after normalising: two
    implementations would have to agree on a Unicode version to count
    alike, and nothing else in an entry is normalised. Scalar values are
    what every platform can count exactly (`unicodeScalars.count`,
    `codePointCount`), and a field limited in UTF-16 code units is always
    inside.
  - *An edit is refused only for a field it changes.* A field passed back
    exactly as stored is not measured, so a vault that already holds a
    longer text is not frozen by it.
  - *A third-party record over a limit is skipped whole*, like a
    `.ferrumvault` entry — including for a note, which the app could have
    imported without. Cutting or dropping what the user wrote, silently, is
    what the decision rules out; skipping says so.
- **What is already on a device.** Nothing in this version can make an
  over-limit field, and every released file is unaffected (there is none).
  A pre-release vault, or one from a later version with higher limits, may
  hold one: it opens, shows its codes and saves, with every character
  kept. It is **not exported** while it holds one — for the reason the
  over-cap entry above is not: this version's import would skip that
  account, and a backup that comes back short must not be handed over as a
  backup. Unlike the over-cap case, the user can put it right here: the
  account is in the list with all its fields, and shortening the field is
  an ordinary edit. What the app must do for that — say *which* account —
  the core's fixed error text cannot; the apps find it by measuring the
  listed entries by §3a's rule, until the interface can name it.
- **What this bounds, and what it does not.** §6 ("What bounds what"). In
  one sentence: an entry's texts and unknown fields are now bounded, an
  import is bounded, and the vault is not — the number of imports, and so
  of accounts and bytes, has no limit, and a vault that has outgrown a
  backup file is not exported until it is smaller.
- *(Closed the same day — see "an entry's secret is bounded" below.)*
  **Known gap: `secret` has no length limit.** It must be Base32 and must
  decode, and that is all. A secret of megabytes is a valid entry, from
  any source, and does to a vault what the 6 MB note did. No real secret
  is longer than a few hundred characters (the longest HMAC key that is
  not simply hashed down is 128 bytes — 205 characters of Base32), so a
  limit would cost nothing; but which limit is a decision about the
  format, and it has not been made. Recorded, not decided.
- **What did not change.** The file's shape, `version` and `schema`. The
  golden fixtures, whose texts are all short, read and write as before.

### 2026-12-11 — what the second pass of the third review found

Four places where the code and this document disagreed, or where the text
was not exact. None is the owner's decision; each is the owner's to revise.

- **An HOTP entry without a `counter` is imported.** §3a lets `counter` be
  omitted and the app reads an HOTP entry without one as at counter 0; the
  import check written earlier the same day skipped such an entry. It was
  the one state the app could hold that its own backup did not return.
  §6 rule 6 now reads a missing `counter` as 0, as it read a missing
  `period` as 30, and the rule is held to its purpose by a test over every
  combination of edge values: *an entry is taken exactly when the app can
  show a code for it*. `add_entry` is held to the same check, so what can
  be added is what comes back.
- **A repeated `id` in the on-device file (§3b), restated.** Three things
  the earlier wording and code got wrong: an entry was compared only with
  the *first* entry under its `id` (of three with secrets s1, s2, s2, both
  s2 entries were kept); two entries with the same secret and different
  `digits` were called one account, and one was dropped — though they show
  different codes; and an entry given the new `id` `id ⊕ 1` was then
  confused with a later entry that really had that `id`, and removed that
  entry's tombstone if it had been deleted. §3b now says: same account
  only if nothing a code depends on differs; compared with every earlier
  entry under the `id`; and a new `id` is never one that anything in the
  file has, live or deleted, before or after.
- **§6 rule 7, said exactly.** What is measured is the entry as read — a
  repeated name counts once, with its last value — not the bytes in the
  file; and a number costs 24 bytes of the cap however it is written, so
  about 2,600 of them fill it. Both are in rule 7 now.
- **§3: a `schema` of 2⁶⁴ or more** is reported as 0, not as the capped
  100,000; the text said otherwise.

And one consequence of the owner's decision on unknown fields, stated here
because it was only implied: **a backup made by a later version, restored
by this one, loses the whole of any account whose unknown fields are over
64 KiB — not those fields alone.** Skip, never strip, is the decision: an
account restored without data a later version stored on it would look
complete and not be. The account is counted as skipped, and the backup
still opens in full in the version that wrote it.

### 2026-12-11 — an entry's secret is bounded

- **Before.** The entry above bounded an entry's three texts and recorded
  that its `secret` had no limit: it had to be Base32 and decode, and a
  secret of megabytes was a valid entry from any source.
- **Decided (owner).** The secret is bounded too — at most 1,024 Base32
  characters (640 bytes decoded) — enforced exactly like the three text
  limits: an imported entry over it is skipped and reported, never
  truncated, and filtered before the merge; adding, typing an entry and
  reading a link refuse it; every importer skips it.
- **Now.** §3a ("Length limits") states the four limits as one rule, and
  §6 rule 6 applies it. Chosen while implementing it, and the owner's to
  revise:
  - *What is measured is the secret's text as stored* — its characters,
    counted as for the other three fields — and not its decoded length
    alone. The two agree for every secret this app stores (all in the
    canonical spelling: 640 bytes are exactly 1,024 characters). They
    differ only for an entry of an imported `.ferrumvault` file whose
    secret is spelled with whitespace, lower case or padding, which is
    stored as the file has it: there the text is what is counted, because
    a limit on decoded bytes would leave the text itself — which may hold
    any amount of whitespace — unbounded, and bounding what an entry adds
    to a vault is what the limit is for.
  - *Where the secret is in hand as bytes* (a link, a typed entry, a
    migration code — all stored canonically afterwards), "at most 640
    bytes" is applied, which is the same test.
  - *An edit never changes a secret*, so there is nothing for an edit to
    refuse.
- **Nothing real is refused.** Counted, not estimated (two tests do the
  counting): the longest secret in any of this repository's sample files
  is **64 bytes (103 characters)** — in the importers' samples; the three
  vault fixtures hold secrets of at most 20 bytes (32 characters). The RFC
  4226 and RFC 6238 test vectors use keys of 20, 32 and 64 bytes. The
  longest secret any test puts through an import, other than the tests of
  this limit, is 80 bytes (128 characters), written to be long. So the
  limit is ten times the longest sample and eight times the longest test.
  HMAC hashes a key longer
  than its block down to the hash's length, so a key of more than 128
  bytes (SHA-512's block; 205 characters) is no stronger than a shorter
  one, and no issuer hands one out; the limit is five times that.
- **What is already on a device.** As for the text limits: a vault that
  holds a longer secret opens, shows that account's codes and saves; it
  is not exported while it holds it (§6). Since a secret cannot be edited,
  the way out is to remove that account — after moving it by its QR code or
  the plain-text export, which carry the secret as it is.
- **What this bounds.** One imported entry is now at most 99,615 bytes
  (§6, "What bounds what"). The vault as a whole is still not bounded: the
  number of imports is not.
- **What did not change.** The file's shape, `version` and `schema`; every
  fixture.

