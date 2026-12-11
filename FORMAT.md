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

**Recorded decisions since the freeze.** Five, all dated 2026-12-11.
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
to Unicode NFC before the key is derived from it. §10 holds the full record
of all five; the format is still frozen, and nothing has been released
under it yet.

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
releases without forcing a bump of the whole file format. This version writes
and reads `schema: 1` only. (Unlike the outer file's `version`, an unknown
payload `schema` is not currently rejected by this version's reader — there's
only one schema that has ever existed. A later version introducing `schema:
2` must decide, at that point, whether to also bump the outer `version` or to
handle multiple payload schemas under one file version; this is explicitly
left open rather than guessed at now.)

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
| `issuer` | string, optional | `Option<String>` | Shown in the list; editable. Omitted (not `null`) when absent. |
| `account` | string | `String` | Shown in the list; editable. Required. |
| `secret` | string | `String` | The shared secret, as Base32 text (RFC 4648), the same text `otpauth://` URIs use in their `secret` parameter. **Never editable after creation. Never logged, under any build configuration (I2).** Required. |
| `algorithm` | string: `"SHA1"`, `"SHA256"`, or `"SHA512"` | `Algorithm` | Defaults to `"SHA1"` when the key is absent. |
| `digits` | integer, 6–8 | `u32` | Defaults to `6` when absent. |
| `period` | integer (seconds) | `Option<u64>` | TOTP only; omitted/ignored for HOTP entries. Not defaulted by this crate on read — a caller generating codes should treat an absent `period` on a `totp` entry as `30`, matching the `otpauth://` convention (`uri::DEFAULT_PERIOD_SECS`), but this crate stores exactly what it's given. |
| `counter` | integer | `Option<u64>` | HOTP only; omitted/ignored for TOTP entries. Persisted so it survives an app kill — this crate stores whatever value the caller supplies and never increments it itself; incrementing and persisting the next value is the caller's job (mirroring `otp::next_hotp`'s explicit-counter design one layer up). |
| `note` | string, optional | `Option<String>` | Free text. Organization only. |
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
| Key derivation (passphrase slots only) | Argon2id, RFC 9106's memory-constrained profile: 64 MiB (`m_kib = 65536`), 3 passes (`t = 3`), 4 lanes (`p = 4`), 32-byte output, over the passphrase's NFC form (§4a). These are the only parameters this version's *writer* ever uses. A *reader* uses the `m_kib`/`t`/`p` recorded in the slot being unwrapped — so a future release can raise these parameters without invalidating files sealed under today's values — **up to a ceiling of 256 MiB (`m_kib` ≤ 262144), 10 passes (`t` ≤ 10) and 16 lanes (`p` ≤ 16)**. A slot with any of the three above its ceiling, or zero, is refused (`VaultError::Kdf`, not `WrongPassphrase`) before any memory is allocated or any pass is run: these parameters are read from the file before anything in it has been authenticated (the key they derive is what authenticates the rest), so they cannot be allowed to ask for unbounded work. Decided 2026-12-11; see §10. |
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
unknown fields; its top-level fields, its slots, its payload-level fields
and its tombstones are not brought into the vault.

## 7. Versioning and forward compatibility

- **An unknown top-level `version` is rejected outright.** This version's
  reader (`vault::open_vault`/`vault::open_vault_with_passphrase`) returns
  `VaultError::UnsupportedVersion` for any `version` other than `1`, rather
  than attempting to guess at a different layout. A version bump is reserved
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
  | field on a live entry (§3a) | written back | yes (payload) | written, with the entry | taken, with the entry |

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
  reads back what it sealed and refuses to write unless the carried fields
  are exactly what it meant to write.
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
     `t` at most **10**; `p` is at most **16**; none of the three is zero.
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
  There is still no *floor*: a slot recording weaker parameters than §5's
  is opened, as before — weak parameters are a weakness of the file's
  writer, not a way to exhaust its reader.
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
