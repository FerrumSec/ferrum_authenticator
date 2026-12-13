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
| `created_at`, `updated_at` | Unix seconds | `updated_at` decides nothing between a vault and an imported file (since 2026-12-12); it only says which of several entries one *file* holds under one `id` **with one secret** is considered |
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
  beats its own tombstone; two tombstones are one. (An **import** has its own reading of a
  repeated `id` — merge rules, below — and draws the line at the *secret*, not at "the same
  codes": two entries under one `id` with one secret and other digits are two accounts to the
  device reader and one entry held twice to an import. `FORMAT.md` §3b sets the two side by
  side; neither is to be changed to match the other without the owner.)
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

An import adds and restores; it **never deletes or hides** a live entry (owner, 2026-12-11).
Where the file holds something the vault already has and the two differ, **it asks which to
keep** (owner, 2026-12-12: of an account under another `id`, and — a second decision the same
day — of an entry under the same `id`; `FORMAT.md` §10 has both entries). *Chosen while
implementing those decisions, and **accepted by the owner on 2026-12-13*** ("Accept as
recorded" — read as covering the one principle and all 22 numbered choices of the two 2026-12-12
entries but the one the twin-`id` decision replaces, though the question spoke of "about a dozen"
and named three; `FORMAT.md` §10 states that reading so the owner can narrow it): an import **changes
an entry of the vault only through an answer** — `updated_at` decides nothing between the vault
and a file, nothing is ever replaced whole, and a copy that offers nothing brings nothing (no
star, place, dates or unknown fields); it asks only when the file offers something the vault
has not got, "Use the file's" changes exactly what was shown as different and nothing else, and
everything about how an entry found by its `id` is handled. These are no longer open
questions: don't reopen one without the owner. It is two pure
functions: `vault::prepare_import(existing, incoming)` decides and changes nothing;
`PreparedImport::apply(existing, choices, now)` carries it out. There is no one-call merge any
more — don't add one that picks an answer.

One comparison decides everything in rule 2 — `vault::offered_by_the_file(in_the_vault,
in_the_file)`, the settings the file's entry has that the vault's lacks. **Nothing to choose**
(the list is empty) between two entries that are a pair — the same entry, or the same account —
exactly when the file's entry has **no issuer and no account name of its own** (absent or empty,
or exactly the vault's — always so between two entries of one account); the vault entry's type,
algorithm and digits; for TOTP the same period (absent = 30); for HOTP a counter that is **not
higher** (absent = 0); and **no note** (absent or empty) or exactly the vault's note. It is
one-way on purpose. Don't write a second comparison beside it, in the core or
in a shell: skipping, asking, what a question shows and what an answer changes must stay the same
list.

**A file that holds an `id` more than once loses no secret by it** (owner, 2026-12-13, whose
words call entries with different secrets different accounts; no file this app writes, and no
importer, produces one — only a `.ferrumvault` file made by something else). What tells entries
under one `id` apart is the `secret`, as stored:

- **Same secret → one entry, held twice.** The newest `updated_at` is the one *considered* (the
  earliest in the file if equal — and dates are compared as rule 6 leaves them, so two copies
  both dated in the future tie); the others are skipped and counted as skipped. Nothing else is
  compared — an older copy with other names or digits is still just skipped: by rule 2's own
  definition (secret + issuer + account) that can be another *account* passed over with only a
  count. Say "no secret is lost", not "no account".
- **Another secret → another entry.** Every one is considered; none is dropped. One of them has
  the `id`: where the `id` is live in the vault, the one with the vault entry's secret (rule 1);
  otherwise the one with the secret of the **first entry of the file, in the file's order, with
  that `id`** — also the one a tombstone's `id` is restored to (rule 3). The others go by rule 2
  like any other entry and come in, if they do, **under a new `id`** — never under the shared
  one, whatever is answered and whether or not the entry that has it comes in.
- *Decided:* both come in, the second under a new `id`; same secret, the newer stands. *Chosen
  while implementing it, the owner's to revise* (`FORMAT.md` §10, fourteen parts): "first in the
  file" has the `id`; an entry without its `id` never comes in under it; only the secret is
  compared; of equal dates the earliest in the file stands; with three or more secrets under one
  `id`, every entry but the one that has it gets a new `id`.
- **New `id`s are counted on, not random.** *Whether* an entry gets a new `id` never depends on
  an answer; *which* one it gets can (*Keep both* on an entry found by its `id` takes one and
  moves every later one on). Two phones importing one file with different answers can give one
  account two `id`s, or one `id` to two accounts. Nothing today goes by an `id` across devices —
  **anything that will (sync) must not assume an import gives the same `id` everywhere.**
- Until 2026-12-13 only the newest entry under an `id` was considered at all, and a second
  account under it was "skipped" with no row and no question. **Don't bring that back**, and
  keep it linear: `merge_state::Copies` answers "which copy is considered" and "which entry has
  the `id`" by one lookup each — a 5,000-entry file can give every entry one `id`.

Then, for each entry considered, in the file's order:

1. Its `id` is a live entry here. **Don't bring back "the newer wins".**
   - **Same secret → the same entry.** Skipped if the file's copy offers nothing (whatever the
     dates; its star, place, dates and unknown fields are never taken); skipped if the vault has
     its version elsewhere (an entry rule 2 would measure it against, with nothing to choose);
     otherwise a **conflict** with the vault's entry of that `id`. *Use the file's* edits it —
     the names can be among what is shown; *Keep both* adds the file's copy **under a new `id`**.
   - **Another secret → another entry.** It goes by rule 2, and if it comes in, under a new
     `id`. It never replaces, edits or is asked about against the entry that has that `id`: no
     import takes a secret out of the vault.
   - An entry whose `id` is live never comes in under it (nor one whose `id` is another
     entry's in the file — above). A new `id` is one nothing uses (no
     live entry, tombstone, or entry of the file that was handed to the merge, however many of
     them share an `id` — entries left
     out by rules 6 and 7 and the file's tombstones are not); `merge_state::NewIds` counts on from one
     place so that the cost stays linear — don't search afresh from each entry's own `id`.
2. Not that entry, but the vault **already had** the same account — same `secret` + `issuer` +
   `account`. Measured against: entries live in the vault *before this import*, except any that
   is itself in the file — the same `id` **and** secret (so the entries of one file are never
   duplicates of each other, and a "Keep both" pair restores onto the phone it came from without
   a question about the second). A tombstone is never measured against. Then, in this order:
   - **nothing to choose** against one of them → skipped, nothing asked;
   - otherwise the **candidates** are those of them the file does not itself hold — against
     which *no* entry of the file has nothing to choose. A vault entry whose version is in the
     file is the file's own; the file's other entries of that account are its other accounts
     of that name. No candidate → added;
   - otherwise a **conflict** with the *first candidate in the vault's order*, showing exactly
     what the file's entry offers, and nothing is imported until the user chooses: *Keep the
     vault's* (skipped) · *Use the file's* (updated) · *Keep both* (the file's entry added
     whole). No choice makes a tombstone or removes an `id`.
   - ***Use the file's* is an edit, not a replacement**: the vault's entry takes exactly the
     settings the question showed (`ImportConflict::differs`) and `updated_at` = time of
     import. It keeps its `id`, favorite, sort, `created_at`, unknown fields, its note where the
     file has none, and its counter where the file's is not ahead (never lowered); a setting
     that was not shown is not even respelled. Chosen for a second entry of the file against
     the same vault entry, it adds that one instead (like *Keep both*).
   - Not compared at all: favorite, sort, dates, unknown fields. This is **not**
     `Entry::shows_the_same_codes_as` (§3b), where absent ≠ default.
3. Deleted entries: an incoming entry whose `id` has a tombstone here is **restored**, whatever the
   timestamps say, when it comes in under its own `id` — no candidate, or *Keep both*; with
   nothing to choose against an entry the vault has, it stays deleted; in conflict it is asked
   about. Its `updated_at` becomes the
   time of the import if that is later. A tombstone in the imported file does nothing — it is not
   applied, not kept and not counted. **Removals are not carried either:** a note or an issuer
   removed on the other phone is nothing its backup offers — not asked about, not taken; this
   phone keeps its old text (owner, 2026-12-13: "Keep as built").
4. Entries imported from a third-party app (not a `.ferrumvault` file) always get a new `id` —
   they're new to this merge graph, so rule 1 never applies to them.
5. Report counts of added / updated / skipped back to the caller — every import flow (FR-IM-1
   through FR-IM-5) needs this for its result screen. A restored entry, and one kept beside the
   vault's, counts as added; **updated counts only "Use the file's"**; skipped includes an
   older copy of an entry the file holds twice (same `id`, same secret — never another secret).
   Before the questions are
   answered there is only a *forecast* for the entries not asked about — added and skipped, no
   "updated" — never show it as a result.

Through the `ffi` crate: every `import_*` returns `Imported { report }` or `NeedsChoices {
import_id, conflicts, rest }` having changed nothing; `resolve_import(import_id, choices)` /
`cancel_import(import_id)` end it. The import that waits holds the file's seeds inside the
handle's state, where `lock()` wipes it; any call that changes the vault (before it checks its
arguments, so a refused one too), and the start of another import, ends it — and `resolve_import`
uses it up even if it panics. **Every ending lets go of the import however its wipe is left** (a
guard, as in `lock`; since 2026-12-13): a wipe broken off by a panic used to leave the import
waiting, half wiped, to be answered — and saved with an empty secret. Wipe in place first, let go
second, and never make the letting go depend on the wipe returning. An `import_*` call that asks
leaves the import waiting as its last step. A conflict record holds no
seed, but its names (the *file's* entry's) and its note are the user's data: shown, never logged.
An `import_id` means nothing in another run of the app (each run starts counting at a random
point); a shell never keeps one. Entries left out by rules 6 and 7 below come back as rows (position, name,
reason), not in the three counts.

**No call changes the vault in memory where it is** (`ffi`, since 2026-12-13). The file is the
only copy, and a call can end by a panic that the shell survives (owner: it says one fixed
sentence and stays open, unlocked) — so memory must never hold more than the file. Every change —
`add_entry`, `update_entry`, `set_favorite`, `reorder`, `delete_entry`, `generate_hotp_code`, an
import — is made to a *copy* of the vault (`change_and_save`), which is sealed, read back and
renamed over the file, and only then takes the vault's place (`committed::Committed::save`, the
one place memory is replaced; the contents are private to that module). Broken off anywhere
before the rename, memory and file are exactly as they were. Don't add an in-place change with an
undo; don't put anything that can fail between the rename and the swap; and remember the cost —
one more copy of every seed for the length of a save, in wiping types, under the mutex.

Three more things about an import, as of 2026-12-13 — the first a change in the `ffi` crate
(not a format rule, and not an owner's decision), the other two the owner's answers:

- **An import that leaves the vault exactly as it was writes nothing** (`apply_and_save`): the
  merged vault is compared with the vault — contents, not the three counts — and the file is
  replaced only if they differ. It is still reported, and a waiting import is still ended and
  wiped. Don't "simplify" this to a test of the counts, and don't count on an import to flush
  what opening changed in memory (expired tombstones, a settled `id`): that waits for the next
  real change.
- **The backup reminder is the apps' to close, not the core's** (owner: "Apps remember the
  import"). An account an import adds from a `.ferrumvault` file keeps the file's dates, so
  `has_changed_since` does not see it; each app records "an import changed the vault at T"
  beside "last export at T". Don't change `has_changed_since`, and don't re-date imported
  entries to make the reminder speak.
- **Every question starts on "This phone"** on both apps' screens — the owner's decision now
  ("Keep 'This phone'"), not part of the format.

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

An entry that fails 6 or 7 takes no part in the merge: it replaces nothing, restores nothing, is
never asked about, is not "an entry of the file" for rule 2 in any sense, and is reported as a row (position,
sanitised name, fixed reason) — not under "skipped". The writer
keeps its side: a vault with an entry over the cap or with a text over its limit — only a later
version, or a vault from before the limits, can hold one — is not exported, since this version's
import would bring the backup back one account short. `entries_blocking_export`
(`vault::VaultContents` and `VaultHandle`) names each such entry and every reason, from the same
test the refusal uses. (A long text is shortened by an edit; then the vault exports. An over-limit
secret cannot be edited — that account has to be removed.) Still unbounded: the vault's total size
across imports.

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
excluded from CXF exports and must be counted in the export report, not silently dropped. A CXF
export names **`authenticator.ferrumsec.com`** as its exporter (`exporterRpId`; owner's decision
of 2026-12-13 — until then `ferrum-authenticator.app`). The importer never reads that field, so
older exports still import; a fixture (`cxf_ferrum_export_old_exporter_rp_id.json`) pins it.

## Supported import sources (v1)

`.ferrumvault` (own format), Google Authenticator's migration QR batches, plain `otpauth://` lists
(one URI per line, bad lines listed separately from good ones), CXF 1.0 JSON, and plaintext exports
from Aegis, 2FAS, Ente Auth, and Proton Authenticator. Every format needs fixture files in the test
suite — see [[otp-rfc-conformance]] for the testing approach shared across parsers.
