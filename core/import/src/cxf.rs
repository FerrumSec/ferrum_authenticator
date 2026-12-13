//! FIDO Alliance Credential Exchange Format (CXF) 1.0 JSON import (FR-IM-4).
//!
//! CXF is a general-purpose credential export format (passwords, passkeys,
//! payment cards, TOTP, and more) organized as `accounts[].items[].
//! credentials[]`, where each credential is a JSON object discriminated by
//! its own `"type"` field. This module only looks at `"totp"` credentials —
//! **CXF 1.0 has no HOTP credential type at all** (confirmed against the
//! format's own `CredentialType` constants: `totp` exists, `hotp` does
//! not). Any credential whose `"type"` isn't `"totp"` is counted as
//! skipped, with a reason, rather than silently dropped — this explicitly
//! includes a hypothetical/non-conformant `"type": "hotp"` credential, so a
//! producer that doesn't follow the spec strictly still gets an honest
//! "this wasn't imported" instead of nothing.
//!
//! Field mapping follows `FORMAT.md` §8 / the `vault-format` skill's
//! "Mapping to other formats" table: `secret` (Base32), `algorithm`
//! (lower-case `sha1`/`sha256`/`sha512`), `digits`, `period`, `issuer`,
//! and `username` (-> `account`).
//!
//! **Any other key on a `totp` credential object is ignored, not kept.**
//! The produced [`vault::Entry::ext`] is always empty. `ext` is flattened
//! into the same JSON object as the entry's own fields, so a third-party
//! key copied into it that happened to be named like one of them (`id`,
//! `account`, `note`, `deleted_at`, ... — or like a field a *later* Ferrum
//! version adds) would be written next to, or in place of, the real field
//! and leave the vault unopenable or silently altered. I9's "unknown
//! fields survive a round trip" rule is about Ferrum's own vault format; it
//! was never a reason to carry another app's fields into it, and FR-IM-4
//! asks for no such thing.

use serde::Deserialize;
use serde_json::Value as JsonValue;
use uuid::Uuid;

use crate::{ImportLimit, ImportWarning, Reason};

/// Everything that can go wrong turning a CXF export file into accounts.
/// Every variant is a clean rejection of the *whole file* — malformed
/// individual credentials are reported per-credential in
/// [`CxfBatch::skipped`] instead, exactly like `plain_list`'s bad lines.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CxfError {
    #[error("not valid CXF JSON: {0}")]
    Malformed(String),
}

/// A file over one of the limits every import is held to is refused whole,
/// with that limit's fixed message.
impl From<ImportLimit> for CxfError {
    fn from(limit: ImportLimit) -> Self {
        CxfError::Malformed(limit.to_string())
    }
}

/// The result of importing one CXF export file: every `totp` credential
/// that converted cleanly, plus every credential this version couldn't use
/// (wrong type — including HOTP — unsupported algorithm, out-of-range
/// digits/period, or a missing required field), each with a reason.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CxfBatch {
    pub entries: Vec<vault::Entry>,
    /// Total credentials seen across every item in every account,
    /// regardless of type — `entries.len() + skipped.len() == total`.
    pub total: usize,
    pub skipped: Vec<ImportWarning>,
}

#[derive(Debug, Deserialize)]
struct CxfHeader {
    #[serde(default)]
    accounts: Vec<CxfAccount>,
}

#[derive(Debug, Deserialize)]
struct CxfAccount {
    #[serde(default)]
    items: Vec<CxfItem>,
}

#[derive(Debug, Deserialize)]
struct CxfItem {
    #[serde(default)]
    title: String,
    /// Each credential as the JSON it was — a TOTP one holds its seed — in
    /// a tree that is wiped when the parsed file is dropped.
    #[serde(default)]
    credentials: Vec<vault::SecretJson>,
}

fn build_totp_entry(cred: &JsonValue, item_title: &str, unix_time: i64) -> Result<vault::Entry, Reason> {
    build_totp_entry_of_any_length(cred, item_title, unix_time).and_then(crate::within_text_limits)
}

fn build_totp_entry_of_any_length(cred: &JsonValue, item_title: &str, unix_time: i64) -> Result<vault::Entry, Reason> {
    let obj = cred.as_object().ok_or("credential is not a JSON object")?;

    let secret_text = obj
        .get("secret")
        .and_then(JsonValue::as_str)
        .ok_or("missing \"secret\" field")?;
    let secret_bytes = uri::decode_base32_secret(secret_text).map_err(|e| Reason::from_uri("invalid secret", &e))?;
    let secret = uri::encode_base32_secret(secret_bytes.expose());

    let algorithm = match obj.get("algorithm").and_then(JsonValue::as_str) {
        None => uri::DEFAULT_ALGORITHM,
        Some("sha1") => uri::OtpAlgorithm::Sha1,
        Some("sha256") => uri::OtpAlgorithm::Sha256,
        Some("sha512") => uri::OtpAlgorithm::Sha512,
        Some(other) => return Err(Reason::unsupported_algorithm(other)),
    };

    let digits: u32 = match obj.get("digits") {
        None => uri::DEFAULT_DIGITS,
        Some(v) => {
            let n = v.as_u64().ok_or("invalid \"digits\" value")?;
            let n: u32 = n.try_into().map_err(|_| "\"digits\" value out of range")?;
            if !(otp::MIN_DIGITS..=otp::MAX_DIGITS).contains(&n) {
                return Err(Reason::out_of_range("digits", otp::MIN_DIGITS.into(), otp::MAX_DIGITS.into(), "", n.into()));
            }
            n
        }
    };

    let period: u64 = match obj.get("period") {
        None => uri::DEFAULT_PERIOD_SECS,
        Some(v) => {
            let n = v.as_u64().ok_or("invalid \"period\" value")?;
            if !(otp::MIN_PERIOD_SECS..=otp::MAX_PERIOD_SECS).contains(&n) {
                return Err(Reason::out_of_range("period", otp::MIN_PERIOD_SECS, otp::MAX_PERIOD_SECS, " seconds", n));
            }
            n
        }
    };

    let issuer = obj
        .get("issuer")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());

    let account = obj
        .get("username")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| if item_title.is_empty() { None } else { Some(item_title.to_string()) })
        .unwrap_or_else(|| "imported".to_string());

    // Only the fields read above are used; every other key on the
    // credential object is deliberately ignored (see the module docs for
    // why nothing from a third-party record goes into `Entry::ext`).
    Ok(vault::Entry {
        id: Uuid::new_v4(),
        entry_type: vault::EntryType::Totp,
        issuer,
        account,
        secret,
        algorithm: match algorithm {
            uri::OtpAlgorithm::Sha1 => vault::Algorithm::Sha1,
            uri::OtpAlgorithm::Sha256 => vault::Algorithm::Sha256,
            uri::OtpAlgorithm::Sha512 => vault::Algorithm::Sha512,
        },
        digits,
        period: Some(period),
        counter: None,
        note: None,
        favorite: false,
        sort: 0,
        created_at: unix_time,
        updated_at: unix_time,
        ext: Default::default(),
    })
}

/// Parses `text` as a CXF 1.0 export file. Never panics: every credential
/// is handled defensively (a malformed one is skipped with a reason, never
/// a crash), and the only whole-file rejections are invalid top-level JSON
/// and a file over the import limits ([`ImportLimit`]: its size is checked
/// before it is parsed, its counts as its credentials are read).
pub fn parse_cxf(text: &str, unix_time: i64) -> Result<CxfBatch, CxfError> {
    ImportLimit::check_size(text.len())?;

    // Not the parser's message, which for a value of the wrong type quotes
    // the value: see `vault::json_fault`.
    let header: CxfHeader = serde_json::from_str(text).map_err(|e| CxfError::Malformed(vault::json_fault(&e)))?;

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut total = 0usize;

    for (account_idx, account) in header.accounts.iter().enumerate() {
        for (item_idx, item) in account.items.iter().enumerate() {
            for (cred_idx, cred) in item.credentials.iter().enumerate() {
                let cred = cred.expose();
                total += 1;
                // Its position, counted from 1 at each level, and the item's
                // title as the file gives it — see `ImportWarning::context`.
                // Only that field, and only here.
                let context = format!(
                    "account {}, item {}{}, credential {}",
                    account_idx + 1,
                    item_idx + 1,
                    crate::named(&item.title),
                    cred_idx + 1
                );

                let cred_type = cred.get("type").and_then(JsonValue::as_str);
                let outcome = match cred_type {
                    Some("totp") => build_totp_entry(cred, &item.title, unix_time),
                    Some("hotp") => Err(Reason::from(
                        "CXF 1.0 has no HOTP credential type; this entry was skipped, not imported",
                    )),
                    Some(other) => Err(Reason::unsupported_type(other)),
                    None => Err(Reason::from("credential has no \"type\" field")),
                };
                match outcome {
                    Ok(entry) => {
                        ImportLimit::room_for_account(entries.len())?;
                        entries.push(entry);
                    }
                    Err(reason) => {
                        ImportLimit::room_for_unusable(skipped.len())?;
                        skipped.push(ImportWarning { context, reason: reason.into_text() });
                    }
                }
            }
        }
    }

    Ok(CxfBatch { entries, total, skipped })
}

/// The result of [`write_cxf`]: the export's JSON text, how many entries
/// made it in, and how many were excluded for being HOTP (CXF 1.0 has no
/// HOTP credential type — `FORMAT.md` §8 requires this count be reported,
/// not silently dropped, the export-side mirror of this module's own
/// import-side skip-and-count rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CxfExport {
    /// The file's text: every exported account's seed, unencrypted. Held
    /// as a secret until the caller takes it out to hand it on.
    pub json: vault::SecretString,
    pub exported: usize,
    pub skipped_hotp: usize,
}

/// What a CXF export this app writes gives as its header's `exporterRpId`
/// — in CXF 1.0, the relying-party identifier of the exporting provider: a
/// domain that provider answers for. The owner's decision of 2026-12-13.
///
/// Until then the export said `ferrum-authenticator.app`, a domain nobody
/// had been asked about. Nothing reads the field here: [`parse_cxf`] takes
/// a file whatever it names as its exporter, or if it names none — so an
/// export made by an earlier build imports as it always did (a fixture
/// holds one).
const EXPORTER_RP_ID: &str = "authenticator.ferrumsec.com";

/// Builds a plaintext (unencrypted) CXF 1.0 JSON export of `entries`
/// (FR-EX-3) — a vault's live entries; a deleted account has no entry to
/// pass here, only a `vault::Tombstone`. HOTP entries are excluded (counted
/// in [`CxfExport::skipped_hotp`]) since CXF 1.0 has no credential type for
/// them.
///
/// **This file is not passphrase-protected** — every secret in `entries`
/// is readable by anyone who opens it. Unlike `vault::seal_vault_for_export`
/// (S5's `.ferrumvault` export), this function does not ask for or check
/// anything; requiring re-authentication before calling this and warning
/// the user the resulting file is unprotected are the *shell's*
/// responsibility (FR-EX-3), exactly as `export_to_passphrase` already
/// leaves re-auth to the shell for the encrypted case.
pub fn write_cxf(entries: &[vault::Entry], exporter_display_name: &str, timestamp: u64) -> CxfExport {
    let mut items = Vec::new();
    let mut exported = 0usize;
    let mut skipped_hotp = 0usize;

    for entry in entries {
        if entry.entry_type == vault::EntryType::Hotp {
            skipped_hotp += 1;
            continue;
        }

        let algorithm = match entry.algorithm {
            vault::Algorithm::Sha1 => "sha1",
            vault::Algorithm::Sha256 => "sha256",
            vault::Algorithm::Sha512 => "sha512",
        };
        let mut credential = serde_json::json!({
            "type": "totp",
            "secret": entry.secret.expose(),
            "period": entry.period.unwrap_or(uri::DEFAULT_PERIOD_SECS),
            "digits": entry.digits,
            "algorithm": algorithm,
            "username": entry.account,
        });
        if let Some(issuer) = &entry.issuer {
            credential["issuer"] = serde_json::json!(issuer);
        }

        let title = match &entry.issuer {
            Some(issuer) if !issuer.is_empty() => format!("{issuer}: {}", entry.account),
            _ => entry.account.clone(),
        };

        items.push(serde_json::json!({
            "id": entry.id.to_string(),
            "title": title,
            "credentials": [credential],
        }));
        exported += 1;
    }

    let header = serde_json::json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": EXPORTER_RP_ID,
        "exporterDisplayName": exporter_display_name,
        "timestamp": timestamp,
        "accounts": [{
            "id": Uuid::new_v4().to_string(),
            "username": "",
            "email": "",
            "collections": [],
            "items": items,
        }],
    });

    // The tree holds a copy of every seed: wiped when this returns.
    let header = vault::SecretJson::new(header);

    // The text is written into one buffer of exactly its length (see
    // `vault::serialize_secret`) and handed over as it is — the bytes
    // become the string without being copied. Serializing a JSON tree
    // cannot fail, and JSON is UTF-8; were either ever not so, the result
    // is an empty file rather than a panic, and the bytes are wiped.
    let json = match vault::serialize_secret(header.expose()).map(|bytes| String::from_utf8(bytes.release())) {
        Ok(Ok(text)) => vault::SecretString::new(text),
        Ok(Err(not_utf8)) => {
            drop(vault::SecretBytes::new(not_utf8.into_bytes()));
            vault::SecretString::default()
        }
        Err(_) => vault::SecretString::default(),
    };

    CxfExport { json, exported, skipped_hotp }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_text() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cxf_sample.json");
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn fixture_imports_totp_skips_hotp_and_ignores_unknown_field() {
        let batch = parse_cxf(&fixture_text(), 1_700_000_000).unwrap();

        assert_eq!(batch.total, 3, "one totp, one hotp-shaped, one totp-with-unknown-field");
        assert_eq!(batch.entries.len(), 2, "the HOTP-shaped credential must be skipped, not imported");
        assert_eq!(batch.skipped.len(), 1);
        assert!(
            batch.skipped[0].reason.to_lowercase().contains("hotp"),
            "the skip reason must say why: {}",
            batch.skipped[0].reason
        );

        let alice = batch
            .entries
            .iter()
            .find(|e| e.account == "alice@example.com")
            .expect("alice's totp credential must import");
        assert_eq!(alice.entry_type, vault::EntryType::Totp);
        assert_eq!(alice.issuer, Some("Example".to_string()));
        assert_eq!(alice.algorithm, vault::Algorithm::Sha1);
        assert_eq!(alice.digits, 6);
        assert_eq!(alice.period, Some(30));

        let bob = batch
            .entries
            .iter()
            .find(|e| e.account == "bob@example.com")
            .expect("bob's totp credential (with an unknown field) must still import");
        assert_eq!(bob.algorithm, vault::Algorithm::Sha256);
        assert_eq!(bob.digits, 8);
        assert!(
            bob.ext.is_empty(),
            "an unrecognized field on the credential object (the fixture's `futureVendorField`) must \
             not be carried into the entry"
        );
        assert!(alice.ext.is_empty());

        // Every produced entry gets a fresh id (merge rule 4).
        let mut ids: Vec<_> = batch.entries.iter().map(|e| e.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), batch.entries.len());
    }

    #[test]
    fn rejects_malformed_json_without_panicking() {
        for sample in ["", "not json", "{", "[]", "null", "{\"accounts\": \"not an array\"}"] {
            let result = parse_cxf(sample, 0);
            // Either a clean error, or (for inputs that happen to satisfy
            // the minimal shape, e.g. `{}`) zero entries — never a panic.
            if let Ok(batch) = result {
                assert!(batch.entries.is_empty());
            }
        }
    }

    #[test]
    fn credential_missing_secret_is_skipped_not_a_panic() {
        let text = serde_json::json!({
            "accounts": [{
                "items": [{
                    "title": "No secret",
                    "credentials": [{ "type": "totp" }]
                }]
            }]
        })
        .to_string();
        let batch = parse_cxf(&text, 0).unwrap();
        assert!(batch.entries.is_empty());
        assert_eq!(batch.skipped.len(), 1);
        assert!(batch.skipped[0].reason.contains("secret"));
    }

    #[test]
    fn a_credential_with_an_already_valid_secret_never_leaks_it_in_a_skip_reason() {
        // The secret decodes fine; digits is what's out of range. The skip
        // reason must talk about digits, never echo the secret text.
        let text = serde_json::json!({
            "accounts": [{
                "items": [{
                    "title": "Bad digits",
                    "credentials": [{
                        "type": "totp",
                        "secret": "JBSWY3DPEHPK3PXP",
                        "digits": 42
                    }]
                }]
            }]
        })
        .to_string();
        let batch = parse_cxf(&text, 0).unwrap();
        assert!(batch.entries.is_empty());
        assert_eq!(batch.skipped.len(), 1);
        assert!(!batch.skipped[0].reason.contains("JBSWY3DPEHPK3PXP"));
        assert!(batch.skipped[0].reason.contains("digits"));
    }

    #[test]
    fn empty_accounts_list_is_not_an_error() {
        let batch = parse_cxf("{\"accounts\": []}", 0).unwrap();
        assert_eq!(batch.total, 0);
        assert!(batch.entries.is_empty());
        assert!(batch.skipped.is_empty());
    }

    // ---- write_cxf (FR-EX-3) --------------------------------------------

    fn sample_entry(entry_type: vault::EntryType, account: &str) -> vault::Entry {
        vault::Entry {
            id: Uuid::new_v4(),
            entry_type,
            issuer: Some("Example".to_string()),
            account: account.to_string(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            algorithm: vault::Algorithm::Sha256,
            digits: 8,
            period: if entry_type == vault::EntryType::Totp { Some(45) } else { None },
            counter: if entry_type == vault::EntryType::Hotp { Some(5) } else { None },
            note: None,
            favorite: false,
            sort: 0,
            created_at: 1,
            updated_at: 1,
            ext: Default::default(),
        }
    }

    #[test]
    fn write_cxf_excludes_hotp_and_counts_it_then_round_trips_through_parse_cxf() {
        let totp = sample_entry(vault::EntryType::Totp, "alice@example.com");
        let hotp = sample_entry(vault::EntryType::Hotp, "bob@example.com");

        let export = write_cxf(&[totp.clone(), hotp], "Ferrum Authenticator", 1_700_000_000);
        assert_eq!(export.exported, 1);
        assert_eq!(export.skipped_hotp, 1, "the HOTP entry must be counted, not silently dropped (FORMAT.md §8)");

        let batch = parse_cxf(export.json.expose(), 1_700_000_001).unwrap();
        assert_eq!(batch.total, 1);
        assert_eq!(batch.entries.len(), 1);
        let round_tripped = &batch.entries[0];
        assert_eq!(round_tripped.account, "alice@example.com");
        assert_eq!(round_tripped.issuer, Some("Example".to_string()));
        assert_eq!(round_tripped.secret, totp.secret);
        assert_eq!(round_tripped.algorithm, vault::Algorithm::Sha256);
        assert_eq!(round_tripped.digits, 8);
        assert_eq!(round_tripped.period, Some(45));
    }

    #[test]
    fn the_export_text_is_a_secret_built_in_one_buffer_of_exactly_its_length() {
        // It is every exported seed, in the clear. Held in the wiping type
        // (a compile error here if `json` goes back to a plain `String`)…
        let entries: Vec<vault::Entry> =
            (0..40).map(|index| sample_entry(vault::EntryType::Totp, &format!("account {index}"))).collect();
        let export = write_cxf(&entries, "Ferrum Authenticator", 1_700_000_000);
        let json: &vault::SecretString = &export.json;

        // …not shown when the result is printed…
        let printed = format!("{export:?}");
        assert!(printed.contains("json: Secret(..)") && !printed.contains("JBSWY3DPEHPK3PXP"), "{printed}");

        // …and written into a buffer that was reserved at its final length:
        // one that had grown to fit would have room to spare.
        assert!(json.expose().len() > 4_000);
        assert_eq!(json.expose().capacity(), json.expose().len());
        assert_eq!(json.expose().matches("JBSWY3DPEHPK3PXP").count(), 40);
    }

    /// Compiles only while a parsed file's credentials — each TOTP one
    /// holds its seed — are kept in the tree type that is wiped on drop.
    #[test]
    fn a_parsed_files_credentials_are_held_in_the_wiped_tree_type() {
        let header: CxfHeader = serde_json::from_str(&fixture_text()).unwrap();
        let credentials: &Vec<vault::SecretJson> = &header.accounts[0].items[0].credentials;
        assert!(!credentials.is_empty());
        // The header derives `Debug`; a credential in it prints as nothing.
        assert!(!format!("{header:?}").contains("secret"));
    }

    #[test]
    fn the_export_names_the_exporter_the_owner_decided_on() {
        // `exporterRpId` is a domain the exporting app answers for. Since
        // 2026-12-13 it is this one, written out here and not read from
        // the constant: changing it is a decision, not an edit.
        for entries in [Vec::new(), vec![sample_entry(vault::EntryType::Totp, "alice@example.com")]] {
            let export = write_cxf(&entries, "Ferrum Authenticator", 1_700_000_000);
            let header: JsonValue = serde_json::from_str(export.json.expose()).unwrap();
            assert_eq!(header["exporterRpId"], "authenticator.ferrumsec.com");
            assert_eq!(header["exporterDisplayName"], "Ferrum Authenticator");
            assert_eq!(header["version"], serde_json::json!({ "major": 1, "minor": 0 }));
            // And nowhere the domain it named before.
            assert!(!export.json.expose().contains("ferrum-authenticator.app"));
        }
    }

    #[test]
    fn an_export_written_before_the_exporter_was_renamed_still_imports() {
        // The fixture is what `write_cxf` produced for three accounts on
        // the commit before the change (64fc79f), byte for byte: it names
        // `ferrum-authenticator.app` as its exporter. Somebody's CXF
        // export from an earlier build is such a file, and it has to go
        // on importing — the reader does not look at who wrote a file.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cxf_ferrum_export_old_exporter_rp_id.json");
        let text = fs::read_to_string(path).unwrap();
        let header: JsonValue = serde_json::from_str(&text).unwrap();
        assert_eq!(header["exporterRpId"], "ferrum-authenticator.app", "the fixture is an old export");

        let batch = parse_cxf(&text, 1_800_000_000).unwrap();
        assert_eq!((batch.total, batch.skipped.len()), (3, 0));
        let read: Vec<_> = batch
            .entries
            .iter()
            .map(|e| (e.issuer.as_deref(), e.account.as_str(), e.secret.expose().as_str(), e.algorithm, e.digits, e.period))
            .collect();
        assert_eq!(
            read,
            [
                (Some("Example"), "alice@example.com", "JBSWY3DPEHPK3PXP", vault::Algorithm::Sha1, 6, Some(30)),
                (Some("Example Bank"), "bob@example.com", "KRSXG5CTMVRXEZLU", vault::Algorithm::Sha256, 8, Some(60)),
                (None, "carol", "MZXW6YTBOI", vault::Algorithm::Sha512, 7, Some(30)),
            ]
        );

        // The same accounts exported now are the same file but for that
        // one field (and the two things every export draws afresh: its
        // account id and its timestamp): nothing else about the writer
        // changed.
        let again = write_cxf(&batch.entries, "Ferrum Authenticator", 1_765_584_000);
        let mut now: JsonValue = serde_json::from_str(again.json.expose()).unwrap();
        let mut then = header;
        assert_eq!(now["exporterRpId"], "authenticator.ferrumsec.com");
        for file in [&mut now, &mut then] {
            file["exporterRpId"] = JsonValue::Null;
            file["accounts"][0]["id"] = JsonValue::Null;
            // (An import gives every entry a new id, which is the item's.)
            for item in file["accounts"][0]["items"].as_array_mut().unwrap() {
                item["id"] = JsonValue::Null;
            }
        }
        assert_eq!(now, then);
    }

    #[test]
    fn write_cxf_of_no_entries_is_a_valid_empty_export() {
        let export = write_cxf(&[], "Ferrum Authenticator", 0);
        assert_eq!(export.exported, 0);
        assert_eq!(export.skipped_hotp, 0);
        let batch = parse_cxf(export.json.expose(), 0).unwrap();
        assert!(batch.entries.is_empty());
    }
}
