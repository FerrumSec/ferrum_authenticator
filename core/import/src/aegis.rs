//! Aegis Authenticator's JSON export format (FR-IM-5).
//!
//! Verified against Aegis's own Java source
//! (`com.beemdevelopment.aegis.vault.{VaultFile,VaultEntry}` and
//! `com.beemdevelopment.aegis.otp.{OtpInfo,TotpInfo,HotpInfo}`):
//!
//! ```json
//! {
//!   "version": 1,
//!   "header": { "slots": null, "params": null },
//!   "db": {
//!     "version": 3,
//!     "entries": [
//!       { "type": "totp", "uuid": "...", "name": "...", "issuer": "...",
//!         "note": "", "favorite": false, "icon": null,
//!         "info": { "secret": "...", "algo": "SHA1", "digits": 6, "period": 30 },
//!         "groups": [] }
//!     ],
//!     "groups": []
//!   }
//! }
//! ```
//!
//! `header.isEmpty()` (both `slots` and `params` are `null`) is exactly how
//! Aegis itself distinguishes a plaintext export from an encrypted one —
//! when either is present, `db` is a base64 *string* (its own scrypt+AES-
//! GCM-256-encrypted ciphertext), not the JSON object above. Per this
//! sprint's brief, this module deliberately does not implement that second
//! KDF/cipher scheme (it would mean a second, less-reviewed crypto
//! primitive living in this core, violating invariant I4's "only reviewed
//! primitives" rule if done hastily) — an encrypted export is rejected with
//! [`AegisError::Encrypted`], a specific, actionable error, not attempted.
//!
//! Aegis's own HOTP entries (`"type": "hotp"`, `info.counter`) **are**
//! imported here, unlike some other importers in this crate — Ferrum's own
//! vault format supports HOTP natively, so there's no format-level reason
//! to drop them. `"steam"`, `"motp"`, `"yandex"`, and anything else Aegis
//! supports beyond RFC 4226/6238 TOTP/HOTP are out of this product's scope
//! (non-RFC code schemes) and are counted as skipped, with a reason, same
//! as an HOTP credential in a CXF file.
//!
//! **Only `type`, `name`, `issuer`, `note`, `favorite` and `info`'s
//! `secret`/`algo`/`digits`/`period`/`counter` are read; every other key on
//! an entry or on its `info` object is ignored, not kept.** The produced
//! [`vault::Entry::ext`] is always empty. `ext` is flattened into the same
//! JSON object as the entry's own fields, so an Aegis key copied into it
//! that happened to be named like one of them (`id`, `account`, `secret`,
//! `deleted_at`, ... — or like a field a *later* Ferrum version adds) would
//! be written next to, or in place of, the real field and leave the vault
//! unopenable or silently altered. I9's "unknown fields survive a round
//! trip" rule is about Ferrum's own vault format, not about carrying
//! another app's fields into it, and FR-IM-5 asks for no such thing.

use serde_json::Value as JsonValue;
use uuid::Uuid;

use crate::{ImportLimit, ImportWarning, Reason};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AegisError {
    #[error("not valid Aegis export JSON: {0}")]
    Malformed(String),
    #[error("this export is encrypted — use Aegis's own export-without-encryption option")]
    Encrypted,
}

/// A file over one of the limits every import is held to is refused whole,
/// with that limit's fixed message.
impl From<ImportLimit> for AegisError {
    fn from(limit: ImportLimit) -> Self {
        AegisError::Malformed(limit.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AegisBatch {
    pub entries: Vec<vault::Entry>,
    /// Total entries seen in `db.entries`, regardless of type.
    pub total: usize,
    pub skipped: Vec<ImportWarning>,
}

fn algorithm_from_aegis(algo: &str) -> Result<vault::Algorithm, Reason> {
    // Compared where it is, in any letter case: no upper-cased copy of
    // what the file has in this place is made.
    if algo.eq_ignore_ascii_case("SHA1") {
        Ok(vault::Algorithm::Sha1)
    } else if algo.eq_ignore_ascii_case("SHA256") {
        Ok(vault::Algorithm::Sha256)
    } else if algo.eq_ignore_ascii_case("SHA512") {
        Ok(vault::Algorithm::Sha512)
    } else {
        // MD5 is a real Aegis `OtpInfo.isAlgorithmValid` value (for its
        // non-RFC mOTP entries); never supported here. The reason names it
        // if that is what it is, and otherwise does not say what it was.
        Err(Reason::unsupported_algorithm(algo))
    }
}

fn common_fields(
    entry_obj: &serde_json::Map<String, JsonValue>,
) -> (Option<String>, String, Option<String>, bool) {
    let name = entry_obj.get("name").and_then(JsonValue::as_str).unwrap_or("").to_string();
    let issuer = entry_obj
        .get("issuer")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let note = entry_obj
        .get("note")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let favorite = entry_obj.get("favorite").and_then(JsonValue::as_bool).unwrap_or(false);
    let account = if name.is_empty() { "imported".to_string() } else { name.clone() };
    (issuer, account, note, favorite)
}

fn build_entry(entry_val: &JsonValue, unix_time: i64) -> Result<vault::Entry, Reason> {
    build_entry_of_any_length(entry_val, unix_time).and_then(crate::within_text_limits)
}

fn build_entry_of_any_length(
    entry_val: &JsonValue,
    unix_time: i64,
) -> Result<vault::Entry, Reason> {
    let entry_obj = entry_val.as_object().ok_or("entry is not a JSON object")?;
    let entry_type = entry_obj
        .get("type")
        .and_then(JsonValue::as_str)
        .ok_or("missing \"type\" field")?;
    // Reject any type this version doesn't support *before* parsing
    // `secret`/`digits`/etc. — a non-RFC Aegis entry (steam, motp, ...)
    // should be skipped for being that type, not for incidentally having a
    // digit count or algorithm this importer doesn't accept.
    if entry_type != "totp" && entry_type != "hotp" {
        return Err(Reason::unsupported_type(entry_type));
    }

    let info = entry_obj
        .get("info")
        .and_then(JsonValue::as_object)
        .ok_or("missing \"info\" object")?;

    let secret_text = info
        .get("secret")
        .and_then(JsonValue::as_str)
        .ok_or("missing \"info.secret\" field")?;
    let secret_bytes = uri::decode_base32_secret(secret_text).map_err(|e| Reason::from_uri("invalid secret", &e))?;
    let secret = uri::encode_base32_secret(secret_bytes.expose());

    let algorithm = match info.get("algo").and_then(JsonValue::as_str) {
        Some(a) => algorithm_from_aegis(a)?,
        None => vault::Algorithm::Sha1,
    };

    let digits: u32 = match info.get("digits") {
        None => 6,
        Some(v) => {
            let n = v.as_u64().ok_or("invalid \"info.digits\" value")?;
            let n: u32 = n.try_into().map_err(|_| "\"info.digits\" value out of range")?;
            if !(otp::MIN_DIGITS..=otp::MAX_DIGITS).contains(&n) {
                return Err(Reason::out_of_range("digits", otp::MIN_DIGITS.into(), otp::MAX_DIGITS.into(), "", n.into()));
            }
            n
        }
    };

    let (issuer, account, note, favorite) = common_fields(entry_obj);

    let (period, counter) = match entry_type {
        "totp" => {
            let period: u64 = match info.get("period") {
                None => 30,
                Some(v) => {
                    let n = v.as_u64().ok_or("invalid \"info.period\" value")?;
                    if !(otp::MIN_PERIOD_SECS..=otp::MAX_PERIOD_SECS).contains(&n) {
                        return Err(Reason::out_of_range("period", otp::MIN_PERIOD_SECS, otp::MAX_PERIOD_SECS, " seconds", n));
                    }
                    n
                }
            };
            (Some(period), None)
        }
        // Any other value was already rejected above.
        _ => {
            let counter = info.get("counter").and_then(JsonValue::as_u64).unwrap_or(0);
            (None, Some(counter))
        }
    };

    // Only the fields read above are used; every other key on the entry
    // and on `info` is deliberately ignored (see the module docs for why
    // nothing from a third-party record goes into `Entry::ext`).
    Ok(vault::Entry {
        id: Uuid::new_v4(),
        entry_type: if entry_type == "hotp" { vault::EntryType::Hotp } else { vault::EntryType::Totp },
        issuer,
        account,
        secret,
        algorithm,
        digits,
        period,
        counter,
        note,
        favorite,
        sort: 0,
        created_at: unix_time,
        updated_at: unix_time,
        ext: Default::default(),
    })
}

/// Parses `text` as an Aegis plaintext JSON export. Never panics: every
/// entry is handled defensively, and the only whole-file rejections are
/// invalid top-level JSON, a detected encrypted export, and a file over the
/// import limits ([`ImportLimit`]: its size is checked before it is parsed,
/// its counts as its entries are read).
pub fn parse_aegis_export(text: &str, unix_time: i64) -> Result<AegisBatch, AegisError> {
    ImportLimit::check_size(text.len())?;

    // Wiped when this function returns: the tree holds every seed in the
    // file.
    let root = crate::read_secret_json(text).map_err(AegisError::Malformed)?;
    let root = root.expose();

    let header = root
        .get("header")
        .ok_or_else(|| AegisError::Malformed("missing \"header\" object".to_string()))?;
    let slots_present = header.get("slots").is_some_and(|v| !v.is_null());
    let params_present = header.get("params").is_some_and(|v| !v.is_null());
    if slots_present || params_present {
        return Err(AegisError::Encrypted);
    }

    let db = root.get("db").ok_or_else(|| AegisError::Malformed("missing \"db\" field".to_string()))?;
    if db.is_string() {
        // Defensive: a plaintext header with a string `db` shouldn't
        // happen per Aegis's own format, but if it does, treat it the
        // same as a detected-encrypted file rather than failing obscurely.
        return Err(AegisError::Encrypted);
    }

    // Read where they are, in the tree: no second copy of the entries.
    let entries: &[JsonValue] = db
        .get("entries")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let mut out_entries = Vec::new();
    let mut skipped = Vec::new();
    for (idx, entry_val) in entries.iter().enumerate() {
        // Its position, counted from 1, and its name as the file gives it:
        // the issuer and the name, or whichever of the two there is — see
        // `ImportWarning::context`. Only these two fields, and only here.
        let field = |key: &str| entry_val.get(key).and_then(JsonValue::as_str).map(str::trim).unwrap_or("");
        let context = match (field("issuer"), field("name")) {
            ("", name) => format!("entry {}{}", idx + 1, crate::named(name)),
            (issuer, "") => format!("entry {}{}", idx + 1, crate::named(issuer)),
            (issuer, name) => format!("entry {}{}", idx + 1, crate::named(&format!("{issuer}: {name}"))),
        };
        match build_entry(entry_val, unix_time) {
            Ok(entry) => {
                ImportLimit::room_for_account(out_entries.len())?;
                out_entries.push(entry);
            }
            Err(reason) => {
                ImportLimit::room_for_unusable(skipped.len())?;
                skipped.push(ImportWarning { context, reason: reason.into_text() });
            }
        }
    }

    Ok(AegisBatch { entries: out_entries, total: entries.len(), skipped })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_text() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/aegis_sample.json");
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn fixture_imports_totp_and_hotp_skips_steam_and_ignores_unknown_fields() {
        let batch = parse_aegis_export(&fixture_text(), 1_700_000_000).unwrap();

        assert_eq!(batch.total, 4);
        assert_eq!(batch.entries.len(), 2, "totp and hotp entries import; steam/unknown-field-only entries don't count against this");
        assert_eq!(batch.skipped.len(), 2, "the steam entry and the malformed-algo entry are both skipped, not dropped silently");

        let alice = batch.entries.iter().find(|e| e.account == "alice").expect("totp entry must import");
        assert_eq!(alice.entry_type, vault::EntryType::Totp);
        assert_eq!(alice.issuer, Some("Example".to_string()));
        assert_eq!(alice.algorithm, vault::Algorithm::Sha1);
        assert_eq!(alice.digits, 6);
        assert_eq!(alice.period, Some(30));
        assert!(alice.favorite);
        assert!(
            alice.ext.is_empty(),
            "an unrecognized field on the entry (the fixture's `customAegisField`) must not be carried \
             into the entry"
        );

        let bob = batch.entries.iter().find(|e| e.account == "bob").expect("hotp entry must import");
        assert_eq!(bob.entry_type, vault::EntryType::Hotp);
        assert_eq!(bob.algorithm, vault::Algorithm::Sha256);
        assert_eq!(bob.counter, Some(5));
        assert!(bob.ext.is_empty());

        assert!(
            batch.skipped.iter().any(|w| w.reason.to_lowercase().contains("steam")),
            "the steam entry's skip reason must say it's an unsupported type: {:?}",
            batch.skipped
        );
    }

    #[test]
    fn detects_encrypted_export_and_fails_with_a_specific_error() {
        let text = serde_json::json!({
            "version": 1,
            "header": {
                "slots": [{"type": 1}],
                "params": {"nonce": "abc", "tag": "def"}
            },
            "db": "base64-ciphertext-not-a-real-object"
        })
        .to_string();
        let err = parse_aegis_export(&text, 0).unwrap_err();
        assert_eq!(err, AegisError::Encrypted);
    }

    #[test]
    fn garbage_input_never_panics() {
        for sample in ["", "not json", "{", "null", "{\"header\": {}}", "{\"header\": {\"slots\": null, \"params\": null}}"] {
            let _ = parse_aegis_export(sample, 0);
        }
    }

    #[test]
    fn an_entry_with_an_already_valid_secret_never_leaks_it_in_a_skip_reason() {
        let text = serde_json::json!({
            "version": 1,
            "header": { "slots": null, "params": null },
            "db": {
                "version": 3,
                "entries": [{
                    "type": "totp",
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "name": "bad-digits",
                    "issuer": "",
                    "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 42, "period": 30 }
                }],
                "groups": []
            }
        })
        .to_string();
        let batch = parse_aegis_export(&text, 0).unwrap();
        assert!(batch.entries.is_empty());
        assert_eq!(batch.skipped.len(), 1);
        assert!(!batch.skipped[0].reason.contains("JBSWY3DPEHPK3PXP"));
        assert!(batch.skipped[0].reason.contains("digits"));
    }
}
