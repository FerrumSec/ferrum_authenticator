//! Proton Authenticator's own JSON export format (FR-IM-5).
//!
//! Verified against Proton Authenticator's own open-source Rust core
//! (`proton-pass-common`'s `proton-authenticator` crate,
//! `src/entry/exporter.rs`):
//!
//! ```json
//! {
//!   "version": 1,
//!   "entries": [
//!     {
//!       "id": "...",
//!       "content": {
//!         "uri": "otpauth://totp/Label?secret=...&issuer=...&algorithm=SHA256&digits=8&period=15",
//!         "entry_type": "Totp",
//!         "name": "Label"
//!       },
//!       "note": "A note"
//!     }
//!   ]
//! }
//! ```
//!
//! `content.uri` is itself a complete `otpauth://` URI, so this module
//! hands it straight to `uri::parse_otpauth` (invariant I3's one parser)
//! rather than re-deriving `secret`/`algorithm`/`digits`/`period` from any
//! other field. `content.entry_type` is `"Totp"` for a real TOTP/HOTP
//! credential or `"Steam"` for Proton Authenticator's Steam-Guard support
//! — Steam is a non-RFC scheme outside this product's scope and is
//! counted as skipped, with a reason, same as every other importer here.
//! (Proton Authenticator's own app has no HOTP support at all — its
//! importer's test suite shows an Aegis HOTP entry being rejected as
//! `Unsupported` — but a `"Totp"`-tagged entry whose `uri` happens to be an
//! `otpauth://hotp/...` URI, e.g. hand-edited or produced by some other
//! exporter reusing this shape, still imports as HOTP here: Ferrum's own
//! vault format supports it natively, so there's no reason to refuse it.)
//!
//! Proton Authenticator also has its own password-protected export
//! variant (`salt` present, `entries` absent — confirmed against the same
//! source's `ensure_json_format` check). Per this sprint's brief, this
//! module supports the plaintext export only, for the same reason as
//! [`crate::aegis`]/[`crate::twofas`] (invariant I4) — a password-protected
//! export is rejected with [`ProtonError::PasswordProtected`].
//!
//! **Only `content.uri`, `content.entry_type` and `note` are read; every
//! other key on an entry or on its `content` object is ignored, not kept.**
//! The produced [`vault::Entry::ext`] is always empty. `ext` is flattened
//! into the same JSON object as the entry's own fields, so a Proton key
//! copied into it that happened to be named like one of them (`secret`,
//! `account`, `sort`, `deleted_at`, ... — or like a field a *later* Ferrum
//! version adds) would be written next to, or in place of, the real field
//! and leave the vault unopenable or silently altered. I9's "unknown
//! fields survive a round trip" rule is about Ferrum's own vault format,
//! not about carrying another app's fields into it, and FR-IM-5 asks for
//! no such thing.

use serde_json::Value as JsonValue;
use uuid::Uuid;

use crate::{ImportLimit, ImportWarning, Reason};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtonError {
    #[error("not valid Proton Authenticator export JSON: {0}")]
    Malformed(String),
    /// The version the file gives, bounded by `uri::reported_number`.
    #[error(
        "unsupported Proton Authenticator export version {} (this build only reads version 1)",
        uri::ReportedNumber(*.0)
    )]
    UnsupportedVersion(u64),
    #[error("this export is password-protected — use Proton Authenticator's own export-without-password option")]
    PasswordProtected,
}

/// A file over one of the limits every import is held to is refused whole,
/// with that limit's fixed message.
impl From<ImportLimit> for ProtonError {
    fn from(limit: ImportLimit) -> Self {
        ProtonError::Malformed(limit.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProtonBatch {
    pub entries: Vec<vault::Entry>,
    pub total: usize,
    pub skipped: Vec<ImportWarning>,
}

fn build_entry(entry_val: &JsonValue, unix_time: i64) -> Result<vault::Entry, Reason> {
    build_entry_of_any_length(entry_val, unix_time).and_then(crate::within_text_limits)
}

fn build_entry_of_any_length(entry_val: &JsonValue, unix_time: i64) -> Result<vault::Entry, Reason> {
    let entry_obj = entry_val.as_object().ok_or("entry is not a JSON object")?;
    let content = entry_obj
        .get("content")
        .and_then(JsonValue::as_object)
        .ok_or("missing \"content\" object")?;
    let entry_type = content
        .get("entry_type")
        .and_then(JsonValue::as_str)
        .ok_or("missing \"content.entry_type\" field")?;

    if entry_type != "Totp" {
        return Err(Reason::unsupported_type(entry_type));
    }

    let uri_text = content
        .get("uri")
        .and_then(JsonValue::as_str)
        .ok_or("missing \"content.uri\" field")?;
    let draft = uri::parse_otpauth(uri_text).map_err(|e| Reason::from_uri("unusable link", &e))?;

    let note = entry_obj
        .get("note")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Only the fields read above are used; every other key on the entry
    // and on `content` is deliberately ignored (see the module docs for
    // why nothing from a third-party record goes into `Entry::ext`).
    Ok(vault::Entry {
        id: Uuid::new_v4(),
        entry_type: match draft.otp_type {
            uri::OtpType::Totp => vault::EntryType::Totp,
            uri::OtpType::Hotp => vault::EntryType::Hotp,
        },
        issuer: draft.issuer,
        account: draft.account,
        secret: uri::encode_base32_secret(draft.secret.expose()),
        algorithm: match draft.algorithm {
            uri::OtpAlgorithm::Sha1 => vault::Algorithm::Sha1,
            uri::OtpAlgorithm::Sha256 => vault::Algorithm::Sha256,
            uri::OtpAlgorithm::Sha512 => vault::Algorithm::Sha512,
        },
        digits: draft.digits,
        period: draft.period_secs,
        counter: draft.counter,
        note,
        favorite: false,
        sort: 0,
        created_at: unix_time,
        updated_at: unix_time,
        ext: Default::default(),
    })
}

/// Parses `text` as a Proton Authenticator JSON export. Never panics. A file
/// over the import limits is refused whole ([`ImportLimit`]: its size is
/// checked before it is parsed, its counts as its entries are read).
pub fn parse_proton_export(text: &str, unix_time: i64) -> Result<ProtonBatch, ProtonError> {
    ImportLimit::check_size(text.len())?;

    // Wiped when this function returns: the tree holds every seed in the
    // file.
    let root = crate::read_secret_json(text).map_err(ProtonError::Malformed)?;
    let obj = root
        .expose()
        .as_object()
        .ok_or_else(|| ProtonError::Malformed("top-level value is not a JSON object".to_string()))?;

    let has_salt = obj.contains_key("salt");
    let has_entries = obj.contains_key("entries");
    if has_salt && !has_entries {
        return Err(ProtonError::PasswordProtected);
    }
    if !has_entries {
        return Err(ProtonError::Malformed("missing \"entries\" field".to_string()));
    }

    let version = obj
        .get("version")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ProtonError::Malformed("missing or invalid \"version\" field".to_string()))?;
    if version != 1 {
        // A number from the file: repeated only while it is small.
        return Err(ProtonError::UnsupportedVersion(uri::reported_number(version)));
    }

    // Read where they are, in the tree: no second copy of the entries.
    let entries_arr: &[JsonValue] = obj
        .get("entries")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| ProtonError::Malformed("\"entries\" is not an array".to_string()))?;

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for (idx, entry_val) in entries_arr.iter().enumerate() {
        // Its position, counted from 1, and the entry's name as the file
        // gives it (`content.name`) — see `ImportWarning::context`. Only
        // that field, and only here.
        let name = entry_val
            .get("content")
            .and_then(|content| content.get("name"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let context = format!("entry {}{}", idx + 1, crate::named(name));
        match build_entry(entry_val, unix_time) {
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

    Ok(ProtonBatch { entries, total: entries_arr.len(), skipped })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_text() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/proton_authenticator_sample.json");
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn fixture_imports_totp_and_hotp_skips_steam_and_ignores_unknown_field() {
        let batch = parse_proton_export(&fixture_text(), 1_700_000_000).unwrap();

        assert_eq!(batch.total, 3);
        assert_eq!(batch.entries.len(), 2, "the Totp-tagged hotp-shaped uri and the plain totp uri both import");
        assert_eq!(batch.skipped.len(), 1, "the Steam entry must be skipped, not dropped");

        let totp = batch.entries.iter().find(|e| e.entry_type == vault::EntryType::Totp).expect("totp entry");
        assert_eq!(totp.issuer, Some("MYISSUER".to_string()));
        assert_eq!(totp.algorithm, vault::Algorithm::Sha256);
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.note, Some("A note".to_string()));
        assert!(
            totp.ext.is_empty(),
            "an unrecognized field on the entry object (the fixture's `futureProtonField`) must not be \
             carried into the entry"
        );

        let hotp = batch.entries.iter().find(|e| e.entry_type == vault::EntryType::Hotp).expect("hotp entry");
        assert_eq!(hotp.counter, Some(7));
        assert!(hotp.ext.is_empty());

        assert!(batch.skipped[0].reason.to_lowercase().contains("steam"));
    }

    #[test]
    fn detects_password_protected_export_and_fails_with_a_specific_error() {
        let text = serde_json::json!({
            "salt": "c29tZXNhbHQ=",
            "encryptedData": "...",
        })
        .to_string();
        let err = parse_proton_export(&text, 0).unwrap_err();
        assert_eq!(err, ProtonError::PasswordProtected);
    }

    #[test]
    fn rejects_unsupported_version() {
        let text = serde_json::json!({ "version": 2, "entries": [] }).to_string();
        let err = parse_proton_export(&text, 0).unwrap_err();
        assert_eq!(err, ProtonError::UnsupportedVersion(2));
    }

    #[test]
    fn garbage_input_never_panics() {
        for sample in ["", "not json", "{", "null", "[]", "{\"entries\": \"nope\"}"] {
            let _ = parse_proton_export(sample, 0);
        }
    }

    #[test]
    fn an_entry_with_an_already_valid_secret_never_leaks_it_in_a_skip_reason() {
        let text = serde_json::json!({
            "version": 1,
            "entries": [{
                "id": "e1",
                "content": {
                    "uri": "otpauth://totp/Label?secret=JBSWY3DPEHPK3PXP&digits=42",
                    "entry_type": "Totp"
                }
            }]
        })
        .to_string();
        let batch = parse_proton_export(&text, 0).unwrap();
        assert!(batch.entries.is_empty());
        assert_eq!(batch.skipped.len(), 1);
        assert!(!batch.skipped[0].reason.contains("JBSWY3DPEHPK3PXP"));
    }
}
