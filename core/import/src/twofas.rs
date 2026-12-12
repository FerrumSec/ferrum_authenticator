//! 2FAS's own backup JSON format (FR-IM-5).
//!
//! Verified against 2FAS's open-source Android client
//! (`com.twofasapp.data.services.domain.{BackupContent,BackupService}`,
//! Kotlin `@Serializable` data classes — field names below are their
//! exact `@SerialName`s, not guessed):
//!
//! ```json
//! {
//!   "services": [{
//!     "name": "...", "secret": "...", "updatedAt": 0,
//!     "otp": { "link": "otpauth://...", "label": "...", "account": "...",
//!               "issuer": "...", "digits": 6, "period": 30,
//!               "algorithm": "SHA1", "counter": null,
//!               "tokenType": "TOTP", "source": "Link" },
//!     "order": { "position": 0 }, "groupId": null
//!   }],
//!   "groups": [], "updatedAt": 0, "schemaVersion": 4,
//!   "appVersionCode": 0, "appVersionName": "", "appOrigin": "android",
//!   "servicesEncrypted": null, "reference": null
//! }
//! ```
//!
//! A `servicesEncrypted` string (with `services` empty/absent) is 2FAS's
//! own password-protected backup (AES-256-GCM, PBKDF2-HMAC-SHA256-derived
//! key). Per this sprint's brief, this module supports the **plaintext**
//! backup only — same scope decision as [`crate::aegis`], and for the same
//! reason (invariant I4: no second, hastily-added KDF/cipher scheme). An
//! encrypted backup is rejected with [`TwoFasError::Encrypted`].
//!
//! 2FAS's `otp.tokenType` is `"TOTP"`, `"HOTP"`, or `"STEAM"` (its
//! `Service.AuthType` enum); `algorithm` includes `SHA224`/`SHA384` in
//! addition to the three this product supports. `STEAM` and the two
//! unsupported algorithms are counted as skipped, with a reason, same
//! discipline as every other importer in this crate. When `otp.source ==
//! "Link"` and `otp.link` is a well-formed `otpauth://` URI, this module
//! prefers parsing *that* (via the one `uri::parse_otpauth` this codebase
//! has, invariant I3) over reassembling the fields by hand — this mirrors
//! real-world 2FAS exports, where the `link` field is the authoritative
//! source and the loose `otp.*` fields can be stale duplicates of it.
//!
//! **Only the fields this module reads are used; every other key on a
//! service or on its `otp` object is ignored, not kept.** The produced
//! [`vault::Entry::ext`] is always empty. `ext` is flattened into the same
//! JSON object as the entry's own fields, so a 2FAS key copied into it that
//! happened to be named like one of them (`id`, `secret`, `note`,
//! `deleted_at`, ... — or like a field a *later* Ferrum version adds) would
//! be written next to, or in place of, the real field and leave the vault
//! unopenable or silently altered. I9's "unknown fields survive a round
//! trip" rule is about Ferrum's own vault format, not about carrying
//! another app's fields into it, and FR-IM-5 asks for no such thing.

use serde_json::Value as JsonValue;
use uuid::Uuid;

use crate::{ImportLimit, ImportWarning, Reason};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TwoFasError {
    #[error("not valid 2FAS backup JSON: {0}")]
    Malformed(String),
    #[error("this backup is encrypted — use 2FAS's own export-without-password option")]
    Encrypted,
}

/// A file over one of the limits every import is held to is refused whole,
/// with that limit's fixed message.
impl From<ImportLimit> for TwoFasError {
    fn from(limit: ImportLimit) -> Self {
        TwoFasError::Malformed(limit.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TwoFasBatch {
    pub entries: Vec<vault::Entry>,
    pub total: usize,
    pub skipped: Vec<ImportWarning>,
}

fn algorithm_from_2fas(algo: &str) -> Result<vault::Algorithm, Reason> {
    // Compared where it is, in any letter case: no upper-cased copy of
    // what the file has in this place is made, and the reason does not say
    // what it was (unless it is one this crate knows by name).
    if algo.eq_ignore_ascii_case("SHA1") {
        Ok(vault::Algorithm::Sha1)
    } else if algo.eq_ignore_ascii_case("SHA256") {
        Ok(vault::Algorithm::Sha256)
    } else if algo.eq_ignore_ascii_case("SHA512") {
        Ok(vault::Algorithm::Sha512)
    } else {
        Err(Reason::unsupported_algorithm(algo))
    }
}

/// 2FAS's own label-resolution order (`BackupService.Otp.label`, then
/// `.account`, then falls back to the service's own `name`), confirmed
/// against the upstream importer's `calculate_label`.
fn resolve_label(otp: &serde_json::Map<String, JsonValue>, service_name: &str) -> String {
    for key in ["label", "account"] {
        if let Some(v) = otp.get(key).and_then(JsonValue::as_str) {
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    service_name.to_string()
}

fn resolve_issuer(otp: &serde_json::Map<String, JsonValue>, service_name: &str) -> String {
    match otp.get("issuer").and_then(JsonValue::as_str) {
        Some(i) if !i.is_empty() => i.to_string(),
        _ => service_name.to_string(),
    }
}

/// Tries building an entry straight from `otp.link` when the service
/// claims `source == "Link"` — the authoritative shape when present (see
/// module docs). Returns `None` (not an error) when there's no usable
/// link, so the caller falls back to the manual field-by-field path.
fn try_from_link(
    otp: &serde_json::Map<String, JsonValue>,
    service_name: &str,
    unix_time: i64,
) -> Option<vault::Entry> {
    if otp.get("source").and_then(JsonValue::as_str) != Some("Link") {
        return None;
    }
    let link = otp.get("link").and_then(JsonValue::as_str)?;
    let draft = uri::parse_otpauth(link).ok()?;

    let label_override = resolve_label(otp, service_name);
    let account = if label_override.is_empty() { draft.account } else { label_override };

    Some(vault::Entry {
        id: Uuid::new_v4(),
        entry_type: match draft.otp_type {
            uri::OtpType::Totp => vault::EntryType::Totp,
            uri::OtpType::Hotp => vault::EntryType::Hotp,
        },
        issuer: draft.issuer,
        account,
        secret: uri::encode_base32_secret(draft.secret.expose()),
        algorithm: match draft.algorithm {
            uri::OtpAlgorithm::Sha1 => vault::Algorithm::Sha1,
            uri::OtpAlgorithm::Sha256 => vault::Algorithm::Sha256,
            uri::OtpAlgorithm::Sha512 => vault::Algorithm::Sha512,
        },
        digits: draft.digits,
        period: draft.period_secs,
        counter: draft.counter,
        note: None,
        favorite: false,
        sort: 0,
        created_at: unix_time,
        updated_at: unix_time,
        ext: Default::default(),
    })
}

fn build_manual(
    service_obj: &serde_json::Map<String, JsonValue>,
    otp: &serde_json::Map<String, JsonValue>,
    service_name: &str,
    is_hotp: bool,
    unix_time: i64,
) -> Result<vault::Entry, Reason> {
    let secret_text = service_obj
        .get("secret")
        .and_then(JsonValue::as_str)
        .ok_or("missing \"secret\" field")?;
    let secret_bytes = uri::decode_base32_secret(secret_text).map_err(|e| Reason::from_uri("invalid secret", &e))?;
    let secret = uri::encode_base32_secret(secret_bytes.expose());

    let algorithm = match otp.get("algorithm").and_then(JsonValue::as_str) {
        Some(a) => algorithm_from_2fas(a)?,
        None => vault::Algorithm::Sha1,
    };

    let digits: u32 = match otp.get("digits").and_then(JsonValue::as_u64) {
        None => 6,
        Some(n) => {
            let n: u32 = n.try_into().map_err(|_| "\"digits\" value out of range")?;
            if !(otp::MIN_DIGITS..=otp::MAX_DIGITS).contains(&n) {
                return Err(Reason::out_of_range("digits", otp::MIN_DIGITS.into(), otp::MAX_DIGITS.into(), "", n.into()));
            }
            n
        }
    };

    let issuer = resolve_issuer(otp, service_name);
    let account = resolve_label(otp, service_name);

    let (period, counter) = if is_hotp {
        (None, Some(otp.get("counter").and_then(JsonValue::as_u64).unwrap_or(0)))
    } else {
        let period: u64 = match otp.get("period").and_then(JsonValue::as_u64) {
            None => 30,
            Some(n) => {
                if !(otp::MIN_PERIOD_SECS..=otp::MAX_PERIOD_SECS).contains(&n) {
                    return Err(Reason::out_of_range("period", otp::MIN_PERIOD_SECS, otp::MAX_PERIOD_SECS, " seconds", n));
                }
                n
            }
        };
        (Some(period), None)
    };

    // Only the fields read above are used; every other key on the service
    // and on `otp` is deliberately ignored (see the module docs for why
    // nothing from a third-party record goes into `Entry::ext`).
    Ok(vault::Entry {
        id: Uuid::new_v4(),
        entry_type: if is_hotp { vault::EntryType::Hotp } else { vault::EntryType::Totp },
        issuer: if issuer.is_empty() { None } else { Some(issuer) },
        account: if account.is_empty() { "imported".to_string() } else { account },
        secret,
        algorithm,
        digits,
        period,
        counter,
        note: None,
        favorite: false,
        sort: 0,
        created_at: unix_time,
        updated_at: unix_time,
        ext: Default::default(),
    })
}

fn build_entry(service_val: &JsonValue, unix_time: i64) -> Result<vault::Entry, Reason> {
    build_entry_of_any_length(service_val, unix_time).and_then(crate::within_text_limits)
}

fn build_entry_of_any_length(service_val: &JsonValue, unix_time: i64) -> Result<vault::Entry, Reason> {
    let service_obj = service_val.as_object().ok_or("service is not a JSON object")?;
    let service_name = service_obj.get("name").and_then(JsonValue::as_str).unwrap_or("");
    let otp = service_obj
        .get("otp")
        .and_then(JsonValue::as_object)
        .ok_or("missing \"otp\" object")?;
    let token_type = otp
        .get("tokenType")
        .and_then(JsonValue::as_str)
        .ok_or("missing \"otp.tokenType\" field")?;

    // Compared where it is, in any letter case; what it was, if it is
    // neither, is not repeated in the reason (unless it is a kind this
    // crate knows by name).
    let is_hotp = if token_type.eq_ignore_ascii_case("TOTP") {
        false
    } else if token_type.eq_ignore_ascii_case("HOTP") {
        true
    } else {
        return Err(Reason::unsupported_type(token_type));
    };

    if let Some(entry) = try_from_link(otp, service_name, unix_time) {
        return Ok(entry);
    }
    build_manual(service_obj, otp, service_name, is_hotp, unix_time)
}

/// Parses `text` as a 2FAS plaintext backup file. Never panics. A file over
/// the import limits is refused whole ([`ImportLimit`]: its size is checked
/// before it is parsed, its counts as its services are read).
pub fn parse_twofas_export(text: &str, unix_time: i64) -> Result<TwoFasBatch, TwoFasError> {
    ImportLimit::check_size(text.len())?;

    // Wiped when this function returns: the tree holds every seed in the
    // file.
    let root = crate::read_secret_json(text).map_err(TwoFasError::Malformed)?;
    let root = root.expose();

    if root.get("servicesEncrypted").is_some_and(|v| v.is_string()) {
        return Err(TwoFasError::Encrypted);
    }

    // Read where they are, in the tree: no second copy of the services.
    let services: &[JsonValue] = root
        .get("services")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for (idx, service_val) in services.iter().enumerate() {
        // Its position, counted from 1, and the service's name as the file
        // gives it — see `ImportWarning::context`. Only that field, and
        // only here.
        let name = service_val.get("name").and_then(JsonValue::as_str).unwrap_or("");
        let context = format!("service {}{}", idx + 1, crate::named(name));
        match build_entry(service_val, unix_time) {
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

    Ok(TwoFasBatch { entries, total: services.len(), skipped })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_text() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/twofas_sample.json");
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn fixture_imports_totp_and_hotp_skips_steam_and_ignores_unknown_field() {
        let batch = parse_twofas_export(&fixture_text(), 1_700_000_000).unwrap();

        assert_eq!(batch.total, 4);
        assert_eq!(batch.entries.len(), 2);
        assert_eq!(batch.skipped.len(), 2, "steam + unsupported algorithm must both be skipped, not dropped");

        let via_link = batch
            .entries
            .iter()
            .find(|e| e.account == "mylabeldefault")
            .expect("the Link-sourced totp service must import");
        assert_eq!(via_link.entry_type, vault::EntryType::Totp);
        assert_eq!(via_link.issuer, Some("myissuer".to_string()));

        let hotp = batch
            .entries
            .iter()
            .find(|e| e.entry_type == vault::EntryType::Hotp)
            .expect("the hotp service must import");
        assert_eq!(hotp.counter, Some(5));
        assert!(
            hotp.ext.is_empty(),
            "an unrecognized field on the service object (the fixture's `customTwoFasField`) must not \
             be carried into the entry"
        );
        assert!(via_link.ext.is_empty());

        assert!(batch.skipped.iter().any(|w| w.reason.to_lowercase().contains("steam")));
    }

    #[test]
    fn detects_encrypted_backup_and_fails_with_a_specific_error() {
        let text = serde_json::json!({
            "services": [],
            "schemaVersion": 4,
            "servicesEncrypted": "Y2lwaGVydGV4dA==:c2FsdA==:aXY=",
            "reference": "Y2lwaGVydGV4dA=="
        })
        .to_string();
        let err = parse_twofas_export(&text, 0).unwrap_err();
        assert_eq!(err, TwoFasError::Encrypted);
    }

    #[test]
    fn garbage_input_never_panics() {
        for sample in ["", "not json", "{", "null", "{\"services\": \"not an array\"}"] {
            let _ = parse_twofas_export(sample, 0);
        }
    }

    #[test]
    fn a_service_with_an_already_valid_secret_never_leaks_it_in_a_skip_reason() {
        let text = serde_json::json!({
            "services": [{
                "name": "bad-digits",
                "secret": "JBSWY3DPEHPK3PXP",
                "updatedAt": 0,
                "otp": { "tokenType": "TOTP", "source": "Manual", "digits": 42 },
                "order": { "position": 0 }
            }],
            "schemaVersion": 4
        })
        .to_string();
        let batch = parse_twofas_export(&text, 0).unwrap();
        assert!(batch.entries.is_empty());
        assert_eq!(batch.skipped.len(), 1);
        assert!(!batch.skipped[0].reason.contains("JBSWY3DPEHPK3PXP"));
        assert!(batch.skipped[0].reason.contains("digits"));
    }
}
