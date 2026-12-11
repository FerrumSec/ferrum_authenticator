//! Google Authenticator's export QR code format (FR-IM-2):
//! `otpauth-migration://offline?data=<base64 protobuf>`.
//!
//! This is a well-documented, reverse-engineered format (Google has never
//! published a `.proto` file for it) carrying a repeated `OtpParameters`
//! message inside one `MigrationPayload`. Per this sprint's brief, this
//! module hand-rolls a decoder for exactly this one message shape (see
//! `protobuf`) rather than pulling in a full protobuf crate.
//!
//! One scanned QR code is one `otpauth-migration://` URI, which is one
//! complete, independently-decodable `MigrationPayload` — "multiple QR
//! codes" in the PRD only refers to Google's own UI splitting a very large
//! export across several *separate* payloads; there is no cross-payload
//! reassembly to do here. [`parse_migration_uri`] handles exactly one URI/
//! payload; a shell calls it once per scanned code and uses the returned
//! `batch_index`/`batch_size` (when present) to show "n of m" progress
//! across multiple scans.

use uuid::Uuid;

use crate::{protobuf, ImportLimit};

/// Everything that can go wrong turning a scanned `otpauth-migration://`
/// string into accounts. Every variant is a clean rejection — this
/// function must never panic on attacker- or scanner-garbled input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GoogleMigrationError {
    #[error("not a valid URI: {0}")]
    Malformed(String),
    #[error("expected scheme \"otpauth-migration\", got {0:?}")]
    WrongScheme(String),
    #[error("missing \"data\" query parameter")]
    MissingData,
    #[error("\"data\" parameter is not valid base64: {0}")]
    InvalidBase64(String),
    #[error("malformed migration payload: {0}")]
    InvalidProtobuf(String),
}

/// A code over one of the limits every import is held to is refused whole,
/// with that limit's fixed message.
impl From<ImportLimit> for GoogleMigrationError {
    fn from(limit: ImportLimit) -> Self {
        GoogleMigrationError::Malformed(limit.to_string())
    }
}

/// One batch's worth of decoded accounts, plus Google's own batching
/// metadata (when present) so a shell can show "n of m" progress across
/// multiple *separately scanned* QR codes — this crate does not reassemble
/// batches itself (see module docs).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GoogleMigrationBatch {
    /// Accounts this payload could convert into a [`vault::Entry`]. Each
    /// gets a fresh `id` (merge rule 4: entries from a third-party source
    /// always get a new id) and `created_at`/`updated_at` set to the
    /// `unix_time` passed to [`parse_migration_uri`].
    pub entries: Vec<vault::Entry>,
    /// Total `OtpParameters` records found in the payload, including ones
    /// this version could not convert (e.g. MD5).
    pub total: usize,
    /// How many of `total` were skipped as unsupported (unrecognized
    /// algorithm — MD5 is the one defined-but-unsupported case per the
    /// PRD — or an otherwise malformed record), not crashed on.
    pub unsupported: usize,
    /// Google's own `batch_size`/`batch_index` fields (payload fields 3
    /// and 4), when present — `None` if the producer omitted them (older
    /// exports, or a hand-built test payload).
    pub batch_size: Option<u32>,
    pub batch_index: Option<u32>,
}

#[derive(Debug, Clone, Default)]
struct RawOtpParameters {
    secret: Vec<u8>,
    name: String,
    issuer: String,
    algorithm: u64,
    digits: u64,
    otp_type: u64,
    counter: u64,
}

fn decode_otp_parameters(buf: &[u8]) -> Result<RawOtpParameters, String> {
    let fields = protobuf::read_fields(buf)?;
    let mut out = RawOtpParameters::default();
    for f in fields {
        match f.number {
            1 => {
                if let Some(b) = f.bytes {
                    out.secret = b.to_vec();
                }
            }
            2 => {
                if let Some(b) = f.bytes {
                    out.name = String::from_utf8_lossy(b).into_owned();
                }
            }
            3 => {
                if let Some(b) = f.bytes {
                    out.issuer = String::from_utf8_lossy(b).into_owned();
                }
            }
            4 => {
                if let Some(v) = f.varint {
                    out.algorithm = v;
                }
            }
            5 => {
                if let Some(v) = f.varint {
                    out.digits = v;
                }
            }
            6 => {
                if let Some(v) = f.varint {
                    out.otp_type = v;
                }
            }
            7 => {
                if let Some(v) = f.varint {
                    out.counter = v;
                }
            }
            // Unknown field in an `OtpParameters` record: ignored, not an
            // error — a newer producer may add fields this version
            // doesn't read yet.
            _ => {}
        }
    }
    Ok(out)
}

struct RawMigrationPayload {
    accounts: Vec<RawOtpParameters>,
    batch_size: Option<u32>,
    batch_index: Option<u32>,
}

fn decode_migration_payload(buf: &[u8]) -> Result<RawMigrationPayload, String> {
    let fields = protobuf::read_fields(buf)?;
    let mut accounts = Vec::new();
    let mut batch_size = None;
    let mut batch_index = None;
    for f in fields {
        match f.number {
            1 => {
                if let Some(b) = f.bytes {
                    accounts.push(decode_otp_parameters(b)?);
                }
            }
            3 => {
                if let Some(v) = f.varint {
                    batch_size = u32::try_from(v).ok();
                }
            }
            4 => {
                if let Some(v) = f.varint {
                    batch_index = u32::try_from(v).ok();
                }
            }
            // version (2) and batch_id (5), and anything newer: not
            // needed by this version.
            _ => {}
        }
    }
    Ok(RawMigrationPayload { accounts, batch_size, batch_index })
}

/// Converts one decoded `OtpParameters` record into a [`vault::Entry`], or
/// `None` if it uses something this version doesn't support (an
/// unrecognized/MD5 algorithm, an unrecognized otp type, an empty secret,
/// or an unrecognized digit count) — the caller counts `None` results as
/// "unsupported", never a crash.
fn try_into_entry(raw: &RawOtpParameters, unix_time: i64) -> Option<vault::Entry> {
    if raw.secret.is_empty() {
        return None;
    }

    let algorithm = match raw.algorithm {
        1 => vault::Algorithm::Sha1,
        2 => vault::Algorithm::Sha256,
        3 => vault::Algorithm::Sha512,
        // 4 = MD5 (defined by the format, not in our Algorithm enum —
        // treated as unsupported, per the task brief) and anything else
        // unrecognized.
        _ => return None,
    };

    let digits: u32 = match raw.digits {
        // DIGIT_COUNT_UNSPECIFIED: Google's own app treats this as six.
        0 => 6,
        1 => 6,
        2 => 8,
        _ => return None,
    };

    let (entry_type, period, counter) = match raw.otp_type {
        1 => (vault::EntryType::Hotp, None, Some(raw.counter)),
        2 => (vault::EntryType::Totp, Some(30u64), None),
        _ => return None,
    };

    Some(vault::Entry {
        id: Uuid::new_v4(),
        entry_type,
        issuer: if raw.issuer.is_empty() { None } else { Some(raw.issuer.clone()) },
        account: if raw.name.is_empty() { "imported".to_string() } else { raw.name.clone() },
        secret: uri::encode_base32_secret(&raw.secret),
        algorithm,
        digits,
        period,
        counter,
        note: None,
        favorite: false,
        sort: 0,
        created_at: unix_time,
        updated_at: unix_time,
        deleted_at: None,
        ext: Default::default(),
    })
}

/// Decodes `data` (the migration URI's base64 `data` query parameter
/// value, already percent-decoded by the caller) trying the handful of
/// base64 alphabets real-world producers use (standard padded, URL-safe,
/// and both without padding) rather than assuming exactly one.
fn decode_base64_flexible(data: &str) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine as _;

    STANDARD
        .decode(data)
        .or_else(|_| URL_SAFE.decode(data))
        .or_else(|_| STANDARD_NO_PAD.decode(data))
        .or_else(|_| URL_SAFE_NO_PAD.decode(data))
        .map_err(|e| e.to_string())
}

/// Parses one scanned `otpauth-migration://offline?data=...` URI (one QR
/// code, one complete batch) into a [`GoogleMigrationBatch`]. `unix_time`
/// is used as every produced entry's `created_at`/`updated_at` (this crate
/// never reads the clock itself, matching `otp`'s explicit-time design).
///
/// Never panics on malformed input — every failure is a specific
/// [`GoogleMigrationError`] variant. Input over the import limits is
/// refused whole ([`ImportLimit`]: its size is checked before it is parsed,
/// its counts as its accounts are converted).
pub fn parse_migration_uri(uri: &str, unix_time: i64) -> Result<GoogleMigrationBatch, GoogleMigrationError> {
    ImportLimit::check_size(uri.len())?;

    let url = url::Url::parse(uri).map_err(|e| GoogleMigrationError::Malformed(e.to_string()))?;

    if url.scheme() != "otpauth-migration" {
        return Err(GoogleMigrationError::WrongScheme(url.scheme().to_string()));
    }

    let data = url
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.into_owned())
        .ok_or(GoogleMigrationError::MissingData)?;

    let payload_bytes =
        decode_base64_flexible(&data).map_err(GoogleMigrationError::InvalidBase64)?;

    let raw_payload =
        decode_migration_payload(&payload_bytes).map_err(GoogleMigrationError::InvalidProtobuf)?;

    let total = raw_payload.accounts.len();
    // Never reserve for more than an import may yield, whatever the payload
    // claims to hold.
    let mut entries = Vec::with_capacity(total.min(crate::MAX_IMPORT_ENTRIES));
    let mut unsupported = 0usize;
    for raw in &raw_payload.accounts {
        match try_into_entry(raw, unix_time) {
            Some(entry) => {
                ImportLimit::room_for_account(entries.len())?;
                entries.push(entry);
            }
            None => {
                ImportLimit::room_for_unusable(unsupported)?;
                unsupported += 1;
            }
        }
    }

    Ok(GoogleMigrationBatch {
        entries,
        total,
        unsupported,
        batch_size: raw_payload.batch_size,
        batch_index: raw_payload.batch_index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_uri() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/google_migration_sample.txt");
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_string()
    }

    // ---- The committed fixture: 4 accounts, 1 unsupported (MD5) --------

    #[test]
    fn fixture_decodes_three_supported_accounts_and_one_unsupported() {
        let batch = parse_migration_uri(&fixture_uri(), 1_700_000_000).unwrap();
        assert_eq!(batch.total, 4);
        assert_eq!(batch.unsupported, 1, "the MD5 account must be skipped, not crashed on");
        assert_eq!(batch.entries.len(), 3);
        assert_eq!(batch.batch_size, Some(1));
        assert_eq!(batch.batch_index, Some(0));

        let by_account = |account: &str| {
            batch
                .entries
                .iter()
                .find(|e| e.account == account)
                .unwrap_or_else(|| panic!("missing account {account}"))
        };

        let alice = by_account("alice@example.com");
        assert_eq!(alice.entry_type, vault::EntryType::Totp);
        assert_eq!(alice.algorithm, vault::Algorithm::Sha1);
        assert_eq!(alice.digits, 6);
        assert_eq!(alice.issuer, Some("Example1".to_string()));

        let bob = by_account("bob@example.com");
        assert_eq!(bob.algorithm, vault::Algorithm::Sha256);
        assert_eq!(bob.digits, 8);

        let carol = by_account("carol@example.com");
        assert_eq!(carol.entry_type, vault::EntryType::Hotp);
        assert_eq!(carol.algorithm, vault::Algorithm::Sha512);
        assert_eq!(carol.counter, Some(5));

        // Dave's MD5 account must not appear as an entry at all.
        assert!(batch.entries.iter().all(|e| e.account != "dave@example.com"));

        // Every produced entry gets a fresh id (merge rule 4) and the
        // caller-supplied timestamp.
        for e in &batch.entries {
            assert_eq!(e.created_at, 1_700_000_000);
            assert_eq!(e.updated_at, 1_700_000_000);
        }
        let mut ids: Vec<_> = batch.entries.iter().map(|e| e.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), batch.entries.len(), "every entry must get a distinct fresh id");
    }

    // ---- Error paths, never a panic -------------------------------------

    #[test]
    fn rejects_wrong_scheme() {
        let err = parse_migration_uri("https://example.com/offline?data=abc", 0).unwrap_err();
        assert!(matches!(err, GoogleMigrationError::WrongScheme(s) if s == "https"));
    }

    #[test]
    fn rejects_missing_data_param() {
        let err = parse_migration_uri("otpauth-migration://offline", 0).unwrap_err();
        assert_eq!(err, GoogleMigrationError::MissingData);
    }

    #[test]
    fn rejects_invalid_base64() {
        let err =
            parse_migration_uri("otpauth-migration://offline?data=not-valid-base64-!!!", 0).unwrap_err();
        assert!(matches!(err, GoogleMigrationError::InvalidBase64(_)));
    }

    #[test]
    fn rejects_malformed_protobuf_bytes() {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine as _;
        // Valid base64, but garbage protobuf (an impossible wire type).
        let garbage = BASE64.encode([0b0000_0110u8]); // field 0, wire type 6
        let uri = format!("otpauth-migration://offline?data={garbage}");
        let err = parse_migration_uri(&uri, 0).unwrap_err();
        assert!(matches!(err, GoogleMigrationError::InvalidProtobuf(_)));
    }

    #[test]
    fn garbage_input_never_panics() {
        for sample in [
            "",
            "not a uri at all",
            "otpauth-migration://",
            "otpauth-migration://offline?data=",
            "otpauth-migration://offline?data=%00%01%02",
        ] {
            let _ = parse_migration_uri(sample, 0);
        }
    }

    #[test]
    fn empty_payload_decodes_to_zero_accounts() {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine as _;
        let empty = BASE64.encode([]);
        let uri = format!("otpauth-migration://offline?data={empty}");
        let batch = parse_migration_uri(&uri, 0).unwrap();
        assert_eq!(batch.total, 0);
        assert_eq!(batch.unsupported, 0);
        assert!(batch.entries.is_empty());
    }
}
