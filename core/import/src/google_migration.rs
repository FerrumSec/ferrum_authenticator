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
///
/// **No variant carries anything from the link**, which is every account's
/// seed in base64. The two payloads are `&'static str`: text written in
/// this crate. What the link had for a scheme, which character was not
/// base64 and what the decoder made of it are not kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GoogleMigrationError {
    #[error("not a valid migration link: {0}")]
    Malformed(&'static str),
    #[error("not an otpauth-migration:// link")]
    WrongScheme,
    #[error("missing \"data\" query parameter")]
    MissingData,
    #[error("the \"data\" parameter is not valid base64")]
    InvalidBase64,
    #[error("malformed migration payload: {0}")]
    InvalidProtobuf(&'static str),
}

/// A code over one of the limits every import is held to is refused whole,
/// with that limit's fixed message.
impl From<ImportLimit> for GoogleMigrationError {
    fn from(limit: ImportLimit) -> Self {
        GoogleMigrationError::Malformed(limit.text())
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
    /// How many of `total` were left out, not crashed on — for any of
    /// these reasons, which the one number does not tell apart: an
    /// unrecognized otp type, algorithm (MD5 is the one
    /// defined-but-unsupported case per the PRD) or digit count; an empty
    /// secret; or an issuer, an account name or a secret over its length
    /// limit (`FORMAT.md` §3a). The name says less than that, and is the
    /// interface's: "left out" is what it counts.
    pub unsupported: usize,
    /// Google's own `batch_size`/`batch_index` fields (payload fields 3
    /// and 4), when present — `None` if the producer omitted them (older
    /// exports, or a hand-built test payload).
    pub batch_size: Option<u32>,
    pub batch_index: Option<u32>,
}

#[derive(Debug, Clone, Default)]
struct RawOtpParameters {
    /// The seed, as the bytes the payload carries. Wiped when this record
    /// is dropped.
    secret: vault::SecretBytes,
    name: String,
    issuer: String,
    algorithm: u64,
    digits: u64,
    otp_type: u64,
    counter: u64,
}

fn decode_otp_parameters(buf: &[u8]) -> Result<RawOtpParameters, &'static str> {
    #[cfg(test)]
    tests::note_record_decoded();

    let mut out = RawOtpParameters::default();
    for f in protobuf::fields(buf) {
        let f = f?;
        match f.number {
            1 => {
                if let Some(b) = f.bytes {
                    out.secret = vault::SecretBytes::new(b.to_vec());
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

/// Converts one decoded `OtpParameters` record into a [`vault::Entry`], or
/// `None` if it uses something this version doesn't support (an
/// unrecognized/MD5 algorithm, an unrecognized otp type, an empty secret,
/// or an unrecognized digit count) — the caller counts `None` results as
/// "unsupported", never a crash.
fn try_into_entry(raw: &RawOtpParameters, unix_time: i64) -> Option<vault::Entry> {
    // A name or an issuer longer than an entry may have (`FORMAT.md` §3a)
    // makes the record one of those that cannot be used. It is not cut.
    try_into_entry_of_any_length(raw, unix_time).filter(|entry| entry.text_field_over_limit().is_none())
}

fn try_into_entry_of_any_length(raw: &RawOtpParameters, unix_time: i64) -> Option<vault::Entry> {
    if raw.secret.expose().is_empty() {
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
        secret: uri::encode_base32_secret(raw.secret.expose()),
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

/// Decodes `data` (the migration URI's base64 `data` query parameter
/// value, already percent-decoded by the caller) trying the handful of
/// base64 alphabets real-world producers use (standard padded, URL-safe,
/// and both without padding) rather than assuming exactly one.
///
/// What is decoded is every account's seed. It is decoded into one buffer
/// this function owns, so that an alphabet that fails part-way through
/// leaves nothing behind: the buffer is reused for the next attempt, and
/// wiped when the caller drops it (or here, if every attempt fails).
///
/// A failure says only that it failed. The decoder's own message names the
/// offending character (`Invalid symbol 45, offset 3`), which is a byte of
/// the data.
fn decode_base64_flexible(data: &str) -> Result<vault::SecretBytes, GoogleMigrationError> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine as _;

    // Never smaller than what any of the four alphabets can decode `data`
    // to, so "the buffer was too small" is not among the ways this fails.
    let mut decoded = vault::SecretBytes::new(vec![0u8; base64::decoded_len_estimate(data.len())]);

    let length = STANDARD
        .decode_slice(data, decoded.expose_mut())
        .or_else(|_| URL_SAFE.decode_slice(data, decoded.expose_mut()))
        .or_else(|_| STANDARD_NO_PAD.decode_slice(data, decoded.expose_mut()))
        .or_else(|_| URL_SAFE_NO_PAD.decode_slice(data, decoded.expose_mut()))
        .map_err(|_| GoogleMigrationError::InvalidBase64)?;
    decoded.expose_mut().truncate(length);
    Ok(decoded)
}

/// The `data` parameter of a migration link `url` has already taken apart.
fn migration_data(url: &url::Url) -> Result<vault::SecretString, GoogleMigrationError> {
    if url.scheme() != "otpauth-migration" {
        return Err(GoogleMigrationError::WrongScheme);
    }

    url.query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| vault::SecretString::new(v.into_owned()))
        .ok_or(GoogleMigrationError::MissingData)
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

    let url = url::Url::parse(uri).map_err(|_| GoogleMigrationError::Malformed("it could not be read as a link"))?;
    let data = migration_data(&url);
    // `url` keeps the whole link — every account's seed, in base64 — in a
    // buffer of its own. Taken out of it and wiped, whatever was found.
    drop(vault::SecretString::new(String::from(url)));
    // The `data` value: the same seeds, wiped when this function returns.
    let data = data?;

    // The decoded payload: wiped when this function returns.
    let payload_bytes = decode_base64_flexible(data.expose())?;

    // The records are read out of it **one at a time**, each counted
    // against the limits as soon as it has been read, so that a payload
    // holding more than an import may is refused at the first record past
    // a limit — not after every one of them has been decoded into a list.
    // (That list is what a link of 7.6 MiB of empty, two-byte records used
    // to cost 589 MiB of heap for, before it was refused: review of
    // 2026-12-11.) Each record is wiped as the loop moves on.
    let mut entries = Vec::new();
    let mut total = 0usize;
    let mut unsupported = 0usize;
    let mut batch_size = None;
    let mut batch_index = None;
    for field in protobuf::fields(payload_bytes.expose()) {
        let field = field.map_err(GoogleMigrationError::InvalidProtobuf)?;
        match field.number {
            1 => {
                let Some(record) = field.bytes else { continue };
                total += 1;
                let raw = decode_otp_parameters(record).map_err(GoogleMigrationError::InvalidProtobuf)?;
                match try_into_entry(&raw, unix_time) {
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
            3 => {
                if let Some(v) = field.varint {
                    batch_size = u32::try_from(v).ok();
                }
            }
            4 => {
                if let Some(v) = field.varint {
                    batch_index = u32::try_from(v).ok();
                }
            }
            // version (2) and batch_id (5), and anything newer: not
            // needed by this version.
            _ => {}
        }
    }

    Ok(GoogleMigrationBatch { entries, total, unsupported, batch_size, batch_index })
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
        assert_eq!(err, GoogleMigrationError::WrongScheme);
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
        assert_eq!(err, GoogleMigrationError::InvalidBase64);
    }

    #[test]
    fn rejects_malformed_protobuf_bytes() {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine as _;
        // Valid base64, but garbage protobuf (an impossible wire type).
        let garbage = BASE64.encode([0b0000_0110u8]); // field 0, wire type 6
        let uri = format!("otpauth-migration://offline?data={garbage}");
        let err = parse_migration_uri(&uri, 0).unwrap_err();
        assert_eq!(err, GoogleMigrationError::InvalidProtobuf("invalid field number 0"));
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

    // ---- Records are counted as they are read, not after -------------------

    thread_local! {
        /// How many `OtpParameters` records have been decoded on this
        /// thread.
        static RECORDS_DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn note_record_decoded() {
        RECORDS_DECODED.with(|decoded| decoded.set(decoded.get() + 1));
    }

    /// What `parse_migration_uri` made of a payload, and how many records
    /// it decoded on the way.
    fn parse_counting_records(payload: &[u8]) -> (Result<GoogleMigrationBatch, GoogleMigrationError>, usize) {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        let link = format!("otpauth-migration://offline?data={}", URL_SAFE_NO_PAD.encode(payload));
        RECORDS_DECODED.with(|decoded| decoded.set(0));
        let result = parse_migration_uri(&link, 0);
        (result, RECORDS_DECODED.with(std::cell::Cell::get))
    }

    /// One `OtpParameters` record as a top-level field of the payload.
    fn account_record(index: usize) -> Vec<u8> {
        // secret (1): ten bytes; name (2): a short text; algorithm (4) = 1
        // SHA1; digits (5) = 1 six; type (6) = 2 TOTP.
        let name = format!("a{index}");
        let mut record = vec![0x0a, 10];
        record.extend_from_slice(&[0x61; 10]);
        record.push(0x12);
        record.push(name.len() as u8);
        record.extend_from_slice(name.as_bytes());
        record.extend_from_slice(&[0x20, 1, 0x28, 1, 0x30, 2]);

        let mut field = vec![0x0a, record.len() as u8];
        field.extend_from_slice(&record);
        field
    }

    #[test]
    fn a_payload_over_a_limit_is_refused_at_the_first_record_past_it_not_after_all_are_decoded() {
        // A million empty records in two megabytes — each is `0A 00`, a
        // record with nothing in it, which is an account this importer
        // cannot use. The import is refused when the 5,001st of them is
        // counted; the other 994,999 are never decoded.
        let empty_records = [0x0a, 0x00].repeat(1_000_000);
        let (result, decoded) = parse_counting_records(&empty_records);
        assert_eq!(result.unwrap_err(), GoogleMigrationError::Malformed(ImportLimit::TooManyUnusable.text()));
        assert_eq!(decoded, crate::MAX_IMPORT_ENTRIES + 1);

        // The same for accounts it can use: 150,000 of them, refused at the
        // 5,001st.
        let accounts: Vec<u8> = (0..150_000).flat_map(account_record).collect();
        assert!(accounts.len() * 4 / 3 + 64 < crate::MAX_IMPORT_BYTES, "the link is within the size limit");
        let (result, decoded) = parse_counting_records(&accounts);
        assert_eq!(result.unwrap_err(), GoogleMigrationError::Malformed(ImportLimit::TooManyAccounts.text()));
        assert_eq!(decoded, crate::MAX_IMPORT_ENTRIES + 1);

        // At the limit, every record is read and the batch is what it was
        // before: 5,000 accounts, 5,000 unusable records, the batch fields
        // that come after them.
        let mut at_the_limits: Vec<u8> = (0..crate::MAX_IMPORT_ENTRIES).flat_map(account_record).collect();
        at_the_limits.extend_from_slice(&[0x0a, 0x00].repeat(crate::MAX_IMPORT_ENTRIES));
        at_the_limits.extend_from_slice(&[0x18, 3, 0x20, 1]); // batch_size 3, batch_index 1
        let (result, decoded) = parse_counting_records(&at_the_limits);
        let batch = result.unwrap();
        assert_eq!(decoded, 2 * crate::MAX_IMPORT_ENTRIES);
        assert_eq!((batch.entries.len(), batch.unsupported, batch.total), (5_000, 5_000, 10_000));
        assert_eq!((batch.batch_size, batch.batch_index), (Some(3), Some(1)));
        assert_eq!(batch.entries[4_999].account, "a4999");

        // A payload that goes wrong after its records is refused for that,
        // as it always was — nothing of it is returned.
        let mut then_garbage: Vec<u8> = (0..3).flat_map(account_record).collect();
        then_garbage.push(0x0e); // field 1, a wire type that does not exist
        let (result, decoded) = parse_counting_records(&then_garbage);
        assert_eq!(result.unwrap_err(), GoogleMigrationError::InvalidProtobuf("unsupported wire type"));
        assert_eq!(decoded, 3);
    }

    #[test]
    fn a_record_whose_name_is_over_the_limit_is_one_that_cannot_be_used() {
        // A record like `account_record`'s, with a name of `characters`.
        let record_named = |characters: usize| {
            let name = "n".repeat(characters);
            let mut record = vec![0x0a, 10];
            record.extend_from_slice(&[0x61; 10]);
            record.push(0x12);
            // (A length of 128 or more is two bytes of varint.)
            record.extend_from_slice(&[(name.len() as u8 & 0x7f) | 0x80, (name.len() >> 7) as u8]);
            record.extend_from_slice(name.as_bytes());
            record.extend_from_slice(&[0x20, 1, 0x28, 1, 0x30, 2]);
            let mut field = vec![0x0a, (record.len() as u8 & 0x7f) | 0x80, (record.len() >> 7) as u8];
            field.extend_from_slice(&record);
            field
        };
        let payload: Vec<u8> = [record_named(255), record_named(256), account_record(1)].concat();
        let (batch, _) = parse_counting_records(&payload);
        let batch = batch.unwrap();
        assert_eq!((batch.total, batch.entries.len(), batch.unsupported), (3, 2, 1));
        assert_eq!(batch.entries[0].account.len(), 255, "not cut, and not refused at the limit");
        assert_eq!(batch.entries[1].account, "a1");

        // And a secret: 640 bytes come in (as 1,024 characters), 641 do
        // not.
        let record_with_secret_of = |bytes: usize| {
            let mut record = vec![0x0a, (bytes as u8 & 0x7f) | 0x80, (bytes >> 7) as u8];
            record.extend_from_slice(&vec![0x61; bytes]);
            record.extend_from_slice(&[0x12, 1, b's', 0x20, 1, 0x28, 1, 0x30, 2]);
            let mut field = vec![0x0a, (record.len() as u8 & 0x7f) | 0x80, (record.len() >> 7) as u8];
            field.extend_from_slice(&record);
            field
        };
        let payload: Vec<u8> = [record_with_secret_of(640), record_with_secret_of(641)].concat();
        let batch = parse_counting_records(&payload).0.unwrap();
        assert_eq!((batch.total, batch.entries.len(), batch.unsupported), (2, 1, 1));
        assert_eq!(batch.entries[0].secret.expose().len(), 1_024);
    }

    // ---- The seeds a migration link carries are held in the wiping types

    /// Compiles only while every buffer here that holds the link's seeds is
    /// one of `crypto`'s wiping wrappers (whose overwrite-on-drop is tested
    /// once, in `crypto`).
    #[test]
    fn every_buffer_that_holds_the_links_seeds_is_a_wiping_type() {
        let url = url::Url::parse(&fixture_uri()).unwrap();
        let data: vault::SecretString = migration_data(&url).unwrap();
        let payload: vault::SecretBytes = decode_base64_flexible(data.expose()).unwrap();
        let first_record = protobuf::fields(payload.expose())
            .map(Result::unwrap)
            .find_map(|field| if field.number == 1 { field.bytes } else { None })
            .expect("the fixture has an account");
        let raw = decode_otp_parameters(first_record).unwrap();
        let _: &vault::SecretBytes = &raw.secret;
        assert!(!raw.secret.expose().is_empty());

        // And a record that is printed (it derives `Debug`) does not show
        // its seed.
        let printed = format!("{raw:?}");
        assert!(printed.contains("secret: Secret(..)"), "{printed}");
    }

    #[test]
    fn the_payload_decodes_from_each_of_the_four_base64_alphabets_into_the_one_buffer() {
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
        use base64::Engine as _;

        // Bytes whose base64 uses the characters the alphabets differ in
        // (`+` `/` against `-` `_`), right at the end — so that the
        // attempts that fail have already filled most of the buffer by the
        // time they do — and whose length needs padding.
        let mut payload = vec![0x41u8; 61];
        payload.extend_from_slice(&[0xFB, 0xEF, 0xBE, 0xFF]);
        assert_eq!(payload.len() % 3, 2);

        for (name, encoded) in [
            ("standard", STANDARD.encode(&payload)),
            ("url-safe", URL_SAFE.encode(&payload)),
            ("standard, no padding", STANDARD_NO_PAD.encode(&payload)),
            ("url-safe, no padding", URL_SAFE_NO_PAD.encode(&payload)),
        ] {
            let decoded = decode_base64_flexible(&encoded).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(decoded.expose(), &payload, "{name}");
        }

        assert!(decode_base64_flexible("not-valid-base64-!!!").is_err());
        assert_eq!(decode_base64_flexible("").unwrap().expose(), &Vec::<u8>::new());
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
