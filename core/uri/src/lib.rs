//! `otpauth://` key URI parsing and writing, plus Base32 secret
//! normalization (FR-AC-2).
//!
//! This is the only place in Ferrum Authenticator untrusted `otpauth://`
//! text (typed by a user, scanned from a QR code, or opened as a deep
//! link) is parsed — per invariant I3, the shells must never hand-roll
//! this themselves. [`parse_otpauth`] therefore never panics on malformed
//! input: every failure path returns a [`UriError`] with a specific,
//! actionable reason.
//!
//! The parsed result is an [`EntryDraft`] — a plain struct, not yet a
//! `vault::Entry` (that crate doesn't exist yet), but shaped so a later
//! sprint can convert one into the other without re-parsing anything.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use otp::Algorithm;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use url::Url;

/// Characters percent-encoded in the label path segment when serializing.
/// `otpauth://` labels live in a URL path segment, so `/` and `?` must be
/// escaped in addition to the usual control characters; everything else is
/// left readable for debuggability.
const LABEL_ENCODE_SET: &AsciiSet = &CONTROLS.add(b'/').add(b'?').add(b'#').add(b' ').add(b':');

/// The OTP algorithm family this crate re-exports from `otp`, so callers
/// only need one `Algorithm` type across both crates.
pub use otp::Algorithm as OtpAlgorithm;

/// Which RFC the entry's code generation follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpType {
    Totp,
    Hotp,
}

impl OtpType {
    fn as_host_str(self) -> &'static str {
        match self {
            OtpType::Totp => "totp",
            OtpType::Hotp => "hotp",
        }
    }
}

/// A parsed (or about-to-be-serialized) `otpauth://` entry.
///
/// Field semantics follow the PRD's "Mapping to other formats" table:
/// `issuer` merges the label prefix and the `issuer` query parameter
/// (query parameter wins when both are present and differ, matching
/// common producer behavior); `account` is the remainder of the label.
///
/// Any query parameter this crate doesn't recognize is kept in
/// `extra_params` (sorted by key) rather than dropped, so a round trip
/// through [`parse_otpauth`] and [`to_otpauth_uri`] doesn't silently lose
/// data a newer producer added — the same "preserve unknown fields"
/// discipline the vault format uses (I9's spirit, applied to this parser).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryDraft {
    pub otp_type: OtpType,
    pub issuer: Option<String>,
    pub account: String,
    /// Decoded raw secret bytes (never the Base32 text) — see
    /// [`decode_base32_secret`] for the normalization this came through.
    pub secret: Vec<u8>,
    pub algorithm: Algorithm,
    pub digits: u32,
    /// Set for [`OtpType::Totp`]; `None` for [`OtpType::Hotp`].
    pub period_secs: Option<u64>,
    /// Set for [`OtpType::Hotp`]; `None` for [`OtpType::Totp`].
    pub counter: Option<u64>,
    /// Unrecognized query parameters, preserved verbatim for round-trip.
    pub extra_params: Vec<(String, String)>,
}

/// Default values `otpauth://` producers assume when a parameter is
/// absent, per the de-facto Google Authenticator convention RFC 6238 and
/// most other apps follow.
pub const DEFAULT_ALGORITHM: Algorithm = Algorithm::Sha1;
pub const DEFAULT_DIGITS: u32 = 6;
pub const DEFAULT_PERIOD_SECS: u64 = 30;

/// Everything that can go wrong parsing an `otpauth://` URI. Every variant
/// is a rejection with a specific, user-facing-able reason — this type
/// never needs to be reached via a panic (fuzzed in `fuzz/`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UriError {
    #[error("not a valid URI: {0}")]
    Malformed(String),
    #[error("expected scheme \"otpauth\", got {0:?}")]
    WrongScheme(String),
    #[error("unsupported otpauth type {0:?} (expected \"totp\" or \"hotp\")")]
    UnsupportedType(String),
    #[error("missing or empty label")]
    MissingLabel,
    #[error("missing required \"secret\" parameter")]
    MissingSecret,
    #[error("invalid Base32 secret: {0}")]
    InvalidSecret(String),
    #[error("empty secret")]
    EmptySecret,
    #[error("invalid \"algorithm\" value {0:?} (expected SHA1, SHA256, or SHA512)")]
    InvalidAlgorithm(String),
    #[error("invalid \"digits\" value {0:?}")]
    InvalidDigitsValue(String),
    #[error("digits must be between 6 and 8, got {0}")]
    DigitsOutOfRange(u32),
    #[error("invalid \"period\" value {0:?}")]
    InvalidPeriodValue(String),
    #[error("period must be between 15 and 300 seconds, got {0}")]
    PeriodOutOfRange(u64),
    #[error("hotp entries require a \"counter\" parameter")]
    MissingCounter,
    #[error("invalid \"counter\" value {0:?}")]
    InvalidCounterValue(String),
}

/// Normalizes a user- or QR-provided Base32 secret per FR-AC-2: accepts
/// embedded spaces, lower case, and missing padding, independently of one
/// another (any combination is handled, not just the first match).
fn normalize_base32(input: &str) -> String {
    let mut cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    cleaned = cleaned.to_ascii_uppercase();
    let remainder = cleaned.len() % 8;
    if remainder != 0 {
        cleaned.push_str(&"=".repeat(8 - remainder));
    }
    cleaned
}

/// Decodes a Base32-encoded secret, normalizing spaces/case/padding first
/// (FR-AC-2). Returns the raw secret bytes, or a [`UriError`] describing
/// why the text isn't valid Base32 — never a panic, since this runs on
/// text a user may have mistyped or a QR scanner may have mis-read.
pub fn decode_base32_secret(input: &str) -> Result<Vec<u8>, UriError> {
    let normalized = normalize_base32(input);
    if normalized.is_empty() {
        return Err(UriError::EmptySecret);
    }
    let decoded = data_encoding::BASE32
        .decode(normalized.as_bytes())
        .map_err(|e| UriError::InvalidSecret(e.to_string()))?;
    if decoded.is_empty() {
        return Err(UriError::EmptySecret);
    }
    Ok(decoded)
}

/// Encodes raw secret bytes as unpadded upper-case Base32 — the
/// conventional `otpauth://` `secret` parameter form most producers emit.
pub fn encode_base32_secret(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

/// Parses an `otpauth://` key URI (RFC 6238/4226's companion URI format)
/// into an [`EntryDraft`]. Rejects anything that isn't a well-formed
/// `otpauth://totp/...` or `otpauth://hotp/...` URI with a usable secret —
/// including foreign schemes (e.g. `https://`), Google's batch migration
/// format (`otpauth-migration://`, out of scope for this crate — see
/// `docs/SPRINTPLAN.md` S5), and malformed query parameters — with a
/// specific [`UriError`], never a panic.
pub fn parse_otpauth(uri: &str) -> Result<EntryDraft, UriError> {
    let url = Url::parse(uri).map_err(|e| UriError::Malformed(e.to_string()))?;

    if url.scheme() != "otpauth" {
        return Err(UriError::WrongScheme(url.scheme().to_string()));
    }

    let otp_type = match url.host_str() {
        Some("totp") => OtpType::Totp,
        Some("hotp") => OtpType::Hotp,
        other => return Err(UriError::UnsupportedType(other.unwrap_or("").to_string())),
    };

    let label_encoded = url.path().trim_start_matches('/');
    if label_encoded.is_empty() {
        return Err(UriError::MissingLabel);
    }
    let label = percent_decode_str(label_encoded)
        .decode_utf8()
        .map_err(|e| UriError::Malformed(e.to_string()))?
        .into_owned();

    let (label_issuer, account) = match label.split_once(':') {
        Some((issuer, account)) => (
            Some(issuer.trim().to_string()),
            account.trim().to_string(),
        ),
        None => (None, label.trim().to_string()),
    };
    if account.is_empty() {
        return Err(UriError::MissingLabel);
    }

    // Collect query parameters once, tracking which keys we recognize so
    // anything left over is preserved rather than dropped.
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in url.query_pairs() {
        params.insert(k.into_owned(), v.into_owned());
    }

    let query_issuer = params.remove("issuer");
    let issuer = query_issuer.or(label_issuer).filter(|s| !s.is_empty());

    let secret_text = params.remove("secret").ok_or(UriError::MissingSecret)?;
    let secret = decode_base32_secret(&secret_text)?;

    let algorithm = match params.remove("algorithm") {
        None => DEFAULT_ALGORITHM,
        Some(value) => match value.to_ascii_uppercase().as_str() {
            "SHA1" => Algorithm::Sha1,
            "SHA256" => Algorithm::Sha256,
            "SHA512" => Algorithm::Sha512,
            _ => return Err(UriError::InvalidAlgorithm(value)),
        },
    };

    let digits = match params.remove("digits") {
        None => DEFAULT_DIGITS,
        Some(value) => {
            let parsed: u32 = value
                .parse()
                .map_err(|_| UriError::InvalidDigitsValue(value.clone()))?;
            if !(otp::MIN_DIGITS..=otp::MAX_DIGITS).contains(&parsed) {
                return Err(UriError::DigitsOutOfRange(parsed));
            }
            parsed
        }
    };

    let (period_secs, counter) = match otp_type {
        OtpType::Totp => {
            let period = match params.remove("period") {
                None => DEFAULT_PERIOD_SECS,
                Some(value) => {
                    let parsed: u64 = value
                        .parse()
                        .map_err(|_| UriError::InvalidPeriodValue(value.clone()))?;
                    if !(otp::MIN_PERIOD_SECS..=otp::MAX_PERIOD_SECS).contains(&parsed) {
                        return Err(UriError::PeriodOutOfRange(parsed));
                    }
                    parsed
                }
            };
            // A stray `counter` on a totp URI is not a recognized field
            // for this type; leave it in `extra_params` rather than
            // silently accepting or rejecting the whole URI over it.
            (Some(period), None)
        }
        OtpType::Hotp => {
            let value = params.remove("counter").ok_or(UriError::MissingCounter)?;
            let parsed: u64 = value
                .parse()
                .map_err(|_| UriError::InvalidCounterValue(value.clone()))?;
            (None, Some(parsed))
        }
    };

    let extra_params: Vec<(String, String)> = params.into_iter().collect();

    Ok(EntryDraft {
        otp_type,
        issuer,
        account,
        secret,
        algorithm,
        digits,
        period_secs,
        counter,
        extra_params,
    })
}

/// Serializes an [`EntryDraft`] back into an `otpauth://` URI.
///
/// The result is semantically, not necessarily byte-for-byte, equivalent
/// to whatever produced the draft: query parameter order follows a fixed
/// (alphabetical-ish, grouped) layout rather than preserving the original
/// ordering, since `otpauth://` consumers are required to treat query
/// parameters as an unordered set.
pub fn to_otpauth_uri(entry: &EntryDraft) -> String {
    let label = match &entry.issuer {
        Some(issuer) if !issuer.is_empty() => format!("{issuer}:{}", entry.account),
        _ => entry.account.clone(),
    };
    // NOTE: a label that is *exactly* "." or ".." cannot round-trip through
    // this (or any) `otpauth://` URI, because the WHATWG URL spec that the
    // `url` crate implements treats a path segment of ".", "%2e", or "%2E"
    // as a dot-segment and removes it during parsing, no matter how it's
    // percent-encoded. This is a limitation of the URI format itself (every
    // otpauth:// consumer built on a standard URL parser shares it), not
    // something this crate can special-case away — an issuer/account of
    // literally "." or ".." is already nonsensical for a real account, so
    // this is accepted scope, not a defect.
    let encoded_label = utf8_percent_encode(&label, LABEL_ENCODE_SET).to_string();

    let mut uri = format!(
        "otpauth://{}/{}?secret={}",
        entry.otp_type.as_host_str(),
        encoded_label,
        encode_base32_secret(&entry.secret),
    );

    if let Some(issuer) = &entry.issuer {
        if !issuer.is_empty() {
            let encoded_issuer = utf8_percent_encode(issuer, LABEL_ENCODE_SET).to_string();
            let _ = write!(uri, "&issuer={encoded_issuer}");
        }
    }

    let algorithm_str = match entry.algorithm {
        Algorithm::Sha1 => "SHA1",
        Algorithm::Sha256 => "SHA256",
        Algorithm::Sha512 => "SHA512",
    };
    let _ = write!(uri, "&algorithm={algorithm_str}");
    let _ = write!(uri, "&digits={}", entry.digits);

    match entry.otp_type {
        OtpType::Totp => {
            if let Some(period) = entry.period_secs {
                let _ = write!(uri, "&period={period}");
            }
        }
        OtpType::Hotp => {
            if let Some(counter) = entry.counter {
                let _ = write!(uri, "&counter={counter}");
            }
        }
    }

    for (key, value) in &entry.extra_params {
        let encoded_key = utf8_percent_encode(key, LABEL_ENCODE_SET).to_string();
        let encoded_value = utf8_percent_encode(value, LABEL_ENCODE_SET).to_string();
        let _ = write!(uri, "&{encoded_key}={encoded_value}");
    }

    uri
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::strategy::Strategy;

    // ---- Base32 normalization (FR-AC-2): spaces, lower case, missing
    // padding, tested as three independent cases, plus a combined one. ---

    #[test]
    fn base32_accepts_embedded_spaces() {
        let with_spaces = decode_base32_secret("JBSW Y3DP EHPK 3PXP").unwrap();
        let canonical = decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(with_spaces, canonical);
    }

    #[test]
    fn base32_accepts_lower_case() {
        let lower = decode_base32_secret("jbswy3dpehpk3pxp").unwrap();
        let canonical = decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(lower, canonical);
    }

    #[test]
    fn base32_accepts_missing_padding() {
        // "hello world" (11 bytes) base32-encodes to 18 chars + "======".
        let padded = data_encoding::BASE32.encode(b"hello world");
        let unpadded = padded.trim_end_matches('=');
        assert_eq!(decode_base32_secret(unpadded).unwrap(), b"hello world");
        assert_eq!(decode_base32_secret(&padded).unwrap(), b"hello world");
    }

    #[test]
    fn base32_accepts_all_three_combined() {
        let padded = data_encoding::BASE32.encode(b"hello world");
        let mangled = padded
            .trim_end_matches('=')
            .to_ascii_lowercase()
            .chars()
            .enumerate()
            .map(|(i, c)| if i > 0 && i % 4 == 0 { format!(" {c}") } else { c.to_string() })
            .collect::<String>();
        assert_eq!(decode_base32_secret(&mangled).unwrap(), b"hello world");
    }

    #[test]
    fn base32_rejects_invalid_characters() {
        let err = decode_base32_secret("not-valid-base32-!!!").unwrap_err();
        assert!(matches!(err, UriError::InvalidSecret(_)));
    }

    #[test]
    fn base32_rejects_empty_secret() {
        assert_eq!(decode_base32_secret(""), Err(UriError::EmptySecret));
        assert_eq!(decode_base32_secret("   "), Err(UriError::EmptySecret));
    }

    // ---- otpauth:// parsing: happy paths -------------------------------

    #[test]
    fn parses_minimal_totp_uri() {
        let draft =
            parse_otpauth("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP")
                .unwrap();
        assert_eq!(draft.otp_type, OtpType::Totp);
        assert_eq!(draft.issuer, Some("Example".to_string()));
        assert_eq!(draft.account, "alice@example.com");
        assert_eq!(draft.secret, decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap());
        assert_eq!(draft.algorithm, Algorithm::Sha1);
        assert_eq!(draft.digits, 6);
        assert_eq!(draft.period_secs, Some(30));
        assert_eq!(draft.counter, None);
    }

    #[test]
    fn parses_full_totp_uri_with_all_parameters() {
        let draft = parse_otpauth(
            "otpauth://totp/Example%20Co:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Co&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(draft.issuer, Some("Example Co".to_string()));
        assert_eq!(draft.account, "alice@example.com");
        assert_eq!(draft.algorithm, Algorithm::Sha256);
        assert_eq!(draft.digits, 8);
        assert_eq!(draft.period_secs, Some(60));
    }

    #[test]
    fn parses_hotp_uri_with_counter() {
        let draft = parse_otpauth(
            "otpauth://hotp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&counter=5",
        )
        .unwrap();
        assert_eq!(draft.otp_type, OtpType::Hotp);
        assert_eq!(draft.counter, Some(5));
        assert_eq!(draft.period_secs, None);
    }

    #[test]
    fn label_without_issuer_prefix_uses_query_issuer() {
        let draft =
            parse_otpauth("otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
                .unwrap();
        assert_eq!(draft.issuer, Some("Example".to_string()));
        assert_eq!(draft.account, "alice@example.com");
    }

    #[test]
    fn query_issuer_wins_over_label_prefix_when_both_present_and_differ() {
        let draft = parse_otpauth(
            "otpauth://totp/LabelIssuer:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=QueryIssuer",
        )
        .unwrap();
        assert_eq!(draft.issuer, Some("QueryIssuer".to_string()));
    }

    #[test]
    fn unknown_query_parameters_are_preserved() {
        let draft = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&lock=true",
        )
        .unwrap();
        assert_eq!(
            draft.extra_params,
            vec![("lock".to_string(), "true".to_string())]
        );
    }

    // ---- otpauth:// parsing: rejections, never panics ------------------

    #[test]
    fn rejects_foreign_scheme() {
        let err = parse_otpauth("https://example.com/totp/Example:alice?secret=AAAA").unwrap_err();
        assert!(matches!(err, UriError::WrongScheme(ref s) if s == "https"));
    }

    #[test]
    fn rejects_garbage_input_without_panicking() {
        let samples = [
            "",
            "not a uri at all",
            "otpauth://",
            "otpauth:///",
            "otpauth://totp/",
            "otpauth://totp/Example:alice",
            "otpauth://totp/Example:alice?secret=not-valid-base32!!!",
            "otpauth://weird-type/Example:alice?secret=JBSWY3DPEHPK3PXP",
            "otpauth-migration://offline?data=abc",
            "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP",
        ];
        for sample in samples {
            // The only assertion that matters here is "does not panic";
            // every one of these is expected to be an `Err`.
            let result = parse_otpauth(sample);
            assert!(result.is_err(), "expected rejection for {sample:?}");
        }
    }

    #[test]
    fn rejects_missing_secret() {
        let err = parse_otpauth("otpauth://totp/Example:alice@example.com").unwrap_err();
        assert_eq!(err, UriError::MissingSecret);
    }

    #[test]
    fn rejects_hotp_without_counter() {
        let err = parse_otpauth("otpauth://hotp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP")
            .unwrap_err();
        assert_eq!(err, UriError::MissingCounter);
    }

    #[test]
    fn rejects_digits_out_of_range() {
        let err = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&digits=9",
        )
        .unwrap_err();
        assert_eq!(err, UriError::DigitsOutOfRange(9));
    }

    #[test]
    fn rejects_period_out_of_range() {
        let err = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&period=301",
        )
        .unwrap_err();
        assert_eq!(err, UriError::PeriodOutOfRange(301));
    }

    #[test]
    fn rejects_unknown_algorithm() {
        let err = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
        )
        .unwrap_err();
        assert_eq!(err, UriError::InvalidAlgorithm("MD5".to_string()));
    }

    // ---- Round-trip: parse -> serialize -> parse, semantic equivalence -

    #[test]
    fn round_trips_totp_entry() {
        let original = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        let serialized = to_otpauth_uri(&original);
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn round_trips_hotp_entry() {
        let original = parse_otpauth(
            "otpauth://hotp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&counter=42",
        )
        .unwrap();
        let serialized = to_otpauth_uri(&original);
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn round_trips_entry_without_issuer() {
        let original =
            parse_otpauth("otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP").unwrap();
        let serialized = to_otpauth_uri(&original);
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn round_trips_unknown_query_parameters() {
        let original = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&lock=true&foo=bar",
        )
        .unwrap();
        let serialized = to_otpauth_uri(&original);
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    // ---- Property-based round trip -------------------------------------

    proptest::proptest! {
        #[test]
        fn roundtrip_is_semantically_stable(
            issuer in proptest::option::of("[A-Za-z0-9 ]{1,16}"),
            // Excludes "." and ".." (via the `prop_filter` below applied at
            // use): a label of exactly "." or ".." cannot round-trip
            // through *any* otpauth:// URI, because the WHATWG URL spec
            // that the `url` crate implements collapses a path segment of
            // ".", "%2e", or "%2E" as a dot-segment regardless of encoding
            // (see the comment on `to_otpauth_uri`) — this is a URI format
            // limitation shared by every standard-URL-based consumer, not
            // a bug in this crate, so it's out of scope for this property.
            account in "[A-Za-z0-9@._-]{1,24}".prop_filter(
                "account must not be exactly \".\" or \"..\" (unrepresentable in otpauth:// — see to_otpauth_uri)",
                |s| s != "." && s != "..",
            ),
            secret_len in 10usize..40,
            digits in otp::MIN_DIGITS..=otp::MAX_DIGITS,
            is_totp in proptest::bool::ANY,
            period in otp::MIN_PERIOD_SECS..=otp::MAX_PERIOD_SECS,
            counter in 0u64..1_000_000,
            algo_idx in 0u8..3,
        ) {
            let secret: Vec<u8> = (0..secret_len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(7)).collect();
            let algorithm = match algo_idx {
                0 => Algorithm::Sha1,
                1 => Algorithm::Sha256,
                _ => Algorithm::Sha512,
            };
            let entry = EntryDraft {
                otp_type: if is_totp { OtpType::Totp } else { OtpType::Hotp },
                issuer: issuer.filter(|s| !s.trim().is_empty()),
                account,
                secret,
                algorithm,
                digits,
                period_secs: if is_totp { Some(period) } else { None },
                counter: if is_totp { None } else { Some(counter) },
                extra_params: Vec::new(),
            };

            let serialized = to_otpauth_uri(&entry);
            let reparsed = parse_otpauth(&serialized).unwrap();
            proptest::prop_assert_eq!(entry, reparsed);
        }

        #[test]
        fn parser_never_panics_on_arbitrary_text(input in ".*") {
            // The only property under test is "doesn't panic" — failures
            // from `.unwrap()` inside `parse_otpauth` would abort the test
            // process, which proptest would report as a failing run.
            let _ = parse_otpauth(&input);
        }
    }
}
