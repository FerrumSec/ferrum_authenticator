//! Parsing and manual-entry validation for the Add-by-QR and Add-by-hand
//! flows (FR-AC-1, FR-AC-2, FR-AC-5).
//!
//! This module is a thin UniFFI-shaped wrapper around `uri::parse_otpauth`
//! and `uri`'s Base32/range validation — per invariant I3, this is the only
//! place a shell can get an `otpauth://` string or hand-typed fields turned
//! into a confirmable draft, and this module does not reimplement any of
//! that parsing/validation itself. [`validate_manual_entry`] in particular
//! builds a synthetic `otpauth://` query string from its arguments and
//! hands it straight to `uri::parse_otpauth`, so manual entry and QR entry
//! share exactly one validation path rather than two that could drift.

use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};

/// Characters escaped when assembling the synthetic `otpauth://` URI that
/// [`validate_manual_entry`] feeds into `uri::parse_otpauth`. Broader than
/// `uri`'s own serialization encode set (that crate controls its own
/// output; this one only needs to survive `url`'s parser without losing or
/// corrupting user-typed text) — in particular `%` is escaped so a literal
/// percent sign in, say, an account name isn't mistaken for the start of a
/// percent-escape, and `+` is escaped because `url::Url::query_pairs()`
/// decodes it as a space (form-urlencoding convention), not literally.
const MANUAL_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b'/')
    .add(b'?')
    .add(b'#')
    .add(b' ')
    .add(b':')
    .add(b'&')
    .add(b'=')
    .add(b'%')
    .add(b'+');

/// Which RFC the entry's code generation follows. Mirrors `uri::OtpType`/
/// `vault::EntryType`, which can't themselves cross the UniFFI boundary
/// (uniffi records/enums must be defined in this crate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOtpType {
    Totp,
    Hotp,
}

/// The HMAC hash algorithm backing a code. Mirrors `otp::Algorithm`/
/// `vault::Algorithm` for the same reason as [`FfiOtpType`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl From<otp::Algorithm> for FfiAlgorithm {
    fn from(a: otp::Algorithm) -> Self {
        match a {
            otp::Algorithm::Sha1 => FfiAlgorithm::Sha1,
            otp::Algorithm::Sha256 => FfiAlgorithm::Sha256,
            otp::Algorithm::Sha512 => FfiAlgorithm::Sha512,
        }
    }
}

impl From<FfiAlgorithm> for otp::Algorithm {
    fn from(a: FfiAlgorithm) -> Self {
        match a {
            FfiAlgorithm::Sha1 => otp::Algorithm::Sha1,
            FfiAlgorithm::Sha256 => otp::Algorithm::Sha256,
            FfiAlgorithm::Sha512 => otp::Algorithm::Sha512,
        }
    }
}

impl From<FfiAlgorithm> for vault::Algorithm {
    fn from(a: FfiAlgorithm) -> Self {
        match a {
            FfiAlgorithm::Sha1 => vault::Algorithm::Sha1,
            FfiAlgorithm::Sha256 => vault::Algorithm::Sha256,
            FfiAlgorithm::Sha512 => vault::Algorithm::Sha512,
        }
    }
}

impl From<vault::Algorithm> for FfiAlgorithm {
    fn from(a: vault::Algorithm) -> Self {
        match a {
            vault::Algorithm::Sha1 => FfiAlgorithm::Sha1,
            vault::Algorithm::Sha256 => FfiAlgorithm::Sha256,
            vault::Algorithm::Sha512 => FfiAlgorithm::Sha512,
        }
    }
}

impl From<uri::OtpType> for FfiOtpType {
    fn from(t: uri::OtpType) -> Self {
        match t {
            uri::OtpType::Totp => FfiOtpType::Totp,
            uri::OtpType::Hotp => FfiOtpType::Hotp,
        }
    }
}

impl From<FfiOtpType> for vault::EntryType {
    fn from(t: FfiOtpType) -> Self {
        match t {
            FfiOtpType::Totp => vault::EntryType::Totp,
            FfiOtpType::Hotp => vault::EntryType::Hotp,
        }
    }
}

impl From<vault::EntryType> for FfiOtpType {
    fn from(t: vault::EntryType) -> Self {
        match t {
            vault::EntryType::Totp => FfiOtpType::Totp,
            vault::EntryType::Hotp => FfiOtpType::Hotp,
        }
    }
}

/// A parsed-but-not-yet-saved entry, shown on the Confirm-entry screen
/// (FR-AC-5) before `VaultHandle::add_entry` writes anything.
///
/// `secret_base32` is always the canonical form (upper-case, unpadded)
/// regardless of how the original text was spaced/cased/padded — both
/// [`parse_otpauth`] and [`validate_manual_entry`] normalize through
/// `uri::decode_base32_secret`/`uri::encode_base32_secret` before this
/// struct is built, so a shell never has to re-normalize it itself.
///
/// This intentionally drops `uri::EntryDraft::extra_params`: those are
/// otpauth-URI-level round-trip bookkeeping (for re-serializing a URI on
/// export/show-as-QR, neither of which S3 implements), not part of the
/// vault's own `Entry` shape — nothing in `FORMAT.md` has a place to put
/// them, so carrying them across this boundary would just be dead weight a
/// shell has no legitimate use for.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEntryDraft {
    pub otp_type: FfiOtpType,
    pub issuer: Option<String>,
    pub account: String,
    pub secret_base32: String,
    pub algorithm: FfiAlgorithm,
    pub digits: u32,
    /// Set for [`FfiOtpType::Totp`]; `None` for [`FfiOtpType::Hotp`].
    pub period_secs: Option<u64>,
    /// Set for [`FfiOtpType::Hotp`]; `None` for [`FfiOtpType::Totp`].
    pub counter: Option<u64>,
}

impl From<uri::EntryDraft> for FfiEntryDraft {
    fn from(d: uri::EntryDraft) -> Self {
        FfiEntryDraft {
            otp_type: d.otp_type.into(),
            issuer: d.issuer,
            account: d.account,
            secret_base32: uri::encode_base32_secret(&d.secret),
            algorithm: d.algorithm.into(),
            digits: d.digits,
            period_secs: d.period_secs,
            counter: d.counter,
        }
    }
}

/// A saved vault entry, as shown on the Code list screen (FR-CD-1).
///
/// Deliberately has no `secret` field: once an entry is saved, nothing in
/// S3's screens needs the raw secret again (code generation happens inside
/// `VaultHandle::current_code`, in Rust) — per invariant I2, a seed should
/// cross this boundary only on add, import, export, or show-as-QR, so it
/// has no business being handed back out on every list refresh.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEntry {
    /// UUID text (`Uuid::to_string()`); opaque to the shell beyond passing
    /// it back to `VaultHandle::current_code`.
    pub id: String,
    pub otp_type: FfiOtpType,
    pub issuer: Option<String>,
    pub account: String,
    pub algorithm: FfiAlgorithm,
    pub digits: u32,
    pub period_secs: Option<u64>,
    pub counter: Option<u64>,
    pub note: Option<String>,
    pub favorite: bool,
    pub sort: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<&vault::Entry> for FfiEntry {
    fn from(e: &vault::Entry) -> Self {
        FfiEntry {
            id: e.id.to_string(),
            otp_type: e.entry_type.into(),
            issuer: e.issuer.clone(),
            account: e.account.clone(),
            algorithm: e.algorithm.into(),
            digits: e.digits,
            period_secs: e.period,
            counter: e.counter,
            note: e.note.clone(),
            favorite: e.favorite,
            sort: e.sort,
            created_at: e.created_at,
            updated_at: e.updated_at,
        }
    }
}

/// Everything that can go wrong turning user/QR input into an
/// [`FfiEntryDraft`]. A 1:1 mapping of `uri::UriError`'s variants — kept as
/// a separate type (rather than exposing `uri::UriError` itself across the
/// boundary) so this crate's FFI surface doesn't leak an internal crate's
/// error type directly, per this crate's own design rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiParseError {
    #[error("not a valid URI: {0}")]
    Malformed(String),
    #[error("expected scheme \"otpauth\", got {0:?}")]
    WrongScheme(String),
    #[error("unsupported otpauth type {0:?} (expected \"totp\" or \"hotp\")")]
    UnsupportedType(String),
    #[error("missing or empty label")]
    MissingLabel,
    #[error("missing required secret")]
    MissingSecret,
    #[error("invalid Base32 secret: {0}")]
    InvalidSecret(String),
    #[error("empty secret")]
    EmptySecret,
    #[error("invalid algorithm {0:?} (expected SHA1, SHA256, or SHA512)")]
    InvalidAlgorithm(String),
    #[error("invalid digits value {0:?}")]
    InvalidDigitsValue(String),
    #[error("digits must be between 6 and 8, got {0}")]
    DigitsOutOfRange(u32),
    #[error("invalid period value {0:?}")]
    InvalidPeriodValue(String),
    #[error("period must be between 15 and 300 seconds, got {0}")]
    PeriodOutOfRange(u64),
    #[error("hotp entries require a counter")]
    MissingCounter,
    #[error("invalid counter value {0:?}")]
    InvalidCounterValue(String),
}

impl From<uri::UriError> for FfiParseError {
    fn from(err: uri::UriError) -> Self {
        match err {
            uri::UriError::Malformed(s) => FfiParseError::Malformed(s),
            uri::UriError::WrongScheme(s) => FfiParseError::WrongScheme(s),
            uri::UriError::UnsupportedType(s) => FfiParseError::UnsupportedType(s),
            uri::UriError::MissingLabel => FfiParseError::MissingLabel,
            uri::UriError::MissingSecret => FfiParseError::MissingSecret,
            uri::UriError::InvalidSecret(s) => FfiParseError::InvalidSecret(s),
            uri::UriError::EmptySecret => FfiParseError::EmptySecret,
            uri::UriError::InvalidAlgorithm(s) => FfiParseError::InvalidAlgorithm(s),
            uri::UriError::InvalidDigitsValue(s) => FfiParseError::InvalidDigitsValue(s),
            uri::UriError::DigitsOutOfRange(n) => FfiParseError::DigitsOutOfRange(n),
            uri::UriError::InvalidPeriodValue(s) => FfiParseError::InvalidPeriodValue(s),
            uri::UriError::PeriodOutOfRange(n) => FfiParseError::PeriodOutOfRange(n),
            uri::UriError::MissingCounter => FfiParseError::MissingCounter,
            uri::UriError::InvalidCounterValue(s) => FfiParseError::InvalidCounterValue(s),
        }
    }
}

/// Parses a scanned/typed `otpauth://` URI into a confirmable draft
/// (FR-AC-1). The only thing the QR-scan shell code is allowed to do with
/// the raw scanned string — it must not inspect or parse it itself
/// (invariant I3).
#[uniffi::export]
pub fn parse_otpauth(uri: String) -> Result<FfiEntryDraft, FfiParseError> {
    let draft = uri::parse_otpauth(&uri)?;
    Ok(draft.into())
}

/// Validates hand-typed Add-by-hand fields (FR-AC-2) into the same kind of
/// confirmable draft [`parse_otpauth`] produces.
///
/// Implementation note: this assembles a synthetic `otpauth://` URI from
/// its arguments and calls `uri::parse_otpauth` on it, rather than
/// re-implementing Base32 normalization or digit/period range checks here.
/// That keeps manual entry and QR entry on exactly one validation path
/// (`uri::parse_otpauth`'s), so the two can never silently drift apart on
/// what counts as valid.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn validate_manual_entry(
    otp_type: FfiOtpType,
    issuer: Option<String>,
    account: String,
    secret_base32: String,
    algorithm: FfiAlgorithm,
    digits: u32,
    period_secs: Option<u64>,
    counter: Option<u64>,
) -> Result<FfiEntryDraft, FfiParseError> {
    let uri_text = build_manual_otpauth_uri(
        otp_type,
        issuer.as_deref(),
        &account,
        &secret_base32,
        algorithm,
        digits,
        period_secs,
        counter,
    );
    let draft = uri::parse_otpauth(&uri_text)?;
    Ok(draft.into())
}

#[allow(clippy::too_many_arguments)] // mirrors validate_manual_entry's own argument list
fn build_manual_otpauth_uri(
    otp_type: FfiOtpType,
    issuer: Option<&str>,
    account: &str,
    secret_base32: &str,
    algorithm: FfiAlgorithm,
    digits: u32,
    period_secs: Option<u64>,
    counter: Option<u64>,
) -> String {
    let host = match otp_type {
        FfiOtpType::Totp => "totp",
        FfiOtpType::Hotp => "hotp",
    };
    let label = match issuer {
        Some(i) if !i.is_empty() => format!("{i}:{account}"),
        _ => account.to_string(),
    };
    let encoded_label = utf8_percent_encode(&label, MANUAL_ENCODE_SET).to_string();
    let encoded_secret = utf8_percent_encode(secret_base32, MANUAL_ENCODE_SET).to_string();

    let mut out = format!("otpauth://{host}/{encoded_label}?secret={encoded_secret}");

    if let Some(i) = issuer {
        if !i.is_empty() {
            let encoded_issuer = utf8_percent_encode(i, MANUAL_ENCODE_SET).to_string();
            out.push_str(&format!("&issuer={encoded_issuer}"));
        }
    }

    let algorithm_str = match algorithm {
        FfiAlgorithm::Sha1 => "SHA1",
        FfiAlgorithm::Sha256 => "SHA256",
        FfiAlgorithm::Sha512 => "SHA512",
    };
    out.push_str(&format!("&algorithm={algorithm_str}"));
    out.push_str(&format!("&digits={digits}"));

    match otp_type {
        FfiOtpType::Totp => {
            if let Some(period) = period_secs {
                out.push_str(&format!("&period={period}"));
            }
        }
        FfiOtpType::Hotp => {
            if let Some(counter) = counter {
                out.push_str(&format!("&counter={counter}"));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- parse_otpauth: success and failure, through the ffi wrapper ---

    #[test]
    fn parse_otpauth_wraps_a_valid_totp_uri() {
        let draft = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
                .to_string(),
        )
        .unwrap();
        assert_eq!(draft.otp_type, FfiOtpType::Totp);
        assert_eq!(draft.issuer, Some("Example".to_string()));
        assert_eq!(draft.account, "alice@example.com");
        assert_eq!(draft.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(draft.algorithm, FfiAlgorithm::Sha1);
        assert_eq!(draft.digits, 6);
        assert_eq!(draft.period_secs, Some(30));
        assert_eq!(draft.counter, None);
    }

    #[test]
    fn parse_otpauth_rejects_a_foreign_scheme() {
        let err = parse_otpauth("https://example.com/totp?secret=AAAA".to_string()).unwrap_err();
        assert!(matches!(err, FfiParseError::WrongScheme(s) if s == "https"));
    }

    #[test]
    fn parse_otpauth_rejects_garbage_without_panicking() {
        for sample in ["", "not a uri", "otpauth://", "otpauth://totp/"] {
            assert!(parse_otpauth(sample.to_string()).is_err());
        }
    }

    #[test]
    fn parse_otpauth_rejects_invalid_base32() {
        let err = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=not-valid-base32!!!".to_string(),
        )
        .unwrap_err();
        assert!(matches!(err, FfiParseError::InvalidSecret(_)));
    }

    // ---- validate_manual_entry: success, reusing uri's normalization ---

    #[test]
    fn validate_manual_entry_accepts_spaced_lowercase_unpadded_secret() {
        let draft = validate_manual_entry(
            FfiOtpType::Totp,
            Some("Example".to_string()),
            "alice@example.com".to_string(),
            "jbsw y3dp ehpk 3pxp".to_string(),
            FfiAlgorithm::Sha1,
            6,
            Some(30),
            None,
        )
        .unwrap();
        // Normalized to canonical upper-case, unpadded Base32.
        assert_eq!(draft.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(draft.issuer, Some("Example".to_string()));
        assert_eq!(draft.account, "alice@example.com");
    }

    #[test]
    fn validate_manual_entry_defaults_totp_period_when_absent() {
        let draft = validate_manual_entry(
            FfiOtpType::Totp,
            None,
            "alice@example.com".to_string(),
            "JBSWY3DPEHPK3PXP".to_string(),
            FfiAlgorithm::Sha1,
            6,
            None,
            None,
        )
        .unwrap();
        assert_eq!(draft.period_secs, Some(30));
    }

    #[test]
    fn validate_manual_entry_accepts_hotp_with_counter() {
        let draft = validate_manual_entry(
            FfiOtpType::Hotp,
            Some("Example".to_string()),
            "alice@example.com".to_string(),
            "JBSWY3DPEHPK3PXP".to_string(),
            FfiAlgorithm::Sha256,
            8,
            None,
            Some(42),
        )
        .unwrap();
        assert_eq!(draft.otp_type, FfiOtpType::Hotp);
        assert_eq!(draft.algorithm, FfiAlgorithm::Sha256);
        assert_eq!(draft.digits, 8);
        assert_eq!(draft.counter, Some(42));
        assert_eq!(draft.period_secs, None);
    }

    // ---- validate_manual_entry: rejections, reusing uri's range checks --

    #[test]
    fn validate_manual_entry_rejects_invalid_base32_secret() {
        let err = validate_manual_entry(
            FfiOtpType::Totp,
            None,
            "alice@example.com".to_string(),
            "not valid base32 at all!!".to_string(),
            FfiAlgorithm::Sha1,
            6,
            Some(30),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, FfiParseError::InvalidSecret(_)));
    }

    #[test]
    fn validate_manual_entry_rejects_empty_secret() {
        let err = validate_manual_entry(
            FfiOtpType::Totp,
            None,
            "alice@example.com".to_string(),
            "   ".to_string(),
            FfiAlgorithm::Sha1,
            6,
            Some(30),
            None,
        )
        .unwrap_err();
        assert_eq!(err, FfiParseError::EmptySecret);
    }

    #[test]
    fn validate_manual_entry_rejects_digits_out_of_range() {
        let err = validate_manual_entry(
            FfiOtpType::Totp,
            None,
            "alice@example.com".to_string(),
            "JBSWY3DPEHPK3PXP".to_string(),
            FfiAlgorithm::Sha1,
            9,
            Some(30),
            None,
        )
        .unwrap_err();
        assert_eq!(err, FfiParseError::DigitsOutOfRange(9));
    }

    #[test]
    fn validate_manual_entry_rejects_period_out_of_range() {
        let err = validate_manual_entry(
            FfiOtpType::Totp,
            None,
            "alice@example.com".to_string(),
            "JBSWY3DPEHPK3PXP".to_string(),
            FfiAlgorithm::Sha1,
            6,
            Some(301),
            None,
        )
        .unwrap_err();
        assert_eq!(err, FfiParseError::PeriodOutOfRange(301));
    }

    #[test]
    fn validate_manual_entry_rejects_hotp_without_counter() {
        let err = validate_manual_entry(
            FfiOtpType::Hotp,
            None,
            "alice@example.com".to_string(),
            "JBSWY3DPEHPK3PXP".to_string(),
            FfiAlgorithm::Sha1,
            6,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err, FfiParseError::MissingCounter);
    }

    #[test]
    fn validate_manual_entry_handles_account_with_special_characters() {
        // Characters that would otherwise be misinterpreted by a URL
        // parser (`&`, `=`, `%`, `+`, a literal space) must survive the
        // synthetic-URI round trip unchanged.
        let draft = validate_manual_entry(
            FfiOtpType::Totp,
            Some("Issuer & Co".to_string()),
            "alice+test@example.com".to_string(),
            "JBSWY3DPEHPK3PXP".to_string(),
            FfiAlgorithm::Sha1,
            6,
            Some(30),
            None,
        )
        .unwrap();
        assert_eq!(draft.issuer, Some("Issuer & Co".to_string()));
        assert_eq!(draft.account, "alice+test@example.com");
    }
}
