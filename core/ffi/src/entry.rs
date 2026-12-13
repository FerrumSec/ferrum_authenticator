//! Parsing and manual-entry validation for the Add-by-QR and Add-by-hand
//! flows (FR-AC-1, FR-AC-2, FR-AC-5).
//!
//! This module is a thin UniFFI-shaped wrapper around `uri::parse_otpauth`
//! and `uri`'s Base32/range validation — per invariant I3, this is the only
//! place a shell can get an `otpauth://` string or hand-typed fields turned
//! into a confirmable draft, and this module does not reimplement any of
//! that parsing/validation itself. [`validate_manual_entry`] in particular
//! builds a synthetic `otpauth://` query string from the typed secret,
//! algorithm, digits and period/counter and hands it straight to
//! `uri::parse_otpauth`, so manual entry and QR entry share exactly one
//! validation path for those rather than two that could drift. The typed
//! issuer and account are *not* sent through a link: they are names, there
//! is nothing in them to validate beyond "the account is not blank", and
//! they are stored exactly as typed.

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

/// Characters escaped in the one piece of user-typed text that goes into
/// the synthetic `otpauth://` URI [`validate_manual_entry`] feeds into
/// `uri::parse_otpauth` — the secret. Everything that is not a letter or a
/// digit, so nothing typed into the secret field can be read as link syntax
/// (`&`, `=`, `#`, …), as the start of a percent-escape (`%`), or as a
/// space (`+`, which `url::Url::query_pairs()` decodes as one). What the
/// user typed reaches `uri`'s Base32 normalization character for
/// character.
const MANUAL_ENCODE_SET: &AsciiSet = NON_ALPHANUMERIC;

/// The label of the synthetic URI. Never shown and never stored — the
/// draft's issuer and account come from the caller's own arguments — it is
/// only there because a link needs a label to parse.
const MANUAL_PLACEHOLDER_LABEL: &str = "manual";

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
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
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

// `{:?}` of a draft shows everything but the secret. The record has to hold
// the secret as a plain `String` — that is how it crosses to the shell — so
// this is written by hand instead of derived: a draft printed in a test
// failure, a panic message or a log line must not print the seed (I2).
impl std::fmt::Debug for FfiEntryDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiEntryDraft")
            .field("otp_type", &self.otp_type)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret_base32", &crate::Redacted)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("counter", &self.counter)
            .finish()
    }
}

impl From<uri::EntryDraft> for FfiEntryDraft {
    fn from(d: uri::EntryDraft) -> Self {
        FfiEntryDraft {
            otp_type: d.otp_type.into(),
            issuer: d.issuer,
            account: d.account,
            // Handed to the shell (the Confirm-entry screen passes it back
            // to `add_entry`): from here it is the shell's to clear. The
            // draft's own bytes are wiped as `d` is dropped.
            secret_base32: uri::encode_base32_secret(d.secret.expose()).release(),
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
///
/// **Nothing in an `FfiParseError` is taken from the input** — what was
/// scanned or typed may be a secret, whatever field it was put in. The
/// `String` payloads are the interface's shape; what is in them:
///
/// - `Malformed`, `InvalidSecret`: a reason written in the core — fixed
///   text, and for a secret the position of what is wrong with it.
///   `Malformed` is also what a link or a typed entry with an issuer or an
///   account name over 255 characters, or a secret over 640 bytes, is
///   refused with (`FORMAT.md` §3a), each with its own fixed text;
/// - `WrongScheme`, `UnsupportedType`, `InvalidAlgorithm`,
///   `InvalidDigitsValue`, `InvalidPeriodValue`, `InvalidCounterValue`:
///   **always empty**. They used to hold what the link had in that place —
///   and text shaped `SECRET:label` is a link whose scheme is the secret;
/// - the two numbers: what the link said, up to 100,000, and that for
///   anything larger.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiParseError {
    #[error("not a valid URI: {0}")]
    Malformed(String),
    #[error("not an otpauth:// link")]
    WrongScheme(String),
    #[error("unsupported otpauth type (expected \"totp\" or \"hotp\")")]
    UnsupportedType(String),
    #[error("missing or empty label")]
    MissingLabel,
    #[error("missing required secret")]
    MissingSecret,
    #[error("invalid Base32 secret: {0}")]
    InvalidSecret(String),
    #[error("empty secret")]
    EmptySecret,
    #[error("unsupported algorithm (expected SHA1, SHA256, or SHA512)")]
    InvalidAlgorithm(String),
    #[error("the digits value is not a number")]
    InvalidDigitsValue(String),
    #[error("digits must be between 6 and 8, got {}", uri::ReportedNumber(u64::from(*.0)))]
    DigitsOutOfRange(u32),
    #[error("the period value is not a number")]
    InvalidPeriodValue(String),
    #[error("period must be between 15 and 300 seconds, got {}", uri::ReportedNumber(*.0))]
    PeriodOutOfRange(u64),
    #[error("hotp entries require a counter")]
    MissingCounter,
    #[error("the counter value is not a number")]
    InvalidCounterValue(String),
}

// `uri::UriError` itself cannot hold input (its payloads are `&'static str`,
// positions and numbers bounded by `uri::REPORTED_NUMBER_CAP`), so there is
// nothing here to pass on by mistake.

impl From<uri::UriError> for FfiParseError {
    fn from(err: uri::UriError) -> Self {
        match err {
            uri::UriError::Malformed(why) => FfiParseError::Malformed(why.to_string()),
            // There is no variant of its own for this at the interface; the
            // text names the parameter, from `uri`'s fixed list.
            uri::UriError::RepeatedParameter(name) => {
                FfiParseError::Malformed(uri::UriError::RepeatedParameter(name).to_string())
            }
            uri::UriError::WrongScheme => FfiParseError::WrongScheme(String::new()),
            uri::UriError::UnsupportedType => FfiParseError::UnsupportedType(String::new()),
            uri::UriError::MissingLabel => FfiParseError::MissingLabel,
            uri::UriError::MissingSecret => FfiParseError::MissingSecret,
            uri::UriError::InvalidSecret(fault) => FfiParseError::InvalidSecret(fault.to_string()),
            uri::UriError::EmptySecret => FfiParseError::EmptySecret,
            uri::UriError::InvalidAlgorithm => FfiParseError::InvalidAlgorithm(String::new()),
            uri::UriError::InvalidDigitsValue => FfiParseError::InvalidDigitsValue(String::new()),
            uri::UriError::DigitsOutOfRange(n) => FfiParseError::DigitsOutOfRange(n),
            uri::UriError::InvalidPeriodValue => FfiParseError::InvalidPeriodValue(String::new()),
            uri::UriError::PeriodOutOfRange(n) => FfiParseError::PeriodOutOfRange(n),
            uri::UriError::MissingCounter => FfiParseError::MissingCounter,
            uri::UriError::InvalidCounterValue => FfiParseError::InvalidCounterValue(String::new()),
        }
    }
}

/// Parses a scanned/typed `otpauth://` URI into a confirmable draft
/// (FR-AC-1). The only thing the QR-scan shell code is allowed to do with
/// the raw scanned string — it must not inspect or parse it itself
/// (invariant I3).
///
/// A link whose issuer or account name is longer than an entry may have —
/// 255 characters each, a character being one Unicode scalar value — or
/// whose secret is longer than 640 bytes (1,024 Base32 characters), is
/// refused with [`FfiParseError::Malformed`] and a fixed text saying which
/// (`FORMAT.md` §3a). Nothing is cut to fit.
///
/// The core's copy of `uri` — which is a seed — is overwritten before this
/// returns.
#[uniffi::export]
pub fn parse_otpauth(uri: String) -> Result<FfiEntryDraft, FfiParseError> {
    // The link is a seed. The core's copy of it is wiped when this returns.
    let uri = crypto::SecretString::new(uri);
    let draft = uri::parse_otpauth(uri.expose())?;
    text_within_limits(draft.issuer.as_deref(), &draft.account, draft.secret.expose())?;
    Ok(draft.into())
}

/// The length limits of `FORMAT.md` §3a on what a draft carries — its two
/// names, and its secret (here as the bytes it decoded to: 640 of them are
/// the 1,024 characters it may be stored as) — as the error both ways of
/// making a draft report them with: the existing
/// [`FfiParseError::Malformed`], holding one of three fixed texts
/// (`vault::TextField::too_long`).
fn text_within_limits(issuer: Option<&str>, account: &str, secret: &[u8]) -> Result<(), FfiParseError> {
    match vault::draft_over_limit(issuer, account, secret) {
        None => Ok(()),
        Some(field) => Err(FfiParseError::Malformed(field.too_long().to_string())),
    }
}

/// Validates hand-typed Add-by-hand fields (FR-AC-2) into the same kind of
/// confirmable draft [`parse_otpauth`] produces.
///
/// The issuer and account come back exactly as they were passed in — every
/// character, surrounding spaces included. The one exception is an issuer
/// that is empty or only whitespace, which is "no issuer" (`None`). An
/// account that is empty or only whitespace is rejected with
/// [`FfiParseError::MissingLabel`], the same answer a link with no label
/// gets.
///
/// An issuer or an account name over 255 characters (a character being one
/// Unicode scalar value), or a secret of more than 640 bytes — 1,024 Base32
/// characters, however it was spaced or cased when typed — is refused with
/// [`FfiParseError::Malformed`] and a fixed text saying which (`FORMAT.md`
/// §3a). The names are checked first, before anything is done with the
/// secret. Nothing is cut to fit. A text field that admits at most 255
/// UTF-16 code units is always inside the limit for a name; a secret field
/// is inside its limit if it holds at most 1,024 characters that are
/// neither whitespace nor `=`.
///
/// The core's copy of `secret_base32` is overwritten before this returns.
///
/// Implementation note: the secret, algorithm, digits and period/counter
/// are checked by assembling a synthetic `otpauth://` URI from them and
/// calling `uri::parse_otpauth` on it, rather than re-implementing Base32
/// normalization or digit/period range checks here. That keeps manual entry
/// and QR entry on exactly one validation path (`uri::parse_otpauth`'s), so
/// the two can never silently drift apart on what counts as valid. The
/// issuer and account do not go through that link at all.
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
    // The core's copy of the secret as it was typed: wiped when this
    // returns, whichever way.
    let secret_base32 = crypto::SecretString::new(secret_base32);

    // Until 2026-12-11 the two names were joined into an `issuer:account`
    // label and read back out of it, which moved text from one field to the
    // other whenever the issuer contained a colon (issuer `Foo: Bar`,
    // account `carol` was stored as account `Bar:carol`). They no longer
    // pass through a link at all: only the secret, algorithm, digits and
    // period/counter go into the synthetic URI.
    if account.trim().is_empty() {
        return Err(FfiParseError::MissingLabel);
    }
    // The names first, before anything is done with the secret.
    text_within_limits(issuer.as_deref(), &account, &[])?;

    let uri_text = build_manual_otpauth_uri(otp_type, secret_base32.expose(), algorithm, digits, period_secs, counter);
    let parsed = uri::parse_otpauth(uri_text.expose())?;
    text_within_limits(None, "", parsed.secret.expose())?;
    let mut draft: FfiEntryDraft = parsed.into();

    // The names never went into `uri_text`; put the caller's own in place
    // of the placeholder label the parser read back.
    draft.issuer = issuer.filter(|issuer| !issuer.trim().is_empty());
    draft.account = account;
    Ok(draft)
}

/// How much room [`build_manual_otpauth_uri`] reserves besides the secret:
/// the scheme, type and label (`otpauth://totp/manual`, 21), `?secret=`
/// (8), `&algorithm=SHA512` (17), `&digits=` and a `u32` (18), `&period=`
/// or `&counter=` and a `u64` (29) — 93 at the very most.
const MANUAL_URI_FIXED_ROOM: usize = 128;

/// The synthetic link [`validate_manual_entry`] validates the typed secret
/// and parameters through. It carries no issuer and no account — only
/// [`MANUAL_PLACEHOLDER_LABEL`] where a label has to be.
///
/// The link holds the secret, so it is a [`crypto::SecretString`], and it
/// is written into a buffer reserved once at the most it can need (every
/// byte of the secret percent-encoded is three), so that the secret is not
/// left behind in a buffer that was outgrown.
fn build_manual_otpauth_uri(
    otp_type: FfiOtpType,
    secret_base32: &str,
    algorithm: FfiAlgorithm,
    digits: u32,
    period_secs: Option<u64>,
    counter: Option<u64>,
) -> crypto::SecretString {
    use std::fmt::Write as _;

    let host = match otp_type {
        FfiOtpType::Totp => "totp",
        FfiOtpType::Hotp => "hotp",
    };
    let algorithm_str = match algorithm {
        FfiAlgorithm::Sha1 => "SHA1",
        FfiAlgorithm::Sha256 => "SHA256",
        FfiAlgorithm::Sha512 => "SHA512",
    };

    let room = secret_base32.len().saturating_mul(3).saturating_add(MANUAL_URI_FIXED_ROOM);
    let mut link = crypto::SecretString::new(String::with_capacity(room));
    let out = link.expose_mut();

    // Writing into a `String` cannot fail.
    let _ = write!(out, "otpauth://{host}/{MANUAL_PLACEHOLDER_LABEL}?secret=");
    // Piece by piece, straight into the link: no encoded copy of the secret
    // on the side.
    for piece in utf8_percent_encode(secret_base32, MANUAL_ENCODE_SET) {
        out.push_str(piece);
    }
    let _ = write!(out, "&algorithm={algorithm_str}&digits={digits}");

    match otp_type {
        FfiOtpType::Totp => {
            if let Some(period) = period_secs {
                let _ = write!(out, "&period={period}");
            }
        }
        FfiOtpType::Hotp => {
            if let Some(counter) = counter {
                let _ = write!(out, "&counter={counter}");
            }
        }
    }

    link
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- The secret a shell passes in is wiped; the link made from it too

    #[test]
    fn the_manual_entry_link_is_a_secret_built_in_one_buffer_that_is_never_outgrown() {
        // The buffer is reserved once, for the worst case, before the
        // secret is written into it. Had the link outgrown it, the buffer
        // would have been replaced by a larger one (and the outgrown one,
        // holding the secret, freed as it was) — and its capacity would no
        // longer be what was reserved.
        type Case<'a> = (&'a str, FfiOtpType, u32, Option<u64>, Option<u64>);
        let long_secret = "A".repeat(4_096);
        let cases: [Case<'_>; 5] = [
            ("JBSWY3DPEHPK3PXP", FfiOtpType::Totp, 6, Some(30), None),
            ("", FfiOtpType::Totp, 6, None, None),
            // Every byte of it percent-encoded to three, and every number
            // as long as its type allows.
            ("!!!! !!!! !!!! !!!!", FfiOtpType::Hotp, u32::MAX, None, Some(u64::MAX)),
            ("\u{e9}\u{e9}\u{e9}", FfiOtpType::Totp, u32::MAX, Some(u64::MAX), None),
            (&long_secret, FfiOtpType::Hotp, 8, None, Some(0)),
        ];

        for (secret, otp_type, digits, period, counter) in cases {
            // (A compile error here if the link goes back to a plain
            // `String`.)
            let link: crypto::SecretString =
                build_manual_otpauth_uri(otp_type, secret, FfiAlgorithm::Sha512, digits, period, counter);
            assert_eq!(link.expose().capacity(), secret.len() * 3 + MANUAL_URI_FIXED_ROOM, "{secret:?}");
            assert!(link.expose().len() <= link.expose().capacity());
        }

        // The longest the fixed part can be is well inside the room kept
        // for it.
        let longest = build_manual_otpauth_uri(FfiOtpType::Hotp, "", FfiAlgorithm::Sha512, u32::MAX, None, Some(u64::MAX));
        assert_eq!(longest.expose().len(), 93);
        assert!(longest.expose().len() <= MANUAL_URI_FIXED_ROOM);
    }

    #[test]
    fn a_draft_handed_to_the_shell_carries_the_secret_and_the_cores_own_copy_was_a_wiping_type() {
        // What goes back to the shell is a plain record — it has to be —
        // and is the shell's to clear. What it was made from is not plain:
        // a compile error here if `uri::EntryDraft::secret` stops being the
        // wiping type.
        let parsed = uri::parse_otpauth("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        let _: &crypto::SecretBytes = &parsed.secret;
        let draft: FfiEntryDraft = parsed.into();
        assert_eq!(draft.secret_base32, "JBSWY3DPEHPK3PXP");
    }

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
        // What the link was instead is not said — the payload is empty.
        assert_eq!(err, FfiParseError::WrongScheme(String::new()));
    }

    // ---- Nothing that crosses to the shell repeats the input, and no record
    // ---- prints a secret

    /// A seed, as it might be pasted or scanned into the wrong place.
    const SEED: &str = "JBSWY3DPEHPK3PXP";
    /// A seed that happens to be all digits, so that it is a number
    /// wherever a number is expected.
    const NUMERIC_SEED: u64 = 2_345_672_345_672_345;

    /// Fails if `shown` contains either seed, or any six characters in a
    /// row of either, in any letter case.
    fn assert_nothing_of_the_seeds(case: &str, shown: &str) {
        let shown = shown.to_lowercase();
        for seed in [SEED.to_lowercase(), NUMERIC_SEED.to_string()] {
            for start in 0..=seed.len() - 6 {
                let piece = &seed[start..start + 6];
                assert!(!shown.contains(piece), "{case}: {shown:?} repeats {piece:?} of the input");
            }
        }
    }

    #[test]
    fn a_parse_error_repeats_nothing_of_a_link_with_a_seed_in_the_wrong_place() {
        let good = "otpauth://totp/Example:alice?secret=KRSXG5CTMVRXEZLU";
        let nothing = String::new;
        let cases: Vec<(String, FfiParseError)> = vec![
            // Not a link, or not this kind of link (the wrong type of thing
            // where a link goes).
            (SEED.to_string(), FfiParseError::Malformed("it could not be read as a link".to_string())),
            (format!("{SEED}:alice"), FfiParseError::WrongScheme(nothing())),
            (format!("{SEED}://totp/alice?secret={SEED}"), FfiParseError::WrongScheme(nothing())),
            (format!("otpauth://{SEED}/alice?secret=KRSXG5CTMVRXEZLU"), FfiParseError::UnsupportedType(nothing())),
            // A link with a malformed value.
            (format!("{good}&algorithm={SEED}"), FfiParseError::InvalidAlgorithm(nothing())),
            (format!("{good}&digits={SEED}"), FfiParseError::InvalidDigitsValue(nothing())),
            (format!("{good}&digits=234567234"), FfiParseError::DigitsOutOfRange(100_000)),
            (format!("{good}&period={SEED}"), FfiParseError::InvalidPeriodValue(nothing())),
            (format!("{good}&period={NUMERIC_SEED}"), FfiParseError::PeriodOutOfRange(100_000)),
            (
                format!("otpauth://hotp/alice?secret=KRSXG5CTMVRXEZLU&counter={SEED}"),
                FfiParseError::InvalidCounterValue(nothing()),
            ),
            (
                format!("otpauth://totp/alice?secret={}!", &SEED[..15]),
                FfiParseError::InvalidSecret("a character that is not Base32 at position 15".to_string()),
            ),
            (
                format!("{good}&secret={SEED}"),
                FfiParseError::Malformed("the \"secret\" parameter appears more than once".to_string()),
            ),
            (format!("otpauth://totp/{SEED}"), FfiParseError::MissingSecret),
            (
                format!("otpauth://totp/{SEED}%FF?secret={SEED}"),
                FfiParseError::Malformed("its label is not valid UTF-8".to_string()),
            ),
        ];

        for (link, expected) in cases {
            let error = parse_otpauth(link.clone()).expect_err(&link);
            assert_eq!(error, expected, "{link}");
            assert_nothing_of_the_seeds(&link, &format!("{error} | {error:?}"));
        }

        // The same for what is typed into Add by hand: the secret field is
        // where a seed is *meant* to go, and one that is a character off is
        // still not said back.
        let typed = |secret: &str, digits: u32, period: Option<u64>| {
            validate_manual_entry(
                FfiOtpType::Totp,
                Some("Example".to_string()),
                "alice".to_string(),
                secret.to_string(),
                FfiAlgorithm::Sha1,
                digits,
                period,
                None,
            )
        };
        for (what, result) in [
            ("a stray character", typed(&format!("{}!", &SEED[..15]), 6, Some(30))),
            ("one character too many", typed(&format!("{SEED}A"), 6, Some(30))),
            ("a link pasted into the secret field", typed(&format!("otpauth://totp/a?secret={SEED}"), 6, Some(30))),
            ("an ampersand and a second secret", typed(&format!("{SEED}&secret={SEED}"), 6, Some(30))),
            ("digits out of range", typed(SEED, 234_567_234, Some(30))),
            ("period out of range", typed(SEED, 6, Some(NUMERIC_SEED))),
        ] {
            let error = result.expect_err(what);
            assert_nothing_of_the_seeds(what, &format!("{error} | {error:?}"));
        }
    }

    #[test]
    fn a_draft_does_not_print_its_secret() {
        let draft = parse_otpauth(format!("otpauth://totp/Example:alice?secret={SEED}&issuer=Example")).unwrap();
        assert_eq!(draft.secret_base32, SEED, "the record does carry it — to the shell, which asked");

        for printed in [format!("{draft:?}"), format!("{draft:#?}"), format!("{:?}", Some(vec![draft.clone()]))] {
            assert!(printed.contains("secret_base32: <redacted>"), "{printed}");
            assert_nothing_of_the_seeds("a draft", &printed);
            // Everything else about the draft is still there.
            for kept in ["FfiEntryDraft", "Totp", "Example", "alice", "Sha1", "digits: 6", "period_secs: Some(", "counter: None"] {
                assert!(printed.contains(kept), "{kept:?} is missing from {printed}");
            }
        }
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

    // ---- Review fixes of 2026-12-11: names are stored as typed ----------

    fn manual(issuer: Option<&str>, account: &str) -> Result<FfiEntryDraft, FfiParseError> {
        validate_manual_entry(
            FfiOtpType::Totp,
            issuer.map(str::to_string),
            account.to_string(),
            "jbsw y3dp ehpk 3pxp".to_string(),
            FfiAlgorithm::Sha256,
            8,
            Some(60),
            None,
        )
    }

    #[test]
    fn validate_manual_entry_returns_the_issuer_and_account_exactly_as_typed() {
        let cases: &[(Option<&str>, &str)] = &[
            // Reproduced on 2026-12-11: stored as account "Bar:carol".
            (Some("Foo: Bar"), "carol"),
            (Some("AT&T"), "alice@example.com"),
            (Some("Disney+"), "bob@example.com"),
            (Some("Acme"), "50%25 off"),
            (None, "team:alice"),
            (Some("X&secret=AAAAAAAAAAAAAAAA"), "eve"),
            (Some("Rate=100%"), "frank"),
            (Some("a:b:c"), ":d:"),
            (Some("Acme"), "Acme:alice"),
            (Some("Ünïcödé — 株式会社"), "ユーザー@例え.jp 🔐"),
            (Some("  padded  "), "  spaced out  "),
            (None, "what?#frag/path&x=y"),
            (None, "."),
            (None, ".."),
        ];
        for (issuer, account) in cases {
            let draft = manual(*issuer, account).unwrap_or_else(|e| panic!("{issuer:?}/{account:?}: {e}"));
            assert_eq!(draft.issuer.as_deref(), *issuer, "issuer for {issuer:?}/{account:?}");
            assert_eq!(draft.account, *account, "account for {issuer:?}/{account:?}");
            // And the rest still came through the one validation path.
            assert_eq!(draft.secret_base32, "JBSWY3DPEHPK3PXP");
            assert_eq!(draft.algorithm, FfiAlgorithm::Sha256);
            assert_eq!(draft.digits, 8);
            assert_eq!(draft.period_secs, Some(60));
        }
    }

    #[test]
    fn validate_manual_entry_treats_a_blank_issuer_as_none_and_rejects_a_blank_account() {
        for blank in ["", " ", " \t\u{a0}"] {
            assert_eq!(manual(Some(blank), "alice").unwrap().issuer, None, "issuer {blank:?}");
            assert_eq!(manual(Some("Acme"), blank), Err(FfiParseError::MissingLabel), "account {blank:?}");
            assert_eq!(manual(None, blank), Err(FfiParseError::MissingLabel), "account {blank:?}");
        }
    }

    #[test]
    fn validate_manual_entry_cannot_have_parameters_smuggled_in_through_the_secret_field() {
        // Whatever is typed into the secret field is one secret, not link
        // syntax: none of these may come back as a valid entry with eight
        // digits, another algorithm or a second secret.
        for typed in [
            "JBSWY3DPEHPK3PXP&digits=8",
            "JBSWY3DPEHPK3PXP&secret=KRSXG5CTMVRXEZLU",
            "JBSWY3DPEHPK3PXP#",
            "JBSWY3DPEHPK3PXP%26digits%3D8",
            "JBSWY3DPEHPK3PXP+",
        ] {
            let result = validate_manual_entry(
                FfiOtpType::Totp,
                None,
                "alice".to_string(),
                typed.to_string(),
                FfiAlgorithm::Sha1,
                6,
                Some(30),
                None,
            );
            assert!(matches!(result, Err(FfiParseError::InvalidSecret(_))), "{typed}: {result:?}");
        }
    }

    #[test]
    fn parse_otpauth_rejects_a_link_that_names_the_secret_twice() {
        let err = parse_otpauth(
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&secret=KRSXG5CTMVRXEZLU".to_string(),
        )
        .unwrap_err();
        assert_eq!(err, FfiParseError::Malformed("the \"secret\" parameter appears more than once".to_string()));
    }
}
