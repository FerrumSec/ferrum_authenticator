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
//!
//! # What a link written here reads back as
//!
//! [`to_otpauth_uri`] and [`parse_otpauth`] are a pair: for a draft with
//! parameters the parser accepts (a non-empty secret, digits and period in
//! range, a period for TOTP and a counter for HOTP) and an account that is
//! not blank, `parse_otpauth(&to_otpauth_uri(&draft))` gives back the same
//! issuer, account, secret, algorithm, digits and period/counter — whatever
//! characters the issuer and account contain. Two rules make that hold:
//!
//! - **The writer percent-encodes every component** (each label part, the
//!   `issuer` value, any other parameter's name and value) with
//!   [`COMPONENT_ENCODE_SET`], so a name can never be read as link syntax
//!   (`&`, `=`, `+`, `%`, `#`, `?`, `/`, `:`).
//! - **The parser never lets one parameter override another.** A link that
//!   names `secret`, `issuer`, `algorithm`, `digits`, `period` or `counter`
//!   more than once is rejected ([`SINGLE_USE_PARAMS`]).
//!
//! How the label is split into issuer and account is described on
//! [`parse_otpauth`].
//!
//! # Secrets
//!
//! A seed is held in `crypto`'s [`SecretBytes`]/[`SecretString`] — wiped
//! when dropped, never printed — from the moment this crate has it:
//! [`EntryDraft::secret`], what [`decode_base32_secret`] and
//! [`encode_base32_secret`] return, and the link [`to_otpauth_uri`] writes
//! (a link *is* the seed). Buffers a seed is built in are reserved at their
//! final size first, so none is left behind half-filled by a reallocation.
//! What is outside this crate's reach — the text a caller passes in, and
//! copies the `url` parser makes while it works — is said where it applies.

use std::collections::BTreeMap;

pub use crypto::{SecretBytes, SecretString};
use otp::Algorithm;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use url::Url;

/// What [`to_otpauth_uri`] percent-encodes in every component it writes:
/// everything except RFC 3986's unreserved characters (`A`–`Z`, `a`–`z`,
/// `0`–`9`, `-`, `.`, `_`, `~`).
///
/// Deliberately the widest set there is rather than "the characters that
/// are known to matter". The set this replaced left `&`, `=`, `+` and `%`
/// alone, so an issuer of `AT&T` was cut off at the `&`, `Disney+` came
/// back as `Disney `, and an issuer of `X&secret=AAAA…` wrote a link whose
/// *secret* read back as something else. Nothing a user can type into an
/// issuer or account survives this set as link syntax.
const COMPONENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn encode_component(text: &str) -> String {
    utf8_percent_encode(text, COMPONENT_ENCODE_SET).to_string()
}

/// The parameters that decide which codes an entry produces and what it is
/// shown as. A link may name each of them at most once: [`parse_otpauth`]
/// rejects a link that repeats one, instead of quietly letting the first or
/// the last occurrence win (owner's decision, 2026-12-11). Two apps that
/// resolved a repeated `secret` differently would otherwise show different
/// codes for what looks like the same account.
///
/// Matched exactly as the parser matches every parameter name: after
/// percent-decoding, case-sensitively.
pub const SINGLE_USE_PARAMS: [&str; 6] = ["secret", "issuer", "algorithm", "digits", "period", "counter"];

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
/// `issuer` is the `issuer` query parameter when the link has one, and
/// otherwise the label's prefix; `account` is the rest of the label. See
/// [`parse_otpauth`] for exactly when a label prefix is taken off.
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
    /// Wiped when the draft is dropped; `{:?}` of a draft shows
    /// `Secret(..)` here.
    pub secret: SecretBytes,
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
///
/// Written into one buffer reserved before the first character goes in —
/// the text without its whitespace is no longer than the input, and padding
/// adds at most seven characters — and wiped when the caller drops it.
fn normalize_base32(input: &str) -> SecretString {
    let mut cleaned = SecretString::new(String::with_capacity(input.len() + 8));
    let text = cleaned.expose_mut();
    for c in input.chars().filter(|c| !c.is_whitespace()) {
        text.push(c.to_ascii_uppercase());
    }
    let remainder = text.len() % 8;
    if remainder != 0 {
        for _ in remainder..8 {
            text.push('=');
        }
    }
    cleaned
}

/// Decodes a Base32-encoded secret, normalizing spaces/case/padding first
/// (FR-AC-2). Returns the raw secret bytes, or a [`UriError`] describing
/// why the text isn't valid Base32 — never a panic, since this runs on
/// text a user may have mistyped or a QR scanner may have mis-read.
///
/// The bytes come back as [`SecretBytes`]. They are decoded into a buffer
/// this function owns, so that when the text turns out to be invalid
/// part-way through, what was decoded up to there is wiped as well.
pub fn decode_base32_secret(input: &str) -> Result<SecretBytes, UriError> {
    let normalized = normalize_base32(input);
    let text = normalized.expose().as_bytes();
    if text.is_empty() {
        return Err(UriError::EmptySecret);
    }
    let room = data_encoding::BASE32
        .decode_len(text.len())
        .map_err(|e| UriError::InvalidSecret(e.to_string()))?;
    let mut decoded = SecretBytes::new(vec![0u8; room]);
    let len = data_encoding::BASE32
        .decode_mut(text, decoded.expose_mut())
        .map_err(|partial| UriError::InvalidSecret(partial.error.to_string()))?;
    decoded.expose_mut().truncate(len);
    if decoded.expose().is_empty() {
        return Err(UriError::EmptySecret);
    }
    Ok(decoded)
}

/// Encodes raw secret bytes as unpadded upper-case Base32 — the
/// conventional `otpauth://` `secret` parameter form most producers emit.
/// One allocation of exactly the encoded length, returned as a
/// [`SecretString`].
pub fn encode_base32_secret(secret: &[u8]) -> SecretString {
    SecretString::new(data_encoding::BASE32_NOPAD.encode(secret))
}

/// Percent-decodes (part of) a label. The error text is the decoder's own
/// "invalid utf-8 sequence at index N" — it never quotes the label.
fn decode_label_text(raw: &str) -> Result<String, UriError> {
    percent_decode_str(raw)
        .decode_utf8()
        .map(|text| text.into_owned())
        .map_err(|e| UriError::Malformed(e.to_string()))
}

/// Splits a still-percent-encoded label into `(issuer, account)` given the
/// link's `issuer` parameter (`None` when it is absent or empty). The three
/// rules are documented on [`parse_otpauth`]; this is their only
/// implementation.
fn split_label(raw_label: &str, issuer_param: Option<String>) -> Result<(Option<String>, String), UriError> {
    match issuer_param {
        // Rule 1: the parameter is the issuer; a label prefix is taken off
        // only when it is that same issuer. Nothing is trimmed.
        Some(issuer) => {
            let label = decode_label_text(raw_label)?;
            let account = match label
                .strip_prefix(issuer.as_str())
                .and_then(|rest| rest.strip_prefix(':'))
            {
                Some(account) => account.to_string(),
                None => label,
            };
            Ok((Some(issuer), account))
        }
        None => match raw_label.split_once(':') {
            // Rule 2: the older `issuer:account` label with no parameter.
            // Split on the raw text, at a colon that was written literally.
            Some((raw_issuer, raw_account)) => {
                let issuer = decode_label_text(raw_issuer)?.trim().to_string();
                let account = decode_label_text(raw_account)?.trim().to_string();
                Ok((Some(issuer).filter(|s| !s.is_empty()), account))
            }
            // Rule 3: no issuer anywhere; the label is the account.
            None => Ok((None, decode_label_text(raw_label)?)),
        },
    }
}

/// Parses an `otpauth://` key URI (RFC 6238/4226's companion URI format)
/// into an [`EntryDraft`]. Rejects anything that isn't a well-formed
/// `otpauth://totp/...` or `otpauth://hotp/...` URI with a usable secret —
/// including foreign schemes (e.g. `https://`), Google's batch migration
/// format (`otpauth-migration://`, out of scope for this crate — see
/// `docs/SPRINTPLAN.md` S5), and malformed query parameters — with a
/// specific [`UriError`], never a panic.
///
/// # Issuer and account
///
/// The label (the link's path) and the `issuer` parameter are combined as
/// follows. `%3A` below is a percent-encoded colon.
///
/// 1. **The link has a (non-empty) `issuer` parameter.** That is the
///    issuer. If the label, once decoded, starts with exactly that issuer
///    followed by a colon, the rest is the account; **otherwise the whole
///    label is the account** — a prefix that is not the issuer is not taken
///    off (`otpauth://totp/team:alice?issuer=Acme` is account `team:alice`
///    at `Acme`). Nothing is trimmed: this is the shape [`to_otpauth_uri`]
///    writes, and it has to read back exactly.
/// 2. **No `issuer` parameter, and the label contains a literal `:`.** The
///    older form real QR codes still use (`otpauth://totp/Example:alice`):
///    the part before the first literal colon is the issuer, the part after
///    it the account, each with surrounding spaces dropped (the key-URI
///    convention allows `Example:%20alice`).
/// 3. **No `issuer` parameter and no literal `:`.** The whole decoded label
///    is the account and there is no issuer. A `%3A` here is part of the
///    name, not a separator: this is how [`to_otpauth_uri`] writes an
///    account such as `team:alice` that has no issuer, and reading it as
///    issuer `team` / account `alice` is what used to add a second copy of
///    such an account every time the app's own export was imported.
///
/// Rules 2 and 3 can be told apart because the writer never leaves a colon
/// that belongs to a name unencoded. The price is one shape some third-party
/// producers emit — `Issuer%3Aaccount` with no `issuer` parameter — which
/// now reads as an account named `Issuer:account` with no issuer, rather
/// than being split. The link still imports and its codes are the same.
///
/// A label whose account part is empty or only whitespace is
/// [`UriError::MissingLabel`].
///
/// # Repeated parameters
///
/// A link that names one of [`SINGLE_USE_PARAMS`] more than once is rejected
/// with [`UriError::Malformed`] — never resolved first-wins or last-wins.
/// Other (unrecognized) parameters are kept in `extra_params`; if one of
/// those is repeated the last value is kept.
///
/// # What is wiped
///
/// The link is a seed. `uri` itself is the caller's, to wipe or not. Of
/// what this function makes from it: the parsed link (the `url` crate keeps
/// the whole text in a buffer of its own) is overwritten before this
/// returns, on success and on every error; the `secret` parameter's value
/// goes straight into a [`SecretString`], and the decoded seed into the
/// draft's [`SecretBytes`]. Not reachable from here: a buffer `url`
/// outgrew while parsing (it starts at the input's length, and only a link
/// that needs percent-encoding added outgrows it), and the percent-decoded
/// copy `url` makes of a `secret` value that contains `%` or `+`.
pub fn parse_otpauth(uri: &str) -> Result<EntryDraft, UriError> {
    let url = Url::parse(uri).map_err(|e| UriError::Malformed(e.to_string()))?;
    let parsed = parse_url(&url);
    // `url`'s buffer holds the link. Taken out of it and wiped, whatever
    // `parse_url` made of it.
    drop(SecretString::new(String::from(url)));
    parsed
}

/// [`parse_otpauth`] proper, on a link `url` has already taken apart.
fn parse_url(url: &Url) -> Result<EntryDraft, UriError> {
    if url.scheme() != "otpauth" {
        return Err(UriError::WrongScheme(url.scheme().to_string()));
    }

    let otp_type = match url.host_str() {
        Some("totp") => OtpType::Totp,
        Some("hotp") => OtpType::Hotp,
        other => return Err(UriError::UnsupportedType(other.unwrap_or("").to_string())),
    };

    // Still percent-encoded: whether a colon in the label was written
    // literally or as `%3A` matters (rules 2 and 3 above), and `url` keeps
    // the two apart.
    let raw_label = url.path().trim_start_matches('/');
    if raw_label.is_empty() {
        return Err(UriError::MissingLabel);
    }

    // Collect query parameters once, tracking which keys we recognize so
    // anything left over is preserved rather than dropped. `query_pairs`
    // hands back percent-decoded names, so `%73ecret` counts as `secret`
    // here exactly as it does everywhere below.
    //
    // The `secret` value never goes into the map: it is put straight into a
    // value that is wiped, so that no way out of this function — there are
    // a dozen `return Err`s below — leaves it behind in a plain `String`.
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    let mut secret_text: Option<SecretString> = None;
    for (k, v) in url.query_pairs() {
        if let Some(name) = SINGLE_USE_PARAMS.iter().find(|name| **name == k) {
            if params.contains_key(*name) || (*name == "secret" && secret_text.is_some()) {
                // `name` is one of six fixed words — nothing from the link
                // itself is quoted here, least of all either value.
                return Err(UriError::Malformed(format!(
                    "the \"{name}\" parameter appears more than once"
                )));
            }
        }
        if k == "secret" {
            secret_text = Some(SecretString::new(v.into_owned()));
        } else {
            params.insert(k.into_owned(), v.into_owned());
        }
    }

    let query_issuer = params.remove("issuer").filter(|s| !s.is_empty());
    let (issuer, account) = split_label(raw_label, query_issuer)?;
    if account.trim().is_empty() {
        return Err(UriError::MissingLabel);
    }

    let secret_text = secret_text.ok_or(UriError::MissingSecret)?;
    let secret = decode_base32_secret(secret_text.expose())?;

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
///
/// Every component is percent-encoded with [`COMPONENT_ENCODE_SET`], and
/// the label is `issuer ":" account` (each part encoded, the colon between
/// them literal) when there is an issuer, or just the encoded account when
/// there is none. [`parse_otpauth`] reads the result back as exactly this
/// draft's issuer, account, secret, algorithm, digits and period/counter,
/// whatever the issuer and account contain — provided the account is not
/// blank, which the parser rejects as a missing label, and the draft's
/// parameters are ones the parser accepts in the first place.
///
/// An issuer of `Some("")` is written the same as no issuer (and so reads
/// back as `None`). A TOTP draft with no period, or an HOTP draft with no
/// counter, is written without that parameter: the first reads back with
/// the default period of 30 seconds, the second is not a link the parser
/// accepts.
///
/// The link is returned as a [`SecretString`] — it carries the seed — and is
/// written into a buffer reserved at exactly its final length, so no
/// shorter buffer holding the seed is left behind by a reallocation.
pub fn to_otpauth_uri(entry: &EntryDraft) -> SecretString {
    let secret = encode_base32_secret(entry.secret.expose());

    // Two passes over the same writer: the first only counts, the second
    // writes into a buffer of exactly that size.
    let mut length = LengthOnly(0);
    let _ = write_otpauth_uri(entry, secret.expose(), &mut length);
    let mut uri = SecretString::new(String::with_capacity(length.0));
    // Writing into a `String` cannot fail.
    let _ = write_otpauth_uri(entry, secret.expose(), uri.expose_mut());
    uri
}

/// A sink that keeps nothing of what is written to it but its length.
struct LengthOnly(usize);

impl std::fmt::Write for LengthOnly {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

/// Writes the link for `entry`, whose seed in Base32 is `secret_base32`, to
/// `out`. The only implementation of the link's layout: [`to_otpauth_uri`]
/// runs it twice.
fn write_otpauth_uri<W: std::fmt::Write>(entry: &EntryDraft, secret_base32: &str, out: &mut W) -> std::fmt::Result {
    let issuer = entry.issuer.as_deref().filter(|issuer| !issuer.is_empty());

    let label = match issuer {
        // Read back by `parse_otpauth`'s rule 1: the prefix is this same
        // issuer, so it comes off and the account is whatever is left —
        // colons, spaces and all.
        Some(issuer) => format!("{}:{}", encode_component(issuer), encode_component(&entry.account)),
        // A path segment that is exactly "." or ".." is a dot-segment: the
        // WHATWG URL parsing `url` implements removes it however it is
        // percent-encoded, and the label would be gone. Written behind an
        // empty issuer prefix instead, which rule 2 reads back as "no
        // issuer" and this same account. Nonsensical as account names, but
        // it leaves no name this function cannot write.
        None if entry.account == "." || entry.account == ".." => format!(":{}", entry.account),
        // Read back by rule 3. Any colon in the account is `%3A` here, which
        // is what keeps it from being taken for an issuer separator.
        None => encode_component(&entry.account),
    };

    write!(out, "otpauth://{}/{}?secret=", entry.otp_type.as_host_str(), label)?;
    // The secret needs no encoding: unpadded Base32 is `A`–`Z` and `2`–`7`.
    // Handed to the sink as it is, not through a formatter.
    out.write_str(secret_base32)?;

    if let Some(issuer) = issuer {
        write!(out, "&issuer={}", encode_component(issuer))?;
    }

    let algorithm_str = match entry.algorithm {
        Algorithm::Sha1 => "SHA1",
        Algorithm::Sha256 => "SHA256",
        Algorithm::Sha512 => "SHA512",
    };
    write!(out, "&algorithm={algorithm_str}")?;
    write!(out, "&digits={}", entry.digits)?;

    match entry.otp_type {
        OtpType::Totp => {
            if let Some(period) = entry.period_secs {
                write!(out, "&period={period}")?;
            }
        }
        OtpType::Hotp => {
            if let Some(counter) = entry.counter {
                write!(out, "&counter={counter}")?;
            }
        }
    }

    for (key, value) in &entry.extra_params {
        // An "extra" parameter named like one the parser itself consumes for
        // this kind of entry is never written: the real field above is the
        // only source for that name, so this function cannot produce a link
        // that names it twice (which `parse_otpauth` would reject) or one
        // where an extra stands in for a field that was left out. A draft
        // that came out of `parse_otpauth` never holds such a key.
        if is_consumed_by_parser(entry.otp_type, key) {
            continue;
        }
        write!(out, "&{}={}", encode_component(key), encode_component(value))?;
    }

    Ok(())
}

/// Whether [`parse_otpauth`] takes a parameter called `name` out of the
/// query for an entry of `otp_type` (so that it can never be left over in
/// `extra_params`). `secret`, `issuer`, `algorithm` and `digits` always;
/// `period` only for TOTP and `counter` only for HOTP — the other one of
/// that pair is left in `extra_params` and round-trips from there.
fn is_consumed_by_parser(otp_type: OtpType, name: &str) -> bool {
    match name {
        "secret" | "issuer" | "algorithm" | "digits" => true,
        "period" => otp_type == OtpType::Totp,
        "counter" => otp_type == OtpType::Hotp,
        _ => false,
    }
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
        assert_eq!(decode_base32_secret(unpadded).unwrap().expose().as_slice(), b"hello world");
        assert_eq!(decode_base32_secret(&padded).unwrap().expose().as_slice(), b"hello world");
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
        assert_eq!(decode_base32_secret(&mangled).unwrap().expose().as_slice(), b"hello world");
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
    fn a_label_prefix_that_is_not_the_issuer_parameter_stays_in_the_account() {
        // Rule 1: the parameter is the issuer, and a prefix is only taken
        // off the label when it is that same issuer. This one is not, so
        // nothing of the label is dropped.
        let draft = parse_otpauth(
            "otpauth://totp/LabelIssuer:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=QueryIssuer",
        )
        .unwrap();
        assert_eq!(draft.issuer, Some("QueryIssuer".to_string()));
        assert_eq!(draft.account, "LabelIssuer:alice@example.com");
    }

    #[test]
    fn a_label_prefix_equal_to_the_issuer_parameter_is_taken_off_with_either_kind_of_colon() {
        // The two shapes real producers write when they send both.
        for uri in [
            "otpauth://totp/Example%20Co:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Co",
            "otpauth://totp/Example%20Co%3Aalice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Co",
            "otpauth://totp/Example%20Co%3Aalice%40example.com?issuer=Example+Co&secret=JBSWY3DPEHPK3PXP",
        ] {
            let draft = parse_otpauth(uri).unwrap();
            assert_eq!(draft.issuer, Some("Example Co".to_string()), "{uri}");
            assert_eq!(draft.account, "alice@example.com", "{uri}");
        }
    }

    #[test]
    fn with_an_issuer_parameter_only_the_first_matching_prefix_comes_off_and_nothing_is_trimmed() {
        // An account that itself starts with the issuer and a colon.
        let draft =
            parse_otpauth("otpauth://totp/Acme:Acme%3Abob?secret=JBSWY3DPEHPK3PXP&issuer=Acme").unwrap();
        assert_eq!(draft.issuer, Some("Acme".to_string()));
        assert_eq!(draft.account, "Acme:bob");

        // What follows the prefix is the account exactly, spaces included.
        let draft =
            parse_otpauth("otpauth://totp/Acme:%20carol%20?secret=JBSWY3DPEHPK3PXP&issuer=Acme").unwrap();
        assert_eq!(draft.account, " carol ");
    }

    #[test]
    fn a_literal_colon_with_no_issuer_parameter_is_the_older_issuer_prefix() {
        // Rule 2 — what QR codes without an `issuer` parameter look like.
        // Spaces around either part are separator padding, not content.
        for (uri, issuer, account) in [
            ("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP", Some("Example"), "alice@example.com"),
            ("otpauth://totp/Big%20Corp:%20alice%40bigco.com?secret=JBSWY3DPEHPK3PXP", Some("Big Corp"), "alice@bigco.com"),
            // An empty `issuer=` is the same as none at all.
            ("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=", Some("Example"), "alice"),
            // Only the first literal colon separates.
            ("otpauth://totp/Example:team:alice?secret=JBSWY3DPEHPK3PXP", Some("Example"), "team:alice"),
            // An empty prefix is no issuer.
            ("otpauth://totp/:alice?secret=JBSWY3DPEHPK3PXP", None, "alice"),
        ] {
            let draft = parse_otpauth(uri).unwrap();
            assert_eq!(draft.issuer.as_deref(), issuer, "{uri}");
            assert_eq!(draft.account, account, "{uri}");
        }
    }

    #[test]
    fn an_encoded_colon_with_no_issuer_parameter_is_part_of_the_account() {
        // Rule 3. Before the fix this read as issuer "team" / account
        // "alice", so an account called "team:alice" changed identity every
        // time it went through the app's own export.
        let draft = parse_otpauth("otpauth://totp/team%3Aalice?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(draft.issuer, None);
        assert_eq!(draft.account, "team:alice");
    }

    #[test]
    fn a_label_with_a_blank_account_is_a_missing_label() {
        for uri in [
            "otpauth://totp/%20?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/Example:?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/Example:%20%20?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/Example:?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            "otpauth://totp/Example:%20?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        ] {
            assert_eq!(parse_otpauth(uri), Err(UriError::MissingLabel), "{uri}");
        }
    }

    // ---- A parameter that decides the codes may be named only once ------

    #[test]
    fn a_link_that_repeats_a_parameter_that_matters_is_rejected() {
        let base = "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30&counter=1";
        assert!(parse_otpauth(base).is_ok(), "the link is fine until something is repeated");

        for (name, second) in [
            ("secret", "KRSXG5CTMVRXEZLU"),
            ("issuer", "Other"),
            ("algorithm", "SHA512"),
            ("digits", "8"),
            ("period", "60"),
            ("counter", "2"),
        ] {
            let expected = UriError::Malformed(format!("the \"{name}\" parameter appears more than once"));

            // Appended (the old parser took this one), prepended (a
            // first-wins parser would take the original), written with a
            // percent-encoded name, and repeated with the *same* value.
            let first_value = base.split(&format!("{name}=")).nth(1).unwrap().split('&').next().unwrap();
            let encoded_name = format!("%{:02X}{}", name.as_bytes()[0], &name[1..]);
            for uri in [
                format!("{base}&{name}={second}"),
                base.replacen('?', &format!("?{name}={second}&"), 1),
                format!("{base}&{encoded_name}={second}"),
                format!("{base}&{name}={first_value}"),
            ] {
                assert_eq!(parse_otpauth(&uri), Err(expected.clone()), "{uri}");
            }

            // The reason names the parameter and nothing else — neither
            // value, and in particular neither secret.
            let text = expected.to_string();
            assert!(!text.contains(second) && !text.contains("JBSWY3DPEHPK3PXP"), "{text}");
        }
    }

    #[test]
    fn a_repeated_parameter_is_rejected_even_where_that_type_of_entry_does_not_use_it() {
        // `counter` means nothing on a TOTP link and `period` nothing on an
        // HOTP one, but the rule is about the link, not the entry type.
        let totp = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1&counter=2";
        let hotp = "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1&period=30&period=60";
        assert!(matches!(parse_otpauth(totp), Err(UriError::Malformed(_))));
        assert!(matches!(parse_otpauth(hotp), Err(UriError::Malformed(_))));
    }

    #[test]
    fn repeating_a_parameter_this_parser_does_not_recognize_is_not_an_error() {
        let draft =
            parse_otpauth("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&lock=true&lock=false").unwrap();
        assert_eq!(draft.secret, decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap());
        assert_eq!(draft.extra_params, vec![("lock".to_string(), "false".to_string())]);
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

    // ---- Secrets are held in the wiping type, and built without being
    // ---- left behind in a buffer that was outgrown

    /// Compiles only while every seed-bearing value this crate hands out
    /// is `crypto`'s wiping wrapper (whose overwrite-on-drop is tested once,
    /// in `crypto`). Changing one of them back to a plain `String` or
    /// `Vec<u8>` is a compile error here.
    #[test]
    fn every_seed_this_crate_hands_out_is_held_in_the_wiping_type() {
        let draft = parse_otpauth("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        let _: &SecretBytes = &draft.secret;
        let _: SecretBytes = decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap();
        let _: SecretString = encode_base32_secret(b"12345678901234567890");
        let _: SecretString = to_otpauth_uri(&draft);
        let _: SecretString = normalize_base32("jbsw y3dp");
    }

    #[test]
    fn a_draft_does_not_print_its_secret() {
        let draft = parse_otpauth("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        let printed = format!("{draft:?} {draft:#?}");
        assert!(printed.contains("secret: Secret(..)"), "{printed}");
        // Neither as the bytes `Debug` would list ("Hello!\u{de}\u{ad}\u{be}\u{ef}"
        // is 72, 101, 108, …) nor as text.
        assert!(!printed.contains("72, 101") && !printed.contains("JBSWY"), "{printed}");
        // The names are still there: this is the secret being withheld, not
        // the whole draft.
        assert!(printed.contains("alice") && printed.contains("Example"));
    }

    #[test]
    fn a_written_link_is_built_in_one_buffer_of_exactly_its_length() {
        // The buffer is reserved at the link's final length before the seed
        // is written into it. A buffer that had to grow instead — which is
        // what leaves a copy of the seed behind in the one it outgrew — ends
        // up with room to spare, because growing at least doubles it.
        let mut drafts = vec![
            totp_draft(None, "a"),
            totp_draft(Some("Example"), "alice@example.com"),
            totp_draft(Some("AT&T / Disney+ : 100%"), "ünïcödé name with spaces"),
            totp_draft(None, ".."),
        ];
        let mut with_extras = totp_draft(Some("Example"), "alice");
        with_extras.extra_params = vec![
            ("image".to_string(), "https://example.com/a b.png".to_string()),
            ("secret".to_string(), "not written".to_string()),
            ("counter".to_string(), "7".to_string()),
        ];
        drafts.push(with_extras);
        let mut hotp = totp_draft(Some("Example"), "alice");
        hotp.otp_type = OtpType::Hotp;
        hotp.period_secs = None;
        hotp.counter = Some(u64::MAX);
        hotp.secret = SecretBytes::new(vec![0xA5; 64]);
        drafts.push(hotp);

        for draft in &drafts {
            let uri = to_otpauth_uri(draft);
            assert_eq!(
                uri.expose().capacity(),
                uri.expose().len(),
                "{} characters in a buffer of {}",
                uri.expose().len(),
                uri.expose().capacity()
            );
        }
    }

    #[test]
    fn a_secret_is_normalized_in_one_buffer_that_is_never_outgrown() {
        // Reserved once, at the most the result can need: the input's own
        // length plus padding. If the text had outgrown what was reserved,
        // the buffer would have been replaced by a larger one.
        for input in [
            "",
            "a",
            "jbswy3dpehpk3pxp",
            "JBSW Y3DP EHPK 3PXP",
            "\u{2003}jb sw\u{a0}y3\tdp\n",
            "nbswy3dpeb3w64tmmq",
            "not-valid-base32-!!!",
            "ünïcödé",
        ] {
            let normalized = normalize_base32(input);
            assert_eq!(normalized.expose().capacity(), input.len() + 8, "{input:?}");
            assert!(normalized.expose().len() <= input.len() + 7, "{input:?}");
            assert_eq!(normalized.expose().len() % 8, 0, "{input:?}");
        }
    }

    #[test]
    fn round_trips_totp_entry() {
        let original = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        let serialized = to_otpauth_uri(&original).release();
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn round_trips_hotp_entry() {
        let original = parse_otpauth(
            "otpauth://hotp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&counter=42",
        )
        .unwrap();
        let serialized = to_otpauth_uri(&original).release();
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn round_trips_entry_without_issuer() {
        let original =
            parse_otpauth("otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP").unwrap();
        let serialized = to_otpauth_uri(&original).release();
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn round_trips_unknown_query_parameters() {
        let original = parse_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&lock=true&foo=bar",
        )
        .unwrap();
        let serialized = to_otpauth_uri(&original).release();
        let reparsed = parse_otpauth(&serialized).unwrap();
        assert_eq!(original, reparsed);
    }

    // ---- What the writer writes reads back as the same entry -------------

    fn totp_draft(issuer: Option<&str>, account: &str) -> EntryDraft {
        EntryDraft {
            otp_type: OtpType::Totp,
            issuer: issuer.map(str::to_string),
            account: account.to_string(),
            secret: decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period_secs: Some(30),
            counter: None,
            extra_params: Vec::new(),
        }
    }

    /// Everything the writer emits outside a `%XX` escape must be an
    /// unreserved character or one of the few characters that give the link
    /// its structure — so no name can ever be read as syntax.
    fn assert_only_structure_is_unescaped(uri: &str) {
        let rest = uri.strip_prefix("otpauth://").expect("an otpauth link");
        for c in rest.chars() {
            assert!(
                c.is_ascii_alphanumeric() || "-._~%:/?&=".contains(c),
                "unexpected unescaped {c:?} in {uri}"
            );
        }
        let (path, query) = rest.split_once('?').expect("a query");
        assert_eq!(path.matches('/').count(), 1, "the label is one path segment: {uri}");
        assert!(path.matches(':').count() <= 1, "at most the one separator colon in the label: {uri}");
        // Every `&`-separated piece is exactly `name=value`.
        for pair in query.split('&') {
            assert_eq!(pair.matches('=').count(), 1, "{pair:?} in {uri}");
        }
    }

    #[test]
    fn names_that_used_to_come_back_changed_now_come_back_as_stored() {
        // The cases reproduced in the 2026-12-11 reviews, plus the rest of
        // the characters that mean something in a link.
        let cases: &[(Option<&str>, &str)] = &[
            (Some("AT&T"), "alice@example.com"),         // read back as issuer "AT"
            (Some("Disney+"), "bob@example.com"),        // read back as "Disney "
            (Some("Acme"), "50%25 off"),                 // read back as "50% off"
            (None, "team:alice"),                        // read back as issuer "team" / account "alice"
            (Some("X&secret=AAAAAAAAAAAAAAAA"), "eve"),  // read back with a different secret
            (Some("Foo: Bar"), "carol"),
            (Some("Rate=100%"), "frank"),
            (Some("Acme"), "dave+tag@example.com"),
            (Some("Acme"), "team:alice"),
            (Some("Acme"), "Acme:alice"),
            (Some("a:b"), "c:d"),
            (Some(":"), ":"),
            (None, ":"),
            (Some("Acme"), "what?#frag/path\\x"),
            (None, "a&digits=8&algorithm=SHA512"),
            (Some("Acme&period=60"), "x&counter=9"),
            (Some("Ünïcödé — 株式会社"), "ユーザー@例え.jp 🔐"),
            (Some("  padded  "), "  spaced out  "),
            (None, " leading and trailing "),
            (Some("Acme"), "line\nbreak\ttab"),
            (Some("%41"), "%3A%2F"),
            (None, "."),
            (None, ".."),
            (Some("."), ".."),
            (None, "%2e"),
            (None, "otpauth://totp/Other:mallory?secret=KRSXG5CTMVRXEZLU"),
        ];

        for (issuer, account) in cases {
            let draft = totp_draft(*issuer, account);
            let uri = to_otpauth_uri(&draft).release();
            assert_only_structure_is_unescaped(&uri);

            let reparsed = parse_otpauth(&uri).unwrap_or_else(|e| panic!("{uri} must parse: {e}"));
            assert_eq!(reparsed, draft, "{uri}");
        }
    }

    #[test]
    fn a_name_that_looks_like_a_parameter_cannot_change_the_secret_or_anything_else() {
        // The injection reproduced in both reviews: this issuer used to be
        // written as `…&issuer=X&secret=AAAAAAAAAAAAAAAA&…`, and the link
        // read back with that second secret.
        let mut draft = totp_draft(Some("X&secret=AAAAAAAAAAAAAAAA&digits=8&algorithm=SHA512&period=60"), "eve");
        draft.account = "eve&secret=AAAAAAAAAAAAAAAA#&counter=7".to_string();
        let uri = to_otpauth_uri(&draft).release();

        for name in SINGLE_USE_PARAMS {
            assert!(uri.matches(&format!("{name}=")).count() <= 1, "{name} is named once at most in {uri}");
        }
        let reparsed = parse_otpauth(&uri).unwrap();
        assert_eq!(reparsed.secret, decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap());
        assert_eq!(reparsed, draft);
    }

    #[test]
    fn an_empty_issuer_is_written_as_no_issuer() {
        let uri = to_otpauth_uri(&totp_draft(Some(""), "alice")).release();
        assert!(!uri.contains("issuer"), "{uri}");
        assert_eq!(parse_otpauth(&uri).unwrap(), totp_draft(None, "alice"));
    }

    #[test]
    fn an_extra_parameter_named_like_a_real_one_is_never_written() {
        // Such a draft can only be built by hand (the parser never leaves
        // these names in `extra_params`), but the writer must not turn it
        // into a link that names `secret` twice.
        let mut totp = totp_draft(Some("Acme"), "alice");
        totp.extra_params = vec![
            ("secret".to_string(), "KRSXG5CTMVRXEZLU".to_string()),
            ("issuer".to_string(), "Other".to_string()),
            ("algorithm".to_string(), "SHA512".to_string()),
            ("digits".to_string(), "8".to_string()),
            ("period".to_string(), "60".to_string()),
            ("counter".to_string(), "4".to_string()),
            ("lock".to_string(), "a&b=c".to_string()),
        ];
        let uri = to_otpauth_uri(&totp).release();
        assert_only_structure_is_unescaped(&uri);

        let reparsed = parse_otpauth(&uri).unwrap();
        // `counter` is not a TOTP field, so it is an ordinary extra there.
        assert_eq!(
            reparsed.extra_params,
            vec![("counter".to_string(), "4".to_string()), ("lock".to_string(), "a&b=c".to_string())]
        );
        assert_eq!(reparsed, EntryDraft { extra_params: reparsed.extra_params.clone(), ..totp });

        // And for HOTP it is `period` that stays an extra and `counter` that
        // is the real field.
        let mut hotp = totp_draft(None, "bob");
        hotp.otp_type = OtpType::Hotp;
        hotp.period_secs = None;
        hotp.counter = Some(3);
        hotp.extra_params = vec![("counter".to_string(), "99".to_string()), ("period".to_string(), "45".to_string())];
        let reparsed = parse_otpauth(&to_otpauth_uri(&hotp).release()).unwrap();
        assert_eq!(reparsed.counter, Some(3));
        assert_eq!(reparsed.extra_params, vec![("period".to_string(), "45".to_string())]);
    }

    // ---- Property-based round trip -------------------------------------

    /// One character of an issuer or account name: link syntax and the
    /// characters that used to be mangled, any Unicode scalar value at all
    /// (non-ASCII, control characters and every kind of space included),
    /// and plain letters so that most names stay recognisable.
    fn name_char() -> impl Strategy<Value = char> {
        proptest::prop_oneof![
            3 => proptest::sample::select(vec![
                '&', '=', '+', '%', ':', '/', '?', '#', ' ', '.', '@', '\\', '"', '\'', '<', '>', ';', ',', '~', '-', '_',
            ]),
            3 => proptest::char::any(),
            2 => proptest::char::range('a', 'z'),
            1 => proptest::char::range('0', '9'),
        ]
    }

    fn name(max_len: usize) -> impl Strategy<Value = String> {
        proptest::collection::vec(name_char(), 1..=max_len).prop_map(|chars| chars.into_iter().collect())
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4000))]

        /// For any issuer and any account that is not blank, what
        /// `to_otpauth_uri` writes is read back by `parse_otpauth` as the
        /// same draft. The only names left out are the ones the parser
        /// rejects on purpose: an account that is empty or all whitespace
        /// (`MissingLabel`). An empty issuer is the same as none.
        #[test]
        fn roundtrip_is_semantically_stable(
            issuer in proptest::option::of(name(16)),
            account in name(24).prop_filter("a blank account is a missing label", |s| !s.trim().is_empty()),
            secret in proptest::collection::vec(proptest::num::u8::ANY, 1..40),
            digits in otp::MIN_DIGITS..=otp::MAX_DIGITS,
            is_totp in proptest::bool::ANY,
            period in otp::MIN_PERIOD_SECS..=otp::MAX_PERIOD_SECS,
            counter in proptest::num::u64::ANY,
            algo_idx in 0u8..3,
        ) {
            let algorithm = match algo_idx {
                0 => Algorithm::Sha1,
                1 => Algorithm::Sha256,
                _ => Algorithm::Sha512,
            };
            let entry = EntryDraft {
                otp_type: if is_totp { OtpType::Totp } else { OtpType::Hotp },
                issuer,
                account,
                secret: secret.into(),
                algorithm,
                digits,
                period_secs: if is_totp { Some(period) } else { None },
                counter: if is_totp { None } else { Some(counter) },
                extra_params: Vec::new(),
            };

            let serialized = to_otpauth_uri(&entry).release();
            assert_only_structure_is_unescaped(&serialized);
            let reparsed = parse_otpauth(&serialized);
            proptest::prop_assert_eq!(reparsed, Ok(entry), "{}", serialized);
        }

        /// The same in the other direction: whatever link the parser
        /// accepts, writing the draft out and parsing it again gives the
        /// same draft — so an account that was added by scanning or by
        /// importing a list is one the export can carry.
        #[test]
        fn a_parsed_link_survives_being_written_out_again(
            issuer_prefix in proptest::option::of(name(8)),
            separator in proptest::sample::select(vec![":", "%3A", "%3a", ":%20", ""]),
            account in name(12),
            issuer_param in proptest::option::of(name(8)),
            extra in proptest::option::of((name(6), name(6))),
        ) {
            let mut uri = String::from("otpauth://totp/");
            if let Some(prefix) = &issuer_prefix {
                uri.push_str(&encode_component(prefix));
                uri.push_str(separator);
            }
            uri.push_str(&encode_component(&account));
            uri.push_str("?secret=JBSWY3DPEHPK3PXP");
            if let Some(issuer) = &issuer_param {
                uri.push_str(&format!("&issuer={}", encode_component(issuer)));
            }
            if let Some((key, value)) = &extra {
                uri.push_str(&format!("&{}={}", encode_component(key), encode_component(value)));
            }

            if let Ok(draft) = parse_otpauth(&uri) {
                let rewritten = to_otpauth_uri(&draft).release();
                proptest::prop_assert_eq!(parse_otpauth(&rewritten), Ok(draft), "{} -> {}", uri, rewritten);
            }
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
