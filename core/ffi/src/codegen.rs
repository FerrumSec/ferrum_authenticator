//! Code generation for the Code list screen (FR-CD-1), wrapping
//! `otp::totp`/`otp::hotp`/`otp::totp_seconds_remaining`.
//!
//! Matches the PRD's interface sketch, `fn generate(entry, unix_time) ->
//! Code`: a synchronous, side-effect-free function that takes everything
//! needed to produce one code and the caller-supplied current time
//! (`otp` never reads the clock itself, by design, so RFC vectors stay
//! reproducible — see that crate's docs) and returns the code plus how
//! long it stays valid.

use crate::entry::{FfiAlgorithm, FfiOtpType};

/// A generated code, ready to display.
///
/// `valid_until` is a Unix-seconds timestamp for TOTP codes: the code
/// stops being current at (and stays the same from `generate`'s
/// `unix_time` up to, exclusive of) this instant. For HOTP codes there is
/// no time-based expiry — this field is set to `u64::MAX` as an explicit
/// sentinel ("never expires by the clock; only a new counter value makes
/// it stale") rather than silently reusing the TOTP meaning. A shell
/// should branch on the entry's otp type before interpreting this field,
/// not compare it against the current time unconditionally.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCode {
    pub code: String,
    pub valid_until: u64,
}

/// Everything needed to generate one code, independent of any saved
/// `Entry` — this is what lets a Confirm-entry screen preview a code for
/// an [`crate::entry::FfiEntryDraft`] before anything is saved, and it's
/// also what `VaultHandle::current_code` builds internally from a stored
/// entry.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCodeParams {
    pub otp_type: FfiOtpType,
    pub secret_base32: String,
    pub algorithm: FfiAlgorithm,
    pub digits: u32,
    /// Used when `otp_type` is [`FfiOtpType::Totp`]. `None` is treated as
    /// the `otpauth://` convention default of 30 seconds
    /// (`uri::DEFAULT_PERIOD_SECS`), matching `FORMAT.md`'s guidance for an
    /// absent `period` on a `totp` entry.
    pub period_secs: Option<u64>,
    /// Used when `otp_type` is [`FfiOtpType::Hotp`]. `None` defaults to 0
    /// (a fresh HOTP entry with no persisted counter yet).
    pub counter: Option<u64>,
}

// `{:?}` shows everything but the secret — see `FfiEntryDraft`'s.
impl std::fmt::Debug for FfiCodeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiCodeParams")
            .field("otp_type", &self.otp_type)
            .field("secret_base32", &crate::Redacted)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .field("counter", &self.counter)
            .finish()
    }
}

/// Everything that can go wrong generating a code: a 1:1 mapping of
/// `otp::OtpError`'s variants, plus [`FfiOtpError::InvalidSecret`] for a
/// `secret_base32` that isn't valid Base32 (a case `otp::OtpError` itself
/// doesn't need to cover, since that crate only ever sees already-decoded
/// bytes — decoding happens at this boundary).
///
/// **Nothing in an `FfiOtpError` is taken from a secret.** `InvalidSecret`
/// holds a description of what is wrong with the Base32 text and where —
/// never a character of it — and the two numbers are what the entry said,
/// up to 100,000, and that for anything larger: they are the entry's own
/// parameters, which for an entry that came out of an imported file are
/// whatever that file said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiOtpError {
    #[error("secret must not be empty")]
    EmptySecret,
    #[error("invalid Base32 secret: {0}")]
    InvalidSecret(String),
    #[error("digits must be between 6 and 8, got {}", uri::ReportedNumber(u64::from(*got)))]
    InvalidDigits { got: u32 },
    #[error("period must be between 15 and 300 seconds, got {}", uri::ReportedNumber(*got))]
    InvalidPeriod { got: u64 },
}

// (The description is `uri`'s, and the bound on the numbers is
// `uri::reported_number`.)

impl From<otp::OtpError> for FfiOtpError {
    fn from(err: otp::OtpError) -> Self {
        match err {
            otp::OtpError::EmptySecret => FfiOtpError::EmptySecret,
            // At most `REPORTED_NUMBER_CAP`, so it fits.
            otp::OtpError::InvalidDigits { got } => {
                FfiOtpError::InvalidDigits { got: uri::reported_number(u64::from(got)) as u32 }
            }
            otp::OtpError::InvalidPeriod { got } => FfiOtpError::InvalidPeriod { got: uri::reported_number(got) },
        }
    }
}

impl From<uri::UriError> for FfiOtpError {
    fn from(err: uri::UriError) -> Self {
        // `uri::decode_base32_secret` (the only `uri` call this module
        // makes) only ever produces these two variants; the catch-all
        // keeps this exhaustive without assuming that forever.
        match err {
            uri::UriError::EmptySecret => FfiOtpError::EmptySecret,
            uri::UriError::InvalidSecret(fault) => FfiOtpError::InvalidSecret(fault.to_string()),
            // Fixed text whichever it is: `UriError` cannot hold input.
            other => FfiOtpError::InvalidSecret(other.to_string()),
        }
    }
}

/// Generates the code for `params` at `unix_time` (FR-CD-1). This is the
/// one place `ffi` reaches for the system clock on behalf of a caller that
/// already has a time to use (e.g. a shell about to display a preview); it
/// does not read the clock itself — `unix_time` is an explicit argument,
/// like every `otp` function it wraps.
#[uniffi::export]
pub fn generate(params: FfiCodeParams, unix_time: u64) -> Result<FfiCode, FfiOtpError> {
    // The core's copy of the secret the shell passed: wiped when this
    // returns.
    let secret_base32 = crypto::SecretString::new(params.secret_base32);
    compute_code(
        params.otp_type,
        secret_base32.expose(),
        params.algorithm,
        params.digits,
        params.period_secs,
        params.counter,
        unix_time,
    )
}

/// Shared by [`generate`] and `VaultHandle::current_code`, so both call
/// through exactly one implementation of "turn these parameters into a
/// code".
pub(crate) fn compute_code(
    otp_type: FfiOtpType,
    secret_base32: &str,
    algorithm: FfiAlgorithm,
    digits: u32,
    period_secs: Option<u64>,
    counter: Option<u64>,
    unix_time: u64,
) -> Result<FfiCode, FfiOtpError> {
    // The seed as bytes, for this one code: a `SecretBytes`, overwritten
    // when this function returns. (What `otp`'s HMAC keeps of it on the
    // stack while it runs is outside this crate's reach.)
    let secret_bytes = uri::decode_base32_secret(secret_base32)?;
    let secret = secret_bytes.expose();
    let algo: otp::Algorithm = algorithm.into();

    match otp_type {
        FfiOtpType::Totp => {
            let period = period_secs.unwrap_or(uri::DEFAULT_PERIOD_SECS);
            let code = otp::totp(secret, unix_time, period, digits, algo)?;
            let remaining = otp::totp_seconds_remaining(unix_time, period)?;
            Ok(FfiCode {
                code,
                valid_until: unix_time + remaining,
            })
        }
        FfiOtpType::Hotp => {
            let counter = counter.unwrap_or(0);
            let code = otp::hotp(secret, counter, digits, algo)?;
            Ok(FfiCode {
                code,
                valid_until: u64::MAX,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- RFC 6238 Appendix B vector, through the ffi wrapper: proves
    // the wiring doesn't silently transform otp's output (SHA-1, digits=8,
    // period=30, time=59 -> "94287082"). ---------------------------------

    #[test]
    fn generate_totp_matches_rfc6238_vector_through_ffi() {
        let secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32,
            algorithm: FfiAlgorithm::Sha1,
            digits: 8,
            period_secs: Some(30),
            counter: None,
        };
        let code = generate(params, 59).unwrap();
        assert_eq!(code.code, "94287082");
        assert_eq!(code.valid_until, 60);
    }

    #[test]
    fn generate_totp_defaults_period_when_absent() {
        let secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32,
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: None,
            counter: None,
        };
        let code = generate(params, 0).unwrap();
        // period defaults to 30, so valid_until should be 30 seconds out.
        assert_eq!(code.valid_until, 30);
    }

    // ---- RFC 4226 Appendix D vector, through the ffi wrapper. ----------

    #[test]
    fn generate_hotp_matches_rfc4226_vector_through_ffi() {
        let secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Hotp,
            secret_base32,
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: None,
            counter: Some(0),
        };
        let code = generate(params, 0).unwrap();
        assert_eq!(code.code, "755224");
        assert_eq!(code.valid_until, u64::MAX);
    }

    #[test]
    fn generate_hotp_defaults_counter_to_zero_when_absent() {
        let secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Hotp,
            secret_base32,
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: None,
            counter: None,
        };
        let code = generate(params, 0).unwrap();
        assert_eq!(code.code, "755224");
    }

    // ---- Failure cases ---------------------------------------------------

    #[test]
    fn generate_rejects_invalid_base32_secret() {
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32: "not valid base32!!".to_string(),
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: Some(30),
            counter: None,
        };
        let err = generate(params, 0).unwrap_err();
        assert!(matches!(err, FfiOtpError::InvalidSecret(_)));
    }

    #[test]
    fn generate_rejects_out_of_range_digits() {
        let secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32,
            algorithm: FfiAlgorithm::Sha1,
            digits: 9,
            period_secs: Some(30),
            counter: None,
        };
        let err = generate(params, 0).unwrap_err();
        assert_eq!(err, FfiOtpError::InvalidDigits { got: 9 });
    }

    #[test]
    fn generate_rejects_out_of_range_period() {
        let secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32,
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: Some(301),
            counter: None,
        };
        let err = generate(params, 0).unwrap_err();
        assert_eq!(err, FfiOtpError::InvalidPeriod { got: 301 });
    }

    // ---- Determinism / sanity across digit widths -----------------------

    #[test]
    fn generate_same_inputs_give_same_code() {
        let secret_base32 = uri::encode_base32_secret(b"12345678901234567890").release();
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32,
            algorithm: FfiAlgorithm::Sha256,
            digits: 7,
            period_secs: Some(60),
            counter: None,
        };
        let a = generate(params.clone(), 1_700_000_000).unwrap();
        let b = generate(params, 1_700_000_000).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.code.len(), 7);
    }
    // ---- The record does not print its secret; the error does not repeat it

    #[test]
    fn code_parameters_do_not_print_their_secret() {
        let params = FfiCodeParams {
            otp_type: FfiOtpType::Hotp,
            secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
            algorithm: FfiAlgorithm::Sha256,
            digits: 8,
            period_secs: None,
            counter: Some(42),
        };

        for printed in [format!("{params:?}"), format!("{params:#?}"), format!("{:?}", (1, &params))] {
            assert!(printed.contains("secret_base32: <redacted>"), "{printed}");
            assert!(!printed.to_uppercase().contains("JBSWY3") && !printed.contains("PEHPK3PXP"), "{printed}");
            for kept in ["FfiCodeParams", "Hotp", "Sha256", "digits: 8", "period_secs: None", "counter: Some("] {
                assert!(printed.contains(kept), "{kept:?} is missing from {printed}");
            }
        }
    }

    #[test]
    fn an_error_generating_a_code_repeats_nothing_of_the_secret_and_no_long_number() {
        let params = |secret: &str, digits: u32, period: u64| FfiCodeParams {
            otp_type: FfiOtpType::Totp,
            secret_base32: secret.to_string(),
            algorithm: FfiAlgorithm::Sha1,
            digits,
            period_secs: Some(period),
            counter: None,
        };
        let shown = |error: &FfiOtpError| format!("{error} | {error:?}");

        // A secret that is a character off: what is wrong and where, and
        // not one character of it.
        let error = generate(params("JBSWY3DPEHPK3PX!", 6, 30), 0).unwrap_err();
        assert_eq!(error, FfiOtpError::InvalidSecret("a character that is not Base32 at position 15".to_string()));
        assert!(!shown(&error).contains("JBSWY3") && !shown(&error).contains("PEHPK3PX"), "{}", shown(&error));

        // A parameter that is out of range is said back while it is small…
        assert_eq!(generate(params("JBSWY3DPEHPK3PXP", 9, 30), 0).unwrap_err().to_string(), "digits must be between 6 and 8, got 9");
        // …and not when it is a long run of digits (which, for an entry
        // that came out of an imported file, is whatever the file said).
        let error = generate(params("JBSWY3DPEHPK3PXP", 234_567_234, 30), 0).unwrap_err();
        assert_eq!(error, FfiOtpError::InvalidDigits { got: 100_000 });
        assert_eq!(error.to_string(), "digits must be between 6 and 8, got 100000 or more");
        let error = generate(params("JBSWY3DPEHPK3PXP", 6, 2_345_672_345_672_345), 0).unwrap_err();
        assert_eq!(error, FfiOtpError::InvalidPeriod { got: 100_000 });
        assert!(!shown(&error).contains("234567"), "{}", shown(&error));
    }
}
