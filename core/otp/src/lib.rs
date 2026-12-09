//! HOTP (RFC 4226) and TOTP (RFC 6238) code generation.
//!
//! This crate is synchronous and side-effect free: callers (eventually the
//! `ffi` crate) pass in the secret, the counter/time, and the parameters,
//! and get a code back. It never reads the system clock and never persists
//! a counter itself — the caller owns that state (see `Hotp::next` below),
//! which is what keeps RFC test vectors reproducible and keeps counter
//! persistence the `vault` crate's job, not this one's.
//!
//! # Scope
//!
//! - HOTP: RFC 4226.
//! - TOTP: RFC 6238, built on top of HOTP, with SHA-1, SHA-256, and SHA-512
//!   (FR-AC-3), 6 to 8 digits, and periods from 15 to 300 seconds.
//!
//! Secrets are taken by reference (`&[u8]`) and never copied into
//! longer-lived storage by this crate, so there is nothing here for this
//! crate to wipe on drop; the caller (ultimately `vault`/`crypto`) owns the
//! secret's lifetime and wiping per invariant I2/I4. The `hmac`/`sha1`/
//! `sha2` crates used here are the standard RustCrypto building blocks —
//! no custom primitives, per invariant I4.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

/// The HMAC hash algorithm used to generate a code.
///
/// RFC 6238 requires support for all three (FR-AC-3); RFC 4226's HOTP is
/// defined over SHA-1 but this crate allows any of the three for HOTP too,
/// since the construction (HMAC + dynamic truncation) is identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Default for Algorithm {
    /// RFC 4226/6238's default algorithm, and the default most `otpauth://`
    /// producers assume when the `algorithm` parameter is absent.
    fn default() -> Self {
        Algorithm::Sha1
    }
}

/// Smallest and largest digit counts FR-AC-3 requires support for.
pub const MIN_DIGITS: u32 = 6;
pub const MAX_DIGITS: u32 = 8;

/// Smallest and largest TOTP period (in seconds) FR-AC-3 requires support for.
pub const MIN_PERIOD_SECS: u64 = 15;
pub const MAX_PERIOD_SECS: u64 = 300;

/// Everything that can go wrong generating a code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    #[error("secret must not be empty")]
    EmptySecret,
    #[error("digits must be between {min} and {max}, got {got}", min = MIN_DIGITS, max = MAX_DIGITS)]
    InvalidDigits { got: u32 },
    #[error("period must be between {min} and {max} seconds, got {got}", min = MIN_PERIOD_SECS, max = MAX_PERIOD_SECS)]
    InvalidPeriod { got: u64 },
}

/// Validates the digit count against FR-AC-3's supported range (6-8).
fn validate_digits(digits: u32) -> Result<(), OtpError> {
    if (MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        Ok(())
    } else {
        Err(OtpError::InvalidDigits { got: digits })
    }
}

/// Validates the period against FR-AC-3's supported range (15-300 seconds).
fn validate_period(period_secs: u64) -> Result<(), OtpError> {
    if (MIN_PERIOD_SECS..=MAX_PERIOD_SECS).contains(&period_secs) {
        Ok(())
    } else {
        Err(OtpError::InvalidPeriod { got: period_secs })
    }
}

/// Computes HMAC(secret, message) for the given algorithm, returning the raw
/// digest bytes. This is the one place the three hash families are unified.
fn hmac_digest(algorithm: Algorithm, secret: &[u8], message: &[u8]) -> Vec<u8> {
    // `Hmac::<_>::new_from_slice` accepts any key length (RFC 2104 handles
    // short/long keys internally), matching RFC 4226/6238's "the HMAC-SHA-1
    // specification ... recommends a key length of ... but the length ...
    // can be of any length" language.
    match algorithm {
        Algorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        Algorithm::Sha256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        Algorithm::Sha512 => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// RFC 4226 section 5.3's dynamic truncation (DT) + modulo reduction, shared
/// by HOTP and TOTP since TOTP is defined as HOTP with a time-derived
/// counter.
fn truncate(hmac_result: &[u8], digits: u32) -> u32 {
    let offset = (hmac_result[hmac_result.len() - 1] & 0x0f) as usize;
    let bin_code = ((u32::from(hmac_result[offset]) & 0x7f) << 24)
        | (u32::from(hmac_result[offset + 1]) << 16)
        | (u32::from(hmac_result[offset + 2]) << 8)
        | u32::from(hmac_result[offset + 3]);
    bin_code % 10u32.pow(digits)
}

/// Generates the HOTP code for `secret` at `counter`, per RFC 4226.
///
/// `digits` must be between [`MIN_DIGITS`] and [`MAX_DIGITS`]. The counter
/// is explicit caller state: this function does not read, persist, or
/// increment anything — callers (via `vault`, later) persist the counter
/// and pass the next value in on the next call. See [`next_hotp`] for a
/// convenience wrapper that also hands back the counter to persist.
pub fn hotp(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: Algorithm,
) -> Result<String, OtpError> {
    if secret.is_empty() {
        return Err(OtpError::EmptySecret);
    }
    validate_digits(digits)?;

    let counter_bytes = counter.to_be_bytes();
    let digest = hmac_digest(algorithm, secret, &counter_bytes);
    let code = truncate(&digest, digits);
    Ok(format!("{code:0width$}", width = digits as usize))
}

/// A generated HOTP code paired with the counter value the caller should
/// persist for the *next* call (`counter + 1`). Modeling this as an
/// explicit, returned value — rather than an internal mutable counter —
/// keeps this crate free of hidden state and keeps counter persistence
/// (surviving an app kill, per FR-AC-4) the `vault` crate's responsibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotpResult {
    pub code: String,
    pub next_counter: u64,
}

/// Generates the next HOTP code and the counter value to persist afterward.
pub fn next_hotp(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: Algorithm,
) -> Result<HotpResult, OtpError> {
    let code = hotp(secret, counter, digits, algorithm)?;
    Ok(HotpResult {
        code,
        next_counter: counter.wrapping_add(1),
    })
}

/// Generates the TOTP code for `secret` at `unix_time`, per RFC 6238.
///
/// `unix_time` is an explicit parameter (not read from the system clock) so
/// results are reproducible against RFC test vectors and so this stays a
/// pure function the `ffi` crate's `generate(entry, unix_time)` can call
/// directly. `period_secs` must be between [`MIN_PERIOD_SECS`] and
/// [`MAX_PERIOD_SECS`]; `digits` must be between [`MIN_DIGITS`] and
/// [`MAX_DIGITS`].
pub fn totp(
    secret: &[u8],
    unix_time: u64,
    period_secs: u64,
    digits: u32,
    algorithm: Algorithm,
) -> Result<String, OtpError> {
    validate_period(period_secs)?;
    let counter = unix_time / period_secs;
    hotp(secret, counter, digits, algorithm)
}

/// Seconds remaining in the current TOTP period at `unix_time`, useful for
/// UI countdown rings. Does not generate a code or touch the secret.
pub fn totp_seconds_remaining(unix_time: u64, period_secs: u64) -> Result<u64, OtpError> {
    validate_period(period_secs)?;
    Ok(period_secs - (unix_time % period_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- RFC 4226 Appendix D: HOTP test vectors -----------------------
    //
    // Secret: ASCII "12345678901234567890" (20 bytes), 6-digit codes,
    // counters 0 through 9.

    const RFC4226_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc4226_appendix_d_vectors() {
        let expected = [
            (0, "755224"),
            (1, "287082"),
            (2, "359152"),
            (3, "969429"),
            (4, "338314"),
            (5, "254676"),
            (6, "287922"),
            (7, "162583"),
            (8, "399871"),
            (9, "520489"),
        ];
        for (counter, code) in expected {
            let got = hotp(RFC4226_SECRET, counter, 6, Algorithm::Sha1).unwrap();
            assert_eq!(got, code, "counter {counter}");
        }
    }

    #[test]
    fn next_hotp_returns_code_and_advances_counter() {
        let result = next_hotp(RFC4226_SECRET, 0, 6, Algorithm::Sha1).unwrap();
        assert_eq!(result.code, "755224");
        assert_eq!(result.next_counter, 1);

        let result = next_hotp(RFC4226_SECRET, result.next_counter, 6, Algorithm::Sha1).unwrap();
        assert_eq!(result.code, "287082");
        assert_eq!(result.next_counter, 2);
    }

    #[test]
    fn hotp_rejects_empty_secret() {
        assert_eq!(hotp(b"", 0, 6, Algorithm::Sha1), Err(OtpError::EmptySecret));
    }

    #[test]
    fn hotp_rejects_out_of_range_digits() {
        assert_eq!(
            hotp(RFC4226_SECRET, 0, 5, Algorithm::Sha1),
            Err(OtpError::InvalidDigits { got: 5 })
        );
        assert_eq!(
            hotp(RFC4226_SECRET, 0, 9, Algorithm::Sha1),
            Err(OtpError::InvalidDigits { got: 9 })
        );
    }

    // ---- RFC 6238 Appendix B: TOTP test vectors ------------------------
    //
    // Three secrets, one per hash family, each the ASCII repetition of
    // "1234567890" to the hash's block-appropriate length. 8-digit codes,
    // 30-second period, T0 = 0.

    const RFC6238_SECRET_SHA1: &[u8] = b"12345678901234567890";
    const RFC6238_SECRET_SHA256: &[u8] = b"12345678901234567890123456789012";
    const RFC6238_SECRET_SHA512: &[u8] =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    struct TotpVector {
        time: u64,
        sha1: &'static str,
        sha256: &'static str,
        sha512: &'static str,
    }

    const RFC6238_VECTORS: &[TotpVector] = &[
        TotpVector {
            time: 59,
            sha1: "94287082",
            sha256: "46119246",
            sha512: "90693936",
        },
        TotpVector {
            time: 1_111_111_109,
            sha1: "07081804",
            sha256: "68084774",
            sha512: "25091201",
        },
        TotpVector {
            time: 1_111_111_111,
            sha1: "14050471",
            sha256: "67062674",
            sha512: "99943326",
        },
        TotpVector {
            time: 1_234_567_890,
            sha1: "89005924",
            sha256: "91819424",
            sha512: "93441116",
        },
        TotpVector {
            time: 2_000_000_000,
            sha1: "69279037",
            sha256: "90698825",
            sha512: "38618901",
        },
        TotpVector {
            time: 20_000_000_000,
            sha1: "65353130",
            sha256: "77737706",
            sha512: "47863826",
        },
    ];

    #[test]
    fn rfc6238_appendix_b_vectors_sha1() {
        for v in RFC6238_VECTORS {
            let got = totp(RFC6238_SECRET_SHA1, v.time, 30, 8, Algorithm::Sha1).unwrap();
            assert_eq!(got, v.sha1, "time {}", v.time);
        }
    }

    #[test]
    fn rfc6238_appendix_b_vectors_sha256() {
        for v in RFC6238_VECTORS {
            let got = totp(RFC6238_SECRET_SHA256, v.time, 30, 8, Algorithm::Sha256).unwrap();
            assert_eq!(got, v.sha256, "time {}", v.time);
        }
    }

    #[test]
    fn rfc6238_appendix_b_vectors_sha512() {
        for v in RFC6238_VECTORS {
            let got = totp(RFC6238_SECRET_SHA512, v.time, 30, 8, Algorithm::Sha512).unwrap();
            assert_eq!(got, v.sha512, "time {}", v.time);
        }
    }

    #[test]
    fn totp_rejects_out_of_range_period() {
        assert_eq!(
            totp(RFC6238_SECRET_SHA1, 59, 14, 8, Algorithm::Sha1),
            Err(OtpError::InvalidPeriod { got: 14 })
        );
        assert_eq!(
            totp(RFC6238_SECRET_SHA1, 59, 301, 8, Algorithm::Sha1),
            Err(OtpError::InvalidPeriod { got: 301 })
        );
    }

    #[test]
    fn totp_accepts_period_boundaries() {
        assert!(totp(RFC6238_SECRET_SHA1, 59, 15, 6, Algorithm::Sha1).is_ok());
        assert!(totp(RFC6238_SECRET_SHA1, 59, 300, 6, Algorithm::Sha1).is_ok());
    }

    #[test]
    fn totp_seconds_remaining_is_correct() {
        assert_eq!(totp_seconds_remaining(59, 30).unwrap(), 1);
        assert_eq!(totp_seconds_remaining(60, 30).unwrap(), 30);
        assert_eq!(totp_seconds_remaining(0, 30).unwrap(), 30);
    }

    // ---- Digit-count and period range coverage (FR-AC-3) ---------------
    //
    // The RFC vectors above only prove 6 and 8 digits at 30s. These
    // parameterized checks exercise every digit count (6-8), a spread of
    // periods across the full 15-300s range, and all three algorithms,
    // asserting the invariants that must hold regardless of parameters:
    // the code has exactly `digits` characters, is all-ASCII-digits, and
    // is deterministic for the same inputs.

    #[test]
    fn totp_digit_and_period_range_matrix() {
        let secrets: [(&[u8], Algorithm); 3] = [
            (RFC6238_SECRET_SHA1, Algorithm::Sha1),
            (RFC6238_SECRET_SHA256, Algorithm::Sha256),
            (RFC6238_SECRET_SHA512, Algorithm::Sha512),
        ];
        let digits_range = [6u32, 7, 8];
        let periods = [15u64, 30, 60, 90, 120, 180, 300];
        let times = [0u64, 59, 1_111_111_111, 1_700_000_000];

        for (secret, algorithm) in secrets {
            for digits in digits_range {
                for period in periods {
                    for time in times {
                        let code = totp(secret, time, period, digits, algorithm).unwrap();
                        assert_eq!(code.len(), digits as usize);
                        assert!(
                            code.chars().all(|c| c.is_ascii_digit()),
                            "code {code} contains non-digit characters"
                        );
                        // Determinism: same inputs, same output.
                        let again = totp(secret, time, period, digits, algorithm).unwrap();
                        assert_eq!(code, again);
                    }
                }
            }
        }
    }

    #[test]
    fn hotp_digit_range_matrix() {
        let digits_range = [6u32, 7, 8];
        let algorithms = [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512];
        for algorithm in algorithms {
            for digits in digits_range {
                for counter in 0u64..5 {
                    let code = hotp(RFC4226_SECRET, counter, digits, algorithm).unwrap();
                    assert_eq!(code.len(), digits as usize);
                    assert!(code.chars().all(|c| c.is_ascii_digit()));
                }
            }
        }
    }

    // ---- Property tests -------------------------------------------------

    proptest::proptest! {
        #[test]
        fn hotp_is_deterministic_and_well_formed(
            counter in 0u64..1_000_000,
            digits in MIN_DIGITS..=MAX_DIGITS,
        ) {
            let a = hotp(RFC4226_SECRET, counter, digits, Algorithm::Sha1).unwrap();
            let b = hotp(RFC4226_SECRET, counter, digits, Algorithm::Sha1).unwrap();
            proptest::prop_assert_eq!(&a, &b);
            proptest::prop_assert_eq!(a.len(), digits as usize);
        }

        #[test]
        fn totp_is_deterministic_and_well_formed(
            unix_time in 0u64..4_000_000_000,
            period in MIN_PERIOD_SECS..=MAX_PERIOD_SECS,
            digits in MIN_DIGITS..=MAX_DIGITS,
        ) {
            let a = totp(RFC6238_SECRET_SHA1, unix_time, period, digits, Algorithm::Sha1).unwrap();
            let b = totp(RFC6238_SECRET_SHA1, unix_time, period, digits, Algorithm::Sha1).unwrap();
            proptest::prop_assert_eq!(&a, &b);
            proptest::prop_assert_eq!(a.len(), digits as usize);
        }

        #[test]
        fn totp_same_period_bucket_gives_same_code(
            period in MIN_PERIOD_SECS..=MAX_PERIOD_SECS,
            bucket in 0u64..1000,
            offset in 0u64..300,
        ) {
            // Any two timestamps in the same `period`-second bucket must
            // produce the same code (that's the point of the bucketing).
            let offset = offset % period;
            let t1 = bucket * period;
            let t2 = bucket * period + offset;
            let c1 = totp(RFC6238_SECRET_SHA1, t1, period, 6, Algorithm::Sha1).unwrap();
            let c2 = totp(RFC6238_SECRET_SHA1, t2, period, 6, Algorithm::Sha1).unwrap();
            proptest::prop_assert_eq!(c1, c2);
        }
    }
}
