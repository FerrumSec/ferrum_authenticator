//! A plain-text list of `otpauth://` URIs, one per line (FR-IM-3).
//!
//! Each line is parsed independently through `uri::parse_otpauth` — the
//! one and only `otpauth://` parser in the codebase (invariant I3) — so a
//! bad line never fails the whole batch; it's collected separately, with
//! enough detail (its line number and *why* it failed — never the line's
//! own text, or any part of it) for a result screen to show something more
//! useful than "line 3 failed".

use uuid::Uuid;

use crate::ImportLimit;

/// One line that failed to parse, with enough context to show the user
/// why — not just that it failed.
///
/// Deliberately does **not** carry the line's own text: `uri::parse_otpauth`
/// validates `secret` before `digits`/`algorithm`/`period`/`counter`, so a
/// line can fail for one of those *later* reasons while its `secret=`
/// value was already successfully decoded — i.e. a "bad" line can still
/// contain a live, valid seed. Keeping only the line number and a reason
/// means that seed can never ride across the FFI boundary (or onto a
/// result screen) as a side effect of failing to import (invariant I2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadLine {
    /// 1-based line number in the original text, matching how a shell's
    /// text view would count lines for display.
    pub line_number: usize,
    /// `uri::UriError`'s message for why this line didn't parse. Text
    /// written in `uri`, with at most a position or a small number in it:
    /// that error type has nowhere to hold a piece of the line.
    pub reason: String,
}

/// The result of parsing a whole list: every line that parsed
/// successfully, turned into a fresh [`vault::Entry`] (merge rule 4: a
/// new id for every entry from a non-Ferrum source), plus every line that
/// didn't, with its reason.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PlainListBatch {
    pub entries: Vec<vault::Entry>,
    pub bad_lines: Vec<BadLine>,
}

/// The only way a whole list is refused: it is over one of the limits every
/// import is held to (see [`ImportLimit`]). A line that does not parse is
/// never an error of the list — it is a [`BadLine`].
pub type PlainListError = ImportLimit;

/// Parses `text` as a plain `otpauth://` list, one URI per line. Blank
/// lines (after trimming) are silently skipped — they're not "bad lines",
/// just formatting. `unix_time` becomes every produced entry's
/// `created_at`/`updated_at`.
///
/// Refuses the whole list, before reading any of it, if it is larger than
/// [`crate::MAX_IMPORT_BYTES`]; and stops with an error at the first line
/// that would take the result past [`crate::MAX_IMPORT_ENTRIES`] accounts,
/// or past that many bad lines.
///
/// Never panics: `uri::parse_otpauth` itself never does (it's fuzzed), and
/// this function does nothing riskier than iterate lines and call it.
pub fn parse_plain_otpauth_list(text: &str, unix_time: i64) -> Result<PlainListBatch, PlainListError> {
    ImportLimit::check_size(text.len())?;

    let mut entries = Vec::new();
    let mut bad_lines = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_number = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        // A link that parses, but whose issuer, name or secret is longer
        // than an entry may have (`FORMAT.md` §3a), is a bad line like any
        // other.
        let parsed = uri::parse_otpauth(line).map_err(|e| e.to_string()).and_then(|draft| {
            match vault::draft_over_limit(draft.issuer.as_deref(), &draft.account, draft.secret.expose()) {
                None => Ok(draft),
                Some(field) => Err(field.too_long().to_string()),
            }
        });
        match parsed {
            Ok(draft) => {
                ImportLimit::room_for_account(entries.len())?;
                let algorithm = match draft.algorithm {
                    uri::OtpAlgorithm::Sha1 => vault::Algorithm::Sha1,
                    uri::OtpAlgorithm::Sha256 => vault::Algorithm::Sha256,
                    uri::OtpAlgorithm::Sha512 => vault::Algorithm::Sha512,
                };
                let entry_type = match draft.otp_type {
                    uri::OtpType::Totp => vault::EntryType::Totp,
                    uri::OtpType::Hotp => vault::EntryType::Hotp,
                };
                entries.push(vault::Entry {
                    id: Uuid::new_v4(),
                    entry_type,
                    issuer: draft.issuer,
                    account: draft.account,
                    secret: uri::encode_base32_secret(draft.secret.expose()),
                    algorithm,
                    digits: draft.digits,
                    period: draft.period_secs,
                    counter: draft.counter,
                    note: None,
                    favorite: false,
                    sort: 0,
                    created_at: unix_time,
                    updated_at: unix_time,
                    ext: Default::default(),
                });
            }
            Err(e) => {
                ImportLimit::room_for_unusable(bad_lines.len())?;
                bad_lines.push(BadLine { line_number, reason: e });
            }
        }
    }

    Ok(PlainListBatch { entries, bad_lines })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_text() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/plain_otpauth_list_sample.txt");
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn fixture_has_three_good_and_three_bad_lines() {
        let batch = parse_plain_otpauth_list(&fixture_text(), 1_700_000_000).unwrap();
        assert_eq!(batch.entries.len(), 3, "good lines must all be imported");
        assert_eq!(batch.bad_lines.len(), 3, "bad lines must be listed, not silently dropped");

        let accounts: Vec<&str> = batch.entries.iter().map(|e| e.account.as_str()).collect();
        assert!(accounts.contains(&"alice@example.com"));
        assert!(accounts.contains(&"bob@example.com"));
        assert!(accounts.contains(&"carol@example.com"));

        // Every bad line carries its line number and a specific reason,
        // not a generic "failed".
        for bad in &batch.bad_lines {
            assert!(!bad.reason.is_empty());
            assert!(bad.line_number > 0);
        }
    }

    #[test]
    fn one_bad_line_does_not_drop_the_others() {
        let text = "\
otpauth://totp/A:alice@example.com?secret=JBSWY3DPEHPK3PXP
not a uri
otpauth://totp/B:bob@example.com?secret=JBSWY3DPEHPK3PXP";
        let batch = parse_plain_otpauth_list(text, 0).unwrap();
        assert_eq!(batch.entries.len(), 2);
        assert_eq!(batch.bad_lines.len(), 1);
        assert_eq!(batch.bad_lines[0].line_number, 2);
        assert_eq!(batch.bad_lines[0].reason, uri::parse_otpauth("not a uri").unwrap_err().to_string());
    }

    #[test]
    fn blank_lines_are_skipped_not_reported_as_bad() {
        let text = "otpauth://totp/A:alice@example.com?secret=JBSWY3DPEHPK3PXP\n\n   \n";
        let batch = parse_plain_otpauth_list(text, 0).unwrap();
        assert_eq!(batch.entries.len(), 1);
        assert!(batch.bad_lines.is_empty());
    }

    #[test]
    fn every_entry_gets_a_fresh_distinct_id() {
        let text = "otpauth://totp/A:alice@example.com?secret=JBSWY3DPEHPK3PXP\notpauth://totp/B:bob@example.com?secret=JBSWY3DPEHPK3PXP";
        let batch = parse_plain_otpauth_list(text, 0).unwrap();
        assert_eq!(batch.entries.len(), 2);
        assert_ne!(batch.entries[0].id, batch.entries[1].id);
    }

    #[test]
    fn empty_text_is_not_an_error() {
        let batch = parse_plain_otpauth_list("", 0).unwrap();
        assert!(batch.entries.is_empty());
        assert!(batch.bad_lines.is_empty());
    }

    #[test]
    fn a_bad_line_whose_secret_was_already_valid_never_carries_that_secret_in_its_reason() {
        // `uri::parse_otpauth` decodes `secret` before validating `digits`,
        // so this line fails on an out-of-range digit count *after* its
        // secret was already successfully decoded. `BadLine` must not leak
        // that secret anywhere — including inside `reason`'s text.
        let text = "otpauth://totp/A:alice@example.com?secret=JBSWY3DPEHPK3PXP&digits=9";
        let batch = parse_plain_otpauth_list(text, 0).unwrap();
        assert_eq!(batch.entries.len(), 0);
        assert_eq!(batch.bad_lines.len(), 1);
        assert!(!batch.bad_lines[0].reason.contains("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn garbage_text_never_panics() {
        for sample in ["\0\0\0", "otpauth://totp/\u{0}?secret=", "🎉🎉🎉\notpauth://x"] {
            let _ = parse_plain_otpauth_list(sample, 0);
        }
    }
}
