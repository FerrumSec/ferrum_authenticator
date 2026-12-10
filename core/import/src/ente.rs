//! Ente Auth's plaintext export format (FR-IM-5, "Export as plain text").
//!
//! Verified against Ente Auth's own Flutter source
//! (`ente_auth`'s `ui/settings/data/export_widget.dart` and
//! `models/code.dart`): a plain-text export is built by writing each
//! code's own `rawData` — its original `otpauth://totp/...` or
//! `otpauth://hotp/...` URI — one per line, after a cosmetic fix-up
//! (`algorithm=Algorithm.` -> `algorithm=`, and `,` -> `%2C`, both already
//! applied by Ente before the file is written). This is, byte-for-byte,
//! the same wire format `plain_list`/FR-IM-3 already parses — there is no
//! new shape to decode here, so this module is a thin, clearly-labeled
//! wrapper over [`crate::plain_list::parse_plain_otpauth_list`] rather than
//! a reimplementation (invariant I3: still exactly one `otpauth://` parser
//! in this codebase).
//!
//! One real divergence from Ente's *other* exported app (Proton
//! Authenticator, which vendors an Ente-compatible parser): Ente's own HOTP
//! lines omit the `counter` parameter entirely (confirmed against Ente's
//! upstream test fixture `plain_with_hotp.txt`), which Proton Authenticator
//! treats as unsupported (it has no HOTP support at all) but which fails
//! `uri::parse_otpauth` here with a specific `MissingCounter`-derived
//! reason — correctly reported as a bad line, not imported with a
//! guessed-at counter value. There is no plaintext-export-level encryption
//! to detect here (unlike Aegis/2FAS/Proton): Ente's plaintext export is,
//! by construction, never encrypted — a password-protected Ente export is
//! a different file shape entirely (JSON, not a line list), which already
//! fails to parse as a plain `otpauth://` line and surfaces as ordinary bad
//! lines rather than a dedicated "this is encrypted" error.

pub use crate::plain_list::BadLine;
use crate::plain_list::{parse_plain_otpauth_list, PlainListBatch};

/// Alias kept distinct from [`PlainListBatch`] only so a shell/`ffi` caller
/// can name this format's result type explicitly — the shape is identical.
pub type EnteBatch = PlainListBatch;

/// This format has no file-level rejection of its own (see module docs) —
/// kept as a named type anyway so [`parse_ente_export`] has a specific
/// error type to grow into if that ever changes, rather than silently
/// becoming a breaking signature change later.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnteError {}

/// Parses `text` as an Ente Auth plaintext export (one `otpauth://` URI per
/// line). See this module's doc comment for why this is a wrapper over
/// [`parse_plain_otpauth_list`], not a new parser.
pub fn parse_ente_export(text: &str, unix_time: i64) -> Result<EnteBatch, EnteError> {
    Ok(parse_plain_otpauth_list(text, unix_time))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_text() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ente_plain_sample.txt");
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn fixture_imports_totp_and_reports_counterless_hotp_as_a_bad_line() {
        let batch = parse_ente_export(&fixture_text(), 1_700_000_000).unwrap();

        assert_eq!(batch.entries.len(), 2, "both totp lines must import");
        assert_eq!(batch.bad_lines.len(), 1, "Ente's counter-less hotp line must be reported, not silently dropped");

        assert!(batch.entries.iter().any(|e| e.account == "mylabeldefault"));
        assert!(batch.entries.iter().any(|e| e.account == "account1"));

        assert!(
            batch.bad_lines[0].reason.to_lowercase().contains("counter"),
            "the bad line's reason must explain the missing counter: {}",
            batch.bad_lines[0].reason
        );
    }

    #[test]
    fn empty_export_is_not_an_error() {
        let batch = parse_ente_export("", 0).unwrap();
        assert!(batch.entries.is_empty());
        assert!(batch.bad_lines.is_empty());
    }

    #[test]
    fn garbage_text_never_panics() {
        for sample in ["\0\0\0", "not a uri", "otpauth://totp/\u{0}?secret="] {
            let _ = parse_ente_export(sample, 0);
        }
    }
}
