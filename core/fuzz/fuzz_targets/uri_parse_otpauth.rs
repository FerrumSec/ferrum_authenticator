//! Fuzz `uri::parse_otpauth`, the only entry point the shells use to turn a
//! scanned/typed `otpauth://` URI (fully untrusted input — I3) into an
//! `EntryDraft`. Must never panic, leak, or accept out-of-range parameters.
//!
//! And whatever it does accept must be something the app can write out
//! again: the draft goes through `uri::to_otpauth_uri` (what Show-QR and
//! the plain-text export use) and back through the parser, and has to come
//! out the same. That is the property whose absence was found on
//! 2026-12-11 — names containing `&`, `=`, `+`, `%` or `:` were exported as
//! links that read back as a different issuer, account or even secret. The
//! unit tests check it from the writer's side for arbitrary names; this
//! checks it from the parser's side for arbitrary links.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(draft) = uri::parse_otpauth(text) else {
        return;
    };

    // The messages name the step only, never the draft or the input (I2
    // applies to this harness too; the saved artifact reproduces it all).
    let rewritten = uri::to_otpauth_uri(&draft);
    let Ok(reparsed) = uri::parse_otpauth(rewritten.expose()) else {
        panic!("a link the parser accepted was written out as one it rejects");
    };
    assert!(
        reparsed == draft,
        "a link the parser accepted read back differently after being written out"
    );
});
