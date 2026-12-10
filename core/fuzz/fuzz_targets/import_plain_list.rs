//! Fuzz `import::parse_plain_otpauth_list`, the plain one-`otpauth://`-URI-
//! per-line import format (also reused by `ente`'s plaintext export).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = import::parse_plain_otpauth_list(s, 1_700_000_000);
    }
});
