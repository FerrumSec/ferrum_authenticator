//! Fuzz `uri::decode_base32_secret`, used standalone whenever a user types
//! or pastes a raw secret (not wrapped in an `otpauth://` URI) — a second,
//! independent call site from `parse_otpauth`'s own internal use of it.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = uri::decode_base32_secret(s);
    }
});
