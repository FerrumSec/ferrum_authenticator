//! Fuzz `uri::parse_otpauth`, the only entry point the shells use to turn a
//! scanned/typed `otpauth://` URI (fully untrusted input — I3) into an
//! `EntryDraft`. Must never panic, leak, or accept out-of-range parameters.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = uri::parse_otpauth(s);
    }
});
