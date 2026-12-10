//! Fuzz `import::parse_proton_export`, the Proton Authenticator plaintext
//! export importer.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = import::parse_proton_export(s, 1_700_000_000);
    }
});
