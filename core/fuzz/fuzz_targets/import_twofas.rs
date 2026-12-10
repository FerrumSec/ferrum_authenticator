//! Fuzz `import::parse_twofas_export`, the 2FAS plaintext JSON export
//! importer.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = import::parse_twofas_export(s, 1_700_000_000);
    }
});
