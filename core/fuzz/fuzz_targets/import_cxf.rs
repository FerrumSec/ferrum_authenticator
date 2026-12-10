//! Fuzz `import::parse_cxf`, the FIDO Alliance Credential Exchange Format
//! (CXF 1.0) JSON importer.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = import::parse_cxf(s, 1_700_000_000);
    }
});
