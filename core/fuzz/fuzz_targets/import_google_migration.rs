//! Fuzz `import::parse_migration_uri`, which decodes a scanned Google
//! Authenticator `otpauth-migration://offline?data=<base64 protobuf>` QR
//! code (I3). This is the only reachable entry point into the private
//! `import::protobuf` hand-rolled varint/length-delimited reader
//! (`protobuf.rs`) — its `fields` reader isn't `pub` outside the crate, so
//! fuzzing it through here is how its parsing gets fuzz coverage too.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = import::parse_migration_uri(s, 1_700_000_000);
    }
});
