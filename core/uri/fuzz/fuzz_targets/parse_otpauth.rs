//! Fuzz target for `uri::parse_otpauth`.
//!
//! `parse_otpauth` is the only place in Ferrum Authenticator that parses
//! untrusted `otpauth://` text (typed input, scanned QR content, or a deep
//! link) — invariant I3. This target feeds it arbitrary bytes and asserts
//! only one thing: it never panics. A logic bug that returns a *wrong but
//! well-formed* `EntryDraft` wouldn't be caught here (that's what the RFC
//! vectors and the round-trip property test in `src/lib.rs` are for) — this
//! target's job is memory/panic safety against hostile input, per
//! `otp-rfc-conformance`'s fuzzing requirement.
//!
//! Run with (from `core/uri/`):
//!
//! ```sh
//! cargo fuzz run parse_otpauth
//! ```
//!
//! The seed corpus lives in `fuzz/corpus/parse_otpauth/` (committed) — a
//! small set of valid and malformed `otpauth://` strings to give the fuzzer
//! a useful starting point. The PRD's 24-CPU-hour fuzz run itself is sprint
//! S7's job; this target is set up and proven to run now, not run for 24
//! hours in this sprint.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        // The only property under test: parsing arbitrary text never
        // panics, regardless of whether it's accepted or rejected.
        let _ = uri::parse_otpauth(s);
    }
});
