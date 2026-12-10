//! Fuzz `vault::open_vault`'s file-open/deserialize path: untrusted JSON
//! bytes (I3), parsed into a `VaultFile`, header-validated, base64-decoded,
//! and run through AEAD open. The vault key below is a fixed, fuzz-only
//! constant (never derived via Argon2id) so every iteration exercises the
//! parsing/decryption code paths at libFuzzer speed instead of paying a
//! 64 MiB KDF per input; `open_vault_with_passphrase`'s extra passphrase-
//! slot lookup is intentionally out of scope for the same reason — its
//! *parsing* is identical to `open_vault`'s, already covered here, and its
//! only additional logic (Argon2id derivation) is a known-answer-tested
//! primitive, not untrusted-input parsing.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = crypto::VaultKey::from_bytes([0x42; crypto::KEY_LEN]);
    let _ = vault::open_vault(data, &key);
});
