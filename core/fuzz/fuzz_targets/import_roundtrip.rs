//! Fuzz what happens to an importer's output *after* parsing: whatever
//! entries any text importer returns must survive the path every import
//! takes in the app — `vault::merge_entries` (into an empty vault) ->
//! `vault::seal_vault` -> `vault::open_vault` — and read back exactly as
//! they went in.
//!
//! The other `import_*` targets only assert that parsing never panics. That
//! is why they could not see the bug this target exists for (found on
//! 2026-12-11): an importer returned a perfectly good-looking entry whose
//! `ext` map held a key named like one of the entry's own fields; the vault
//! sealed without complaint and could never be opened again. A parser can
//! be panic-free and still hand back something that destroys the vault on
//! the next launch — so this target checks the property that actually
//! matters, for every importer that takes text: CXF, Aegis, 2FAS, Proton
//! Authenticator and the plain `otpauth://` list (which is also Ente's
//! format). One input is offered to all five; most inputs mean something to
//! at most one of them.
//!
//! The vault key is a fixed, fuzz-only constant, as in `vault_open`: no
//! Argon2id runs here, so the target stays at libFuzzer speed.
#![no_main]

use libfuzzer_sys::fuzz_target;

const UNIX_TIME: i64 = 1_700_000_000;

/// Panics (which libFuzzer reports as a crash and saves the input for) if
/// `entries` cannot be merged, sealed and opened again unchanged.
///
/// The messages name the importer and the step only — never the entries,
/// the input or the underlying error, which can quote both (I2 applies to
/// this harness like any other code; the saved artifact reproduces it all).
fn must_survive_save_and_reopen(importer: &str, entries: &[vault::Entry]) {
    if entries.is_empty() {
        return;
    }

    let key = crypto::VaultKey::from_bytes([0x42; crypto::KEY_LEN]);
    // `Default::default()` is the nil UUID: the vault id plays no part in
    // what is being checked, and this crate has no `uuid` dependency.
    let empty = vault::VaultContents::new(Default::default());
    let (merged, _report) = vault::merge_entries(&empty, entries, UNIX_TIME);

    let Ok(sealed) = vault::seal_vault(&merged, &key) else {
        panic!("{importer}: importer output could not be sealed");
    };
    let Ok(reopened) = vault::open_vault(&sealed, &key) else {
        panic!("{importer}: a vault sealed from importer output could not be opened again");
    };
    // Everything, not only the entries: a stray `deleted_at` that reached
    // an entry would come back as a tombstone here, and the comparison
    // would see one entry fewer.
    assert!(
        reopened == merged,
        "{importer}: importer output changed between being sealed and being opened again"
    );
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(batch) = import::parse_cxf(text, UNIX_TIME) {
        must_survive_save_and_reopen("cxf", &batch.entries);
    }
    if let Ok(batch) = import::parse_aegis_export(text, UNIX_TIME) {
        must_survive_save_and_reopen("aegis", &batch.entries);
    }
    if let Ok(batch) = import::parse_twofas_export(text, UNIX_TIME) {
        must_survive_save_and_reopen("twofas", &batch.entries);
    }
    if let Ok(batch) = import::parse_proton_export(text, UNIX_TIME) {
        must_survive_save_and_reopen("proton", &batch.entries);
    }
    // The plain list is the one importer with no format error of its own:
    // it only refuses input over the import limits (`import::ImportLimit`).
    if let Ok(batch) = import::parse_plain_otpauth_list(text, UNIX_TIME) {
        must_survive_save_and_reopen("plain_list", &batch.entries);
    }
});
