//! Fuzz what happens to an importer's output *after* parsing: whatever
//! entries any text importer returns must survive the path every import
//! takes in the app — `vault::prepare_import` and its `apply` (into an
//! empty vault) -> `vault::seal_vault` -> `vault::open_vault` — and read
//! back exactly as they went in, **every one of them**: an import into an
//! empty vault has nothing to ask, and the entries of one file are never
//! duplicates of each other (`FORMAT.md` §6 rule 2; until 2026-12-12 the
//! second of two entries with one secret, issuer and account was dropped
//! here).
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
//! **Ids.** Every entry an importer returns has an `id` of its own (a fresh
//! random one: `FORMAT.md` §6 rule 4), and the first check relies on that:
//! with all ids different, all entries are new to an empty vault. A file
//! in Ferrum's own format, made by something else, need not be like that —
//! it can hold one `id` many times — and what an import does then was
//! decided on 2026-12-13: entries under one `id` with different secrets
//! are different accounts and all come in, all but one under a new `id`;
//! with the same secret the newest stands. So the same entries are merged
//! a second time **with every one of them under one `id`**, and no secret
//! may be lost by it (`must_lose_no_secret_under_one_id`).
//!
//! The vault key is a fixed, fuzz-only constant, as in `vault_open`: no
//! Argon2id runs here, so the target stays at libFuzzer speed.
#![no_main]

use libfuzzer_sys::fuzz_target;

const UNIX_TIME: i64 = 1_700_000_000;

/// Panics (which libFuzzer reports as a crash and saves the input for) if
/// `entries` cannot all be merged, sealed and opened again unchanged.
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
    let prepared = vault::prepare_import(&empty, entries.to_vec());
    assert!(
        prepared.conflicts().is_empty(),
        "{importer}: an import into an empty vault asked which account to keep"
    );
    let Ok((merged, report)) = prepared.apply(&empty, &[], UNIX_TIME) else {
        panic!("{importer}: an import that asks nothing could not be carried out");
    };
    // Every entry an importer returns has an id of its own, so every one
    // of them is new to an empty vault — whatever else two of them share.
    assert!(
        report.added == entries.len() && merged.entries.len() == entries.len(),
        "{importer}: not every imported entry reached the vault"
    );
    must_read_back_as_sealed(importer, &merged, &key);

    must_lose_no_secret_under_one_id(importer, entries, &key);
}

/// Panics if `merged` does not come back from being sealed and opened
/// exactly as it is.
fn must_read_back_as_sealed(importer: &str, merged: &vault::VaultContents, key: &crypto::VaultKey) {
    let Ok(sealed) = vault::seal_vault(merged, key) else {
        panic!("{importer}: importer output could not be sealed");
    };
    let Ok(reopened) = vault::open_vault(&sealed, key) else {
        panic!("{importer}: a vault sealed from importer output could not be opened again");
    };
    // Everything, not only the entries: a stray `deleted_at` that reached
    // an entry would come back as a tombstone here, and the comparison
    // would see one entry fewer. (And a vault in which an id is on two
    // entries would be settled as it is opened, and come back different.)
    assert!(
        reopened == *merged,
        "{importer}: importer output changed between being sealed and being opened again"
    );
}

/// The same entries as a file from elsewhere could hold them — **all under
/// one `id`** — merged into an empty vault. Panics unless exactly one
/// entry comes in for each secret among them, every `id` in the vault is
/// on one entry, the shared `id` is on the entry with the secret of the
/// file's first, and the vault reads back as it was sealed.
fn must_lose_no_secret_under_one_id(importer: &str, entries: &[vault::Entry], key: &crypto::VaultKey) {
    let Some(first) = entries.first() else {
        return;
    };
    let under_one_id: Vec<vault::Entry> =
        entries.iter().map(|entry| vault::Entry { id: first.id, ..entry.clone() }).collect();

    let empty = vault::VaultContents::new(Default::default());
    let prepared = vault::prepare_import(&empty, under_one_id);
    assert!(
        prepared.conflicts().is_empty(),
        "{importer}: an import into an empty vault asked which account to keep (one id)"
    );
    let Ok((merged, report)) = prepared.apply(&empty, &[], UNIX_TIME) else {
        panic!("{importer}: an import that asks nothing could not be carried out (one id)");
    };

    // The secrets the file holds, each once — as stored, which is how an
    // import tells two entries under one id apart.
    let mut secrets: Vec<&str> = entries.iter().map(|entry| entry.secret.expose().as_str()).collect();
    secrets.sort_unstable();
    secrets.dedup();
    let mut in_the_vault: Vec<&str> = merged.entries.iter().map(|entry| entry.secret.expose().as_str()).collect();
    in_the_vault.sort_unstable();
    assert!(
        in_the_vault == secrets,
        "{importer}: under one id, the vault does not hold each of the file's secrets once"
    );
    assert!(
        report.added == secrets.len() && report.updated == 0 && report.skipped == entries.len() - secrets.len(),
        "{importer}: under one id, the counts are not one added for each secret and the rest skipped"
    );

    let mut ids: Vec<_> = merged.entries.iter().map(|entry| entry.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert!(ids.len() == merged.entries.len(), "{importer}: under one id, an id came in on two entries");
    assert!(
        merged.entries.iter().any(|entry| entry.id == first.id && entry.secret == first.secret),
        "{importer}: under one id, the id is not on the entry with the secret of the file's first"
    );

    must_read_back_as_sealed(importer, &merged, key);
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
