//! Whatever an importer produces must survive being saved.
//!
//! Every importer's own unit tests stop at "the parser returned these
//! entries". That is not where an import ends in the app: `ffi`'s
//! `VaultHandle` merges the entries into the vault, seals it, writes the
//! file — and on the next launch has to *open* that file again. These tests
//! take each importer's output through that same path
//! (`vault::prepare_import` -> `vault::seal_vault` -> `vault::open_vault`)
//! and require that it opens, with every entry exactly as it was imported.
//!
//! The `*_colliding_keys.json` fixtures are the regression cases for a bug
//! found on 2026-12-11: the Aegis, 2FAS, CXF and Proton importers used to
//! copy every key they didn't recognise on a third-party record into
//! `vault::Entry::ext`, which is flattened into the entry's own JSON
//! object. A key named like one of the entry's own fields (`id`, `secret`,
//! `account`, `note`, `sort`, `deleted_at`, ...) then either duplicated
//! that field — the vault sealed fine and could never be opened again — or,
//! with a plausible value under an absent optional field, silently became
//! that field (`"deleted_at": 1` turned a freshly imported account into a
//! tombstone). Each fixture carries both kinds on the levels its format's
//! "unknown key" path used to read.

use std::fs;

const UNIX_TIME: i64 = 1_700_000_000;

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("fixture {name} must be readable: {e}"))
}

/// The path an import takes after parsing: merge into the vault (an empty
/// one here), seal, and — on the next launch — open. Returns what the
/// reopened vault holds, having already required that it is exactly what
/// was merged in.
fn save_and_reopen(imported: &[vault::Entry]) -> Vec<vault::Entry> {
    let key = crypto::VaultKey::from_bytes([0x42; crypto::KEY_LEN]);

    let empty = vault::VaultContents::new(uuid::Uuid::new_v4());
    // Nothing in an empty vault for an entry to be a duplicate of, and the
    // entries of one file are never duplicates of each other: the import
    // asks nothing, and every entry comes in.
    let prepared = vault::prepare_import(&empty, imported.to_vec());
    assert!(prepared.conflicts().is_empty(), "an import into an empty vault has nothing to ask");
    let (merged, report) = prepared.apply(&empty, &[], UNIX_TIME).expect("an import that asks nothing needs no choices");
    assert_eq!(report.added, imported.len(), "every imported entry is new to an empty vault");
    assert_eq!(merged.entries, imported, "and is merged in exactly as it was imported");

    let sealed = vault::seal_vault(&merged, &key).expect("sealing imported entries must succeed");
    let reopened =
        vault::open_vault(&sealed, &key).expect("a vault holding freshly imported entries must open again");

    assert_eq!(reopened, merged, "saving and reopening must not change an imported entry");
    // Live, every one: had a record's stray `deleted_at` reached an entry,
    // it would have come back from the file as a tombstone instead.
    assert!(reopened.tombstones.is_empty(), "a freshly imported entry is live");
    reopened.entries
}

fn by_account<'e>(entries: &'e [vault::Entry], account: &str) -> &'e vault::Entry {
    entries
        .iter()
        .find(|e| e.account == account)
        .unwrap_or_else(|| panic!("an entry for account {account:?} must be present"))
}

/// What must hold for every entry an importer hands back, whatever the
/// source record carried: nothing in `ext`, unsorted, stamped with the
/// import time. (That it is *live* is `save_and_reopen`'s to check: a
/// `vault::Entry` has no way to be anything else until it has been through
/// a file.)
fn assert_clean_import(entry: &vault::Entry) {
    assert!(entry.ext.is_empty(), "an importer must not put third-party keys into `ext`");
    assert_eq!(entry.sort, 0);
    assert!(!entry.favorite);
    assert_eq!(entry.created_at, UNIX_TIME);
    assert_eq!(entry.updated_at, UNIX_TIME);
}

#[test]
fn aegis_record_with_colliding_extra_keys_survives_save_and_reopen() {
    let batch = import::parse_aegis_export(&fixture("aegis_colliding_keys.json"), UNIX_TIME).unwrap();
    assert_eq!(batch.total, 2);
    assert_eq!(batch.entries.len(), 2, "extra keys must not stop an otherwise valid entry importing");
    assert!(batch.skipped.is_empty());
    batch.entries.iter().for_each(assert_clean_import);

    let reopened = save_and_reopen(&batch.entries);
    reopened.iter().for_each(assert_clean_import);

    // Entry-level `id`/`account`/`secret`/`sort`/`deleted_at`/`created_at`
    // and info-level `id`/`account`/`note`/`counter` must not have reached
    // the real fields.
    let alice = by_account(&reopened, "alice");
    assert_eq!(alice.id, by_account(&batch.entries, "alice").id);
    assert_eq!(alice.entry_type, vault::EntryType::Totp);
    assert_eq!(alice.issuer, Some("Example".to_string()));
    assert_eq!(alice.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(alice.algorithm, vault::Algorithm::Sha1);
    assert_eq!(alice.digits, 6);
    assert_eq!(alice.period, Some(30));
    assert_eq!(alice.counter, None);
    assert_eq!(alice.note, None, "Aegis's own `note` was empty; `info.note` is not a note");

    // The quiet variant: a numeric entry-level `deleted_at` and an
    // info-level `period`/`note` on an HOTP entry.
    let bob = by_account(&reopened, "bob");
    assert_eq!(bob.entry_type, vault::EntryType::Hotp);
    assert_eq!(bob.secret, "KRSXG5CTMVRXEZLU");
    assert_eq!(bob.algorithm, vault::Algorithm::Sha256);
    assert_eq!(bob.counter, Some(5));
    assert_eq!(bob.period, None, "an HOTP entry has no period, whatever `info.period` said");
    assert_eq!(bob.note, None);
}

#[test]
fn twofas_record_with_colliding_extra_keys_survives_save_and_reopen() {
    let batch = import::parse_twofas_export(&fixture("twofas_colliding_keys.json"), UNIX_TIME).unwrap();
    assert_eq!(batch.total, 2);
    assert_eq!(batch.entries.len(), 2, "extra keys must not stop an otherwise valid service importing");
    assert!(batch.skipped.is_empty());
    batch.entries.iter().for_each(assert_clean_import);

    let reopened = save_and_reopen(&batch.entries);
    reopened.iter().for_each(assert_clean_import);

    // Service-level `id`/`account`/`note`/`sort`/`deleted_at` and otp-level
    // `id`/`secret`/`type`/`created_at` must not have reached the real
    // fields.
    let alice = by_account(&reopened, "alice");
    assert_eq!(alice.id, by_account(&batch.entries, "alice").id);
    assert_eq!(alice.entry_type, vault::EntryType::Totp);
    assert_eq!(alice.issuer, Some("Example".to_string()));
    assert_eq!(alice.secret, "JBSWY3DPEHPK3PXP", "the service's own `secret`, not `otp.secret`");
    assert_eq!(alice.algorithm, vault::Algorithm::Sha1);
    assert_eq!(alice.digits, 6);
    assert_eq!(alice.period, Some(30));
    assert_eq!(alice.counter, None);
    assert_eq!(alice.note, None);

    // The quiet variant: a numeric service-level `deleted_at`, a string
    // `note`, and an otp-level numeric `sort`.
    let carol = by_account(&reopened, "carol");
    assert_eq!(carol.entry_type, vault::EntryType::Hotp);
    assert_eq!(carol.issuer, Some("HotpIssuer".to_string()));
    assert_eq!(carol.secret, "KRSXG5CTMVRXEZLU");
    assert_eq!(carol.counter, Some(5));
    assert_eq!(carol.period, None);
    assert_eq!(carol.note, None);
}

#[test]
fn cxf_credential_with_colliding_extra_keys_survives_save_and_reopen() {
    let batch = import::parse_cxf(&fixture("cxf_colliding_keys.json"), UNIX_TIME).unwrap();
    assert_eq!(batch.total, 2);
    assert_eq!(batch.entries.len(), 2, "extra keys must not stop an otherwise valid credential importing");
    assert!(batch.skipped.is_empty());
    batch.entries.iter().for_each(assert_clean_import);

    let reopened = save_and_reopen(&batch.entries);
    reopened.iter().for_each(assert_clean_import);

    // Credential-level `id`/`account`/`note`/`sort`/`favorite`/
    // `created_at`/`updated_at`/`deleted_at` must not have reached the
    // real fields.
    let alice = by_account(&reopened, "alice@example.com");
    assert_eq!(alice.id, by_account(&batch.entries, "alice@example.com").id);
    assert_eq!(alice.entry_type, vault::EntryType::Totp);
    assert_eq!(alice.issuer, Some("Example".to_string()));
    assert_eq!(alice.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(alice.algorithm, vault::Algorithm::Sha1);
    assert_eq!(alice.digits, 6);
    assert_eq!(alice.period, Some(30));
    assert_eq!(alice.counter, None);
    assert_eq!(alice.note, None);

    // The quiet variant: a numeric `deleted_at`, a string `note`, and a
    // numeric `counter` on a TOTP credential.
    let bob = by_account(&reopened, "bob@example.com");
    assert_eq!(bob.secret, "KRSXG5CTMVRXEZLU");
    assert_eq!(bob.algorithm, vault::Algorithm::Sha256);
    assert_eq!(bob.digits, 8);
    assert_eq!(bob.counter, None, "a TOTP entry has no counter, whatever the credential said");
    assert_eq!(bob.note, None);
}

#[test]
fn proton_entry_with_colliding_extra_keys_survives_save_and_reopen() {
    let batch = import::parse_proton_export(&fixture("proton_colliding_keys.json"), UNIX_TIME).unwrap();
    assert_eq!(batch.total, 2);
    assert_eq!(batch.entries.len(), 2, "extra keys must not stop an otherwise valid entry importing");
    assert!(batch.skipped.is_empty());
    batch.entries.iter().for_each(assert_clean_import);

    let reopened = save_and_reopen(&batch.entries);
    reopened.iter().for_each(assert_clean_import);

    // Entry-level `secret`/`account`/`sort`/`type`/`deleted_at` and
    // content-level `id`/`secret`/`account`/`note`/`created_at` must not
    // have reached the real fields.
    let alice = by_account(&reopened, "alice");
    assert_eq!(alice.id, by_account(&batch.entries, "alice").id);
    assert_eq!(alice.entry_type, vault::EntryType::Totp);
    assert_eq!(alice.issuer, Some("MYISSUER".to_string()));
    assert_eq!(alice.secret, "JBSWY3DPEHPK3PXP", "the secret from `content.uri`, nothing else");
    assert_eq!(alice.algorithm, vault::Algorithm::Sha256);
    assert_eq!(alice.digits, 8);
    assert_eq!(alice.period, Some(15));
    assert_eq!(alice.note, Some("A note".to_string()), "the entry's own `note`, not `content.note`");

    // The quiet variant: a numeric entry-level `deleted_at`, and a
    // content-level `note`/`period` on an HOTP-shaped entry with no note
    // of its own.
    let work = by_account(&reopened, "work");
    assert_eq!(work.entry_type, vault::EntryType::Hotp);
    assert_eq!(work.issuer, Some("bob".to_string()));
    assert_eq!(work.secret, "KRSXG5CTMVRXEZLU");
    assert_eq!(work.counter, Some(7));
    assert_eq!(work.period, None);
    assert_eq!(work.note, None);
}

/// The ordinary sample fixtures (several of which carry an unknown vendor
/// field of their own) take the same path, for every importer in the crate
/// — including the three whose records have no "unknown key" concept at
/// all (Google migration, plain list, Ente), so a regression in any of
/// them is caught here rather than on a user's next launch.
#[test]
fn every_importers_sample_fixture_survives_save_and_reopen() {
    let migration_uri = fixture("google_migration_sample.txt");
    let batches: Vec<(&str, Vec<vault::Entry>)> = vec![
        ("cxf", import::parse_cxf(&fixture("cxf_sample.json"), UNIX_TIME).unwrap().entries),
        (
            "aegis",
            import::parse_aegis_export(&fixture("aegis_sample.json"), UNIX_TIME).unwrap().entries,
        ),
        (
            "twofas",
            import::parse_twofas_export(&fixture("twofas_sample.json"), UNIX_TIME).unwrap().entries,
        ),
        (
            "proton",
            import::parse_proton_export(&fixture("proton_authenticator_sample.json"), UNIX_TIME)
                .unwrap()
                .entries,
        ),
        (
            "plain_list",
            import::parse_plain_otpauth_list(&fixture("plain_otpauth_list_sample.txt"), UNIX_TIME)
                .unwrap()
                .entries,
        ),
        (
            "ente",
            import::parse_ente_export(&fixture("ente_plain_sample.txt"), UNIX_TIME).unwrap().entries,
        ),
        (
            "google_migration",
            import::parse_migration_uri(migration_uri.lines().next().unwrap(), UNIX_TIME)
                .unwrap()
                .entries,
        ),
    ];

    for (importer, entries) in batches {
        assert!(!entries.is_empty(), "{importer}: the sample fixture must yield at least one entry");
        assert!(
            entries.iter().all(|e| e.ext.is_empty()),
            "{importer}: an importer must not put third-party keys into `ext`"
        );
        let reopened = save_and_reopen(&entries);
        assert_eq!(reopened.len(), entries.len(), "{importer}");
    }
}
