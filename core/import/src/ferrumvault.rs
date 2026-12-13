//! What an entry of an imported `.ferrumvault` file has to be to be taken
//! into a vault (`FORMAT.md` §6, rules 6 and 7).
//!
//! A `.ferrumvault` file is opened and decrypted by `vault`; that it
//! decrypts says the person importing it knows its passphrase, not that
//! what is in it was written by this app. Until 2026-12-11 its entries were
//! merged as they came: a third-party export had every field checked on the
//! way in, and Ferrum's own format — the one that can carry `digits: 0`, an
//! empty secret, an `updated_at` in the year 292 billion, or megabytes of
//! unknown fields on one account — had none.
//!
//! [`check_ferrumvault_entries`] is that check. It holds an imported entry
//! to what an entry typed by hand or scanned from a link is held to, and
//! adds the two things only a file can do. An entry that fails is left out
//! and reported like any other skipped record — its position, its name, a
//! reason in this crate's own words — and the rest of the import goes
//! ahead. Nothing is repaired: an entry is taken as it is or not at all,
//! with one exception, which is not a repair of the account (see
//! "Timestamps").
//!
//! This is for imports only. The on-device vault is not second-guessed: a
//! file sealed under the device's own key was written by this app (or a
//! later one), and refusing part of it would be losing it.
//!
//! # The rules
//!
//! An entry is taken only if all of these hold:
//!
//! 1. its `secret` is Base32 that decodes to at least one byte (spaces,
//!    lower case and missing padding allowed, as everywhere);
//! 2. its `digits` is 6, 7 or 8;
//! 3. if it is a TOTP entry and gives a `period`, the period is from 15 to
//!    300 seconds (no `period` means 30, as in a link);
//! 4. its `issuer` and its `account` are at most 255 characters each, its
//!    `note` at most 4,096 and its `secret`, as it is stored, at most
//!    1,024 (`vault::TextField` says what a character is). An entry with a
//!    longer one is skipped — never taken with the text cut;
//! 5. its unknown fields are no more than 64 KiB
//!    (`vault::MAX_IMPORT_ENTRY_UNKNOWN_BYTES`, measured by
//!    `vault::unknown_fields_size`). They are kept on import, so that an
//!    account from a later version loses nothing by passing through this
//!    one; without a bound one account could make every later save
//!    megabytes longer. An entry over the bound is skipped — never taken
//!    with the data dropped, which would be losing it without saying so.
//!
//! Rules 1 to 4 are what a link or a manual entry must pass to become an
//! account, what every third-party importer holds its records to, and
//! what `add_entry` checks with this very function
//! ([`why_not_an_account`]) — so nothing this app itself put into a vault
//! fails them: no entry of this app's own export is skipped by these rules.
//! (Whether it then comes in is the merge's business — `FORMAT.md` §6
//! rule 2.)
//!
//! An HOTP entry need not have a `counter`: one without is at counter 0,
//! as on the device (and as a TOTP entry without a `period` is at 30
//! seconds). Until 2026-12-11 such an entry was skipped here, which made
//! this the one state the app could hold and its own backup would not
//! return.
//!
//! # What is deliberately not a rule: the names
//!
//! A link or a manual entry must also have an account name that is not
//! blank. An imported entry need not. That is the one place this check is
//! looser than the other two ways in, and it is on purpose: **a vault can
//! hold an account with a blank name** — a third-party export whose record
//! is named with nothing but spaces is imported as it is, and
//! `VaultHandle::update_entry` stores whatever name it is given — and it
//! works there: it shows codes, under an empty label, and can be renamed.
//! If a blank name were a reason to leave an account out, this app's own
//! backup of such a vault would come back one account short, and the
//! account lost would be one that worked. An account is not refused for
//! what it is called.
//!
//! # Timestamps
//!
//! `created_at` and `updated_at` are brought into the range from 0 to the
//! time of the import: a value later than now becomes now, a negative one
//! becomes 0. This is done to the entry, not held against it.
//!
//! Nothing can have been changed later than the moment it is imported, so
//! that is the latest it is taken to have been. An entry that comes in
//! keeps its dates, and one dated in the future — by a clock that was
//! wrong, or on purpose — would be stored, shown and exported as a change
//! that has not happened yet, and would mislead whatever goes by dates:
//! of two entries a file holds under one `id` with one secret, the newer
//! is the one an import considers (`FORMAT.md` §6).
//!
//! (When this was written the stakes were higher: until 2026-12-12 an
//! imported entry whose `id` was live in the vault replaced it if its
//! `updated_at` was the newer, so an entry dated in the future won, and
//! went on winning against every edit made until that date. Between the
//! vault and a file `updated_at` now decides nothing — `FORMAT.md` §6
//! rule 1.)

use crate::{ImportWarning, Reason};

/// The entries of a `.ferrumvault` file that may be merged, and the ones
/// that may not, each with why.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FerrumVaultBatch {
    /// The entries to merge, in the file's order, timestamps brought into
    /// range.
    pub entries: Vec<vault::Entry>,
    /// How many live entries the file held.
    pub total: usize,
    /// The entries left out: `entries.len() + skipped.len() == total`.
    pub skipped: Vec<ImportWarning>,
}

/// Why `entry` cannot be an account in a vault — the rules of this module —
/// in this crate's own words, or `None` if it can.
///
/// Public for the one other place an entry is made that has to agree with
/// it: adding an account by hand or from a link (`ffi`'s `add_entry`). What
/// can be added on a device is then exactly what a backup of that device
/// will bring back.
pub fn why_not_an_account(entry: &vault::Entry) -> Option<String> {
    why_not(entry).map(Reason::into_text)
}

fn why_not(entry: &vault::Entry) -> Option<Reason> {
    // The secret's length before anything is done with the secret: one of
    // megabytes is refused without being decoded.
    if vault::TextField::Secret.is_too_long(entry.secret.expose()) {
        return Some(Reason::from(vault::TextField::Secret.too_long()));
    }
    if let Err(error) = uri::decode_base32_secret(entry.secret.expose()) {
        return Some(Reason::from_uri("invalid secret", &error));
    }
    if !(otp::MIN_DIGITS..=otp::MAX_DIGITS).contains(&entry.digits) {
        return Some(Reason::out_of_range("digits", otp::MIN_DIGITS.into(), otp::MAX_DIGITS.into(), "", entry.digits.into()));
    }
    match entry.entry_type {
        vault::EntryType::Totp => {
            if let Some(period) = entry.period.filter(|p| !(otp::MIN_PERIOD_SECS..=otp::MAX_PERIOD_SECS).contains(p)) {
                return Some(Reason::out_of_range("period", otp::MIN_PERIOD_SECS, otp::MAX_PERIOD_SECS, " seconds", period));
            }
        }
        // An HOTP entry with no `counter` is at counter 0: that is how
        // the app reads it on the device it came from, and the entry
        // table lets the member be left out. Nothing to check.
        vault::EntryType::Hotp => {}
    }
    if let Some(field) = entry.text_field_over_limit() {
        return Some(Reason::from(field.too_long()));
    }
    if vault::unknown_fields_size(&entry.ext) > vault::MAX_IMPORT_ENTRY_UNKNOWN_BYTES {
        return Some(Reason::from(
            "it carries more unrecognised data than Ferrum accepts (over 64 KiB, from a later version of the app)",
        ));
    }
    None
}

/// Sorts the live entries of an opened `.ferrumvault` file into those that
/// may be merged and those that may not — see this module's documentation
/// for the rules. `unix_time` is the time of the import.
///
/// An entry that is left out takes no part in the merge at all: it is not
/// set beside the entry with its `id`, is not asked about, does not bring
/// a deleted entry back, and is not an entry of the file for any rule.
/// Whatever the vault has under that `id` stays exactly as it is.
pub fn check_ferrumvault_entries(entries: Vec<vault::Entry>, unix_time: i64) -> FerrumVaultBatch {
    let now = unix_time.max(0);
    let mut batch = FerrumVaultBatch { entries: Vec::with_capacity(entries.len()), total: entries.len(), skipped: Vec::new() };

    for (index, mut entry) in entries.into_iter().enumerate() {
        match why_not(&entry) {
            None => {
                entry.created_at = entry.created_at.clamp(0, now);
                entry.updated_at = entry.updated_at.clamp(0, now);
                batch.entries.push(entry);
            }
            Some(reason) => {
                // Which one: its position in the file, from 1, and its name
                // as the app would have shown it — see
                // `ImportWarning::context`.
                let name = match entry.issuer.as_deref().map(str::trim).filter(|issuer| !issuer.is_empty()) {
                    Some(issuer) if !entry.account.trim().is_empty() => format!("{issuer}: {}", entry.account.trim()),
                    Some(issuer) => issuer.to_string(),
                    None => entry.account.trim().to_string(),
                };
                batch.skipped.push(ImportWarning {
                    context: format!("entry {}{}", index + 1, crate::named(&name)),
                    reason: reason.into_text(),
                });
                // (`entry` is dropped here, and its secret wiped with it.)
            }
        }
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    const NOW: i64 = 1_800_000_000;

    fn good(account: &str) -> vault::Entry {
        vault::Entry {
            id: Uuid::new_v4(),
            entry_type: vault::EntryType::Totp,
            issuer: Some("Example".to_string()),
            account: account.to_string(),
            secret: "JBSWY3DPEHPK3PXP".into(),
            algorithm: vault::Algorithm::Sha1,
            digits: 6,
            period: Some(30),
            counter: None,
            note: None,
            favorite: false,
            sort: 0,
            created_at: 1_000,
            updated_at: 2_000,
            ext: Default::default(),
        }
    }

    fn changed(account: &str, change: impl FnOnce(&mut vault::Entry)) -> vault::Entry {
        let mut entry = good(account);
        change(&mut entry);
        entry
    }

    /// An entry whose unknown fields measure exactly `size` bytes.
    fn with_unknown_fields_of(account: &str, size: usize) -> vault::Entry {
        changed(account, |e| {
            // `{"pad":"…"}` is 10 bytes around the padding.
            e.ext.insert("pad".to_string(), serde_json::Value::String("x".repeat(size - 10)));
            assert_eq!(vault::unknown_fields_size(&e.ext), size);
        })
    }

    #[test]
    fn an_entry_no_code_could_come_from_is_left_out_with_its_reason_and_the_rest_are_taken() {
        let hotp = |counter: Option<u64>| {
            changed("hotp", move |e| {
                e.entry_type = vault::EntryType::Hotp;
                e.period = None;
                e.counter = counter;
            })
        };
        // (the entry, and why it is left out — or `None` if it is taken)
        let cases: Vec<(vault::Entry, Option<&str>)> = vec![
            (good("alice"), None),
            (changed("zero period", |e| e.period = Some(0)), Some("period must be between 15 and 300 seconds, got 0")),
            (changed("period 14", |e| e.period = Some(14)), Some("period must be between 15 and 300 seconds, got 14")),
            (changed("period 15", |e| e.period = Some(15)), None),
            (changed("period 300", |e| e.period = Some(300)), None),
            (changed("period 301", |e| e.period = Some(301)), Some("period must be between 15 and 300 seconds, got 301")),
            (
                changed("huge period", |e| e.period = Some(u64::MAX)),
                Some("period must be between 15 and 300 seconds, got 100000 or more"),
            ),
            (changed("no period", |e| e.period = None), None),
            (changed("zero digits", |e| e.digits = 0), Some("digits must be between 6 and 8, got 0")),
            (changed("five digits", |e| e.digits = 5), Some("digits must be between 6 and 8, got 5")),
            (changed("eight digits", |e| e.digits = 8), None),
            (changed("nine digits", |e| e.digits = 9), Some("digits must be between 6 and 8, got 9")),
            (changed("huge digits", |e| e.digits = u32::MAX), Some("digits must be between 6 and 8, got 100000 or more")),
            (
                changed("not base32", |e| e.secret = "!!! not a secret !!!".into()),
                Some("invalid secret: invalid Base32 secret: a character that is not Base32 at position 0"),
            ),
            (changed("empty secret", |e| e.secret = "".into()), Some("invalid secret: empty secret")),
            (changed("blank secret", |e| e.secret = "  ".into()), Some("invalid secret: empty secret")),
            (changed("spaced lower-case secret", |e| e.secret = "jbsw y3dp ehpk 3pxp".into()), None),
            // A name is not a reason: a vault can hold an account with a
            // blank one, and its own backup must bring it back.
            (changed("", |e| e.issuer = None), None),
            (changed("   ", |_| {}), None),
            (changed("", |e| { e.issuer = None; e.digits = 0; }), Some("digits must be between 6 and 8, got 0")),
            (changed("  ", |e| e.period = Some(1)), Some("period must be between 15 and 300 seconds, got 1")),
            (hotp(Some(0)), None),
            (hotp(Some(u64::MAX)), None),
            // No counter is counter 0, as on the device it came from.
            (hotp(None), None),
            (changed("long issuer", |e| e.issuer = Some("i".repeat(256))), Some("the issuer is longer than 255 characters")),
            (changed("at the issuer's limit", |e| e.issuer = Some("i".repeat(255))), None),
            (changed(&"a".repeat(256), |_| {}), Some("the account name is longer than 255 characters")),
            (changed(&"👍".repeat(255), |_| {}), None),
            (changed(&"👍".repeat(256), |_| {}), Some("the account name is longer than 255 characters")),
            (changed("long note", |e| e.note = Some("n".repeat(4_097))), Some("the note is longer than 4,096 characters")),
            (changed("at the note's limit", |e| e.note = Some("é".repeat(4_096))), None),
            // 640 bytes of secret are 1,024 characters; 641 are 1,026.
            (changed("at the secret's limit", |e| e.secret = "A".repeat(1_024).into()), None),
            (
                changed("641 bytes of secret", |e| e.secret = "A".repeat(1_026).into()),
                Some("the secret is longer than 1,024 Base32 characters (640 bytes)"),
            ),
            // As it is stored: a space is a character of it.
            (
                changed("640 bytes and a space", |e| e.secret = format!("{} ", "A".repeat(1_024)).into()),
                Some("the secret is longer than 1,024 Base32 characters (640 bytes)"),
            ),
            (changed("spaced, within the limit", |e| e.secret = format!("{} {}", "a".repeat(512), "a".repeat(504)).into()), None),
            // Too long comes before "not Base32": it is not decoded to find out.
            (
                changed("megabytes", |e| e.secret = "!".repeat(3_000_000).into()),
                Some("the secret is longer than 1,024 Base32 characters (640 bytes)"),
            ),
            // A period means nothing on an HOTP entry, and a counter nothing
            // on a TOTP one: neither is held against it.
            (changed("hotp with a period", |e| { e.entry_type = vault::EntryType::Hotp; e.counter = Some(1); e.period = Some(0); }), None),
            (changed("totp with a counter", |e| e.counter = Some(9)), None),
            (with_unknown_fields_of("at the cap", 65_536), None),
            (
                with_unknown_fields_of("over the cap", 65_537),
                Some("it carries more unrecognised data than Ferrum accepts (over 64 KiB, from a later version of the app)"),
            ),
        ];

        let entries: Vec<vault::Entry> = cases.iter().map(|(entry, _)| entry.clone()).collect();
        let batch = check_ferrumvault_entries(entries, NOW);

        assert_eq!(batch.total, cases.len());
        assert_eq!(batch.entries.len() + batch.skipped.len(), batch.total);
        let mut taken = batch.entries.iter();
        let mut skipped = batch.skipped.iter();
        for (index, (entry, why_not)) in cases.iter().enumerate() {
            match why_not {
                None => assert_eq!(taken.next(), Some(entry), "{}: taken as it is", entry.account),
                Some(reason) => {
                    let warning = skipped.next().unwrap_or_else(|| panic!("{} is left out", entry.account));
                    assert_eq!(warning.reason, *reason, "{}", entry.account);
                    // Reported by its position, from 1, and its name.
                    assert!(warning.context.starts_with(&format!("entry {}", index + 1)), "{}", warning.context);
                }
            }
        }
        assert_eq!((taken.next(), skipped.next()), (None, None));

        // What a skipped entry is called: issuer and account, whichever it
        // has, through the same sanitiser as every other import's names.
        let named: Vec<&str> = batch.skipped.iter().map(|w| w.context.as_str()).collect();
        assert!(named.contains(&"entry 2 (\"Example: zero period\")"), "{named:?}");
        assert!(named.contains(&"entry 20"), "no issuer and no account: the position alone — {named:?}");
        assert!(named.contains(&"entry 21 (\"Example\")"), "a blank account: the issuer alone — {named:?}");

        // No reason repeats a secret, and none is anything but this
        // crate's own words.
        for warning in &batch.skipped {
            assert!(!warning.reason.contains("JBSWY3DP") && !warning.reason.contains("not a secret"), "{}", warning.reason);
        }
    }

    #[test]
    fn a_time_later_than_the_import_or_before_1970_is_brought_into_range_and_the_entry_is_taken() {
        let dated = |created_at: i64, updated_at: i64| {
            changed("dated", move |e| {
                e.created_at = created_at;
                e.updated_at = updated_at;
            })
        };
        let entries = vec![
            dated(1_000, 2_000),
            dated(NOW, NOW),
            dated(NOW + 1, NOW + 1),
            dated(i64::MIN, i64::MAX),
            dated(i64::MAX, i64::MIN),
            dated(-1, -1),
            dated(0, 0),
        ];
        let batch = check_ferrumvault_entries(entries.clone(), NOW);
        assert!(batch.skipped.is_empty(), "a date is never a reason to leave an account out");
        assert_eq!(
            batch.entries.iter().map(|e| (e.created_at, e.updated_at)).collect::<Vec<_>>(),
            vec![(1_000, 2_000), (NOW, NOW), (NOW, NOW), (0, NOW), (NOW, 0), (0, 0), (0, 0)]
        );
        // Nothing else about any of them is changed.
        for (taken, original) in batch.entries.iter().zip(&entries) {
            let mut same_but_for_the_dates = original.clone();
            same_but_for_the_dates.created_at = taken.created_at;
            same_but_for_the_dates.updated_at = taken.updated_at;
            assert_eq!(*taken, same_but_for_the_dates);
        }

        // A clock that reads before 1970 does not turn the range inside
        // out.
        let batch = check_ferrumvault_entries(vec![dated(5, 5)], -100);
        assert_eq!((batch.entries[0].created_at, batch.entries[0].updated_at), (0, 0));
    }

    #[test]
    fn an_entry_dated_in_the_future_is_taken_as_changed_at_the_moment_it_is_imported() {
        // What bringing a date into range is for, through the real merge,
        // with every time chosen here.
        let id = Uuid::new_v4();
        let version = |account: &str, updated_at: i64| {
            changed(account, |e| {
                e.id = id;
                e.updated_at = updated_at;
            })
        };
        let checked = |entries: Vec<vault::Entry>, now: i64| check_ferrumvault_entries(entries, now).entries;
        let empty = vault::VaultContents::new(Uuid::new_v4());

        // New here, imported at 1,000 and dated at the end of time: it is
        // stored as changed at 1,000. Merged as it came, unchecked, it is
        // stored with its date.
        let in_the_future = || vec![version("dated in the future", i64::MAX)];
        let (stored, _) = vault::prepare_import(&empty, checked(in_the_future(), 1_000)).apply(&empty, &[], 1_000).unwrap();
        assert_eq!(stored.entries[0].updated_at, 1_000);
        let (unchecked, _) = vault::prepare_import(&empty, in_the_future()).apply(&empty, &[], 1_000).unwrap();
        assert_eq!(unchecked.entries[0].updated_at, i64::MAX);

        // Of two entries a file holds under one id with one secret, the
        // newer is the one
        // considered. Dated in the future, neither is newer than the
        // other — both were changed, at the latest, now — and it is the
        // first. Unchecked, the later date wins.
        let twice = || vec![version("first in the file", i64::MAX - 1), version("second in the file", i64::MAX)];
        let (stored, report) = vault::prepare_import(&empty, checked(twice(), 1_000)).apply(&empty, &[], 1_000).unwrap();
        assert_eq!((report.added, report.skipped), (1, 1));
        assert_eq!((stored.entries[0].account.as_str(), stored.entries[0].updated_at), ("first in the file", 1_000));
        let (unchecked, _) = vault::prepare_import(&empty, twice()).apply(&empty, &[], 1_000).unwrap();
        assert_eq!(unchecked.entries[0].account, "second in the file");

        // Against the vault's own entry of that id a date decides nothing
        // at all, in the future or not: the file's copy has another name,
        // and that is asked about. "Use the file's" stamps the entry with
        // the time of the import, not with anything the file says.
        let here = vault::VaultContents::with_entries(Uuid::new_v4(), vec![version("here", 500)]);
        for (what, dated) in [("in the future", i64::MAX), ("long ago", 1)] {
            let prepared = vault::prepare_import(&here, checked(vec![version("renamed in the file", dated)], 1_000));
            assert_eq!(prepared.conflicts().len(), 1, "{what}");
            let (kept, report) = prepared.apply(&here, &[vault::ConflictChoice::KeepExisting], 1_000).unwrap();
            assert_eq!((&kept, report.skipped), (&here, 1), "{what}");
            let (edited, report) = prepared.apply(&here, &[vault::ConflictChoice::UseIncoming], 1_000).unwrap();
            assert_eq!(report.updated, 1, "{what}");
            assert_eq!((edited.entries[0].account.as_str(), edited.entries[0].updated_at), ("renamed in the file", 1_000), "{what}");
        }
    }
}
