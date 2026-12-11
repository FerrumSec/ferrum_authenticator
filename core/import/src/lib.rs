//! Third-party export format importers.
//!
//! Sprint S5 added the two non-Ferrum formats FR-IM-2/FR-IM-3 need: Google
//! Authenticator's `otpauth-migration://` export batches, and a plain
//! `otpauth://` list (one URI per line). Sprint S6 adds CXF 1.0 JSON
//! (FR-IM-4) and the Aegis, 2FAS, Ente Auth, and Proton Authenticator
//! plaintext exports (FR-IM-5).
//!
//! Every importer in this crate is synchronous and side-effect free: it
//! never touches disk, the clock, or the network (invariant I1) and never
//! merges into an existing vault itself — it produces a plain list of
//! fresh [`vault::Entry`] values (always with a brand-new `id`, per
//! `FORMAT.md`'s merge rule 4) and hands the merge decision to
//! `vault::merge_entries`, called by the caller (`ffi`).
//!
//! **A shared discipline across every module here (invariant I2): what an
//! importer says is wrong with input it could not use repeats nothing of
//! that input.** A file that does not import is still a file full of
//! secrets, and a secret is not always in the field meant for it — so the
//! rule is not "never the `secret` field", it is "nothing from the file":
//!
//! - a whole-file error is text written in this crate, with at most a line
//!   and a column (`vault::json_fault`) — never the JSON parser's own
//!   message, which quotes a value of the wrong type;
//! - a skipped record's [`ImportWarning`] gives a *reason* that can only be
//!   made from this crate's own text and a small number (`Reason`);
//! - a bad line's `plain_list::BadLine` gives its line number and
//!   `uri::UriError`'s message, which by that type's construction holds no
//!   input;
//! - a number the file gave — digits, a period, a version — is repeated
//!   only up to `uri::REPORTED_NUMBER_CAP`.
//!
//! **The one thing from the file that an importer does say back is a
//! skipped record's name**, in that record's [`ImportWarning::context`],
//! beside its position. The report exists so that the user can see *which*
//! accounts did not come over before retiring the other app, and "entry 3"
//! does not tell them; the name of a record that was skipped is the same
//! kind of data as the name of one that was imported, which the app shows
//! anyway. It is the name field only, cleaned and cut to length
//! ([`name_for_context`]), and it appears nowhere else — not in the reason,
//! not in an error, not in another record's context.
//!
//! These texts are put on the import result screen as they are.
//! `tests/no_input_in_errors.rs` holds every importer to all of this.
//!
//! **A second shared discipline: every entry an importer produces has an
//! empty [`vault::Entry::ext`].** An importer reads the fields it maps and
//! ignores every other key on the source record; it never copies a key it
//! doesn't recognise into `ext`. `ext` is flattened into the same JSON
//! object as the entry's own fields and exists only so that *Ferrum's own*
//! format can grow (I9) — a third-party key copied into it that is named
//! like an entry field (today's, or one a later version adds) is written
//! next to or in place of the real field, and the vault either can never be
//! opened again or opens with a field the entry never had. Four importers
//! here did exactly that until 2026-12-11. `vault`'s seal path now refuses
//! to write such a key and `ffi` reads every vault back before writing it,
//! but neither is a licence to put anything in `ext` here:
//! `tests/import_seal_roundtrip.rs` and the `import_roundtrip` fuzz target
//! hold every importer to "what you return must survive seal -> open,
//! unchanged".

pub mod aegis;
pub mod cxf;
pub mod ente;
pub mod google_migration;
pub mod plain_list;
mod protobuf;
pub mod proton;
pub mod twofas;

pub use aegis::{parse_aegis_export, AegisBatch, AegisError};
pub use cxf::{parse_cxf, write_cxf, CxfBatch, CxfError, CxfExport};
pub use ente::{parse_ente_export, EnteBatch, EnteError};
pub use google_migration::{parse_migration_uri, GoogleMigrationBatch, GoogleMigrationError};
pub use plain_list::{parse_plain_otpauth_list, BadLine, PlainListBatch, PlainListError};
pub use proton::{parse_proton_export, ProtonBatch, ProtonError};
pub use twofas::{parse_twofas_export, TwoFasBatch, TwoFasError};

/// The limits every importer here holds its input to — the same two
/// numbers `vault::open_vault_with_passphrase` applies to a `.ferrumvault`
/// file, so "an import" means one thing across the core (owner's decision,
/// 2026-12-11): at most 8 MiB of input, yielding at most 5,000 accounts.
pub use vault::{MAX_IMPORT_BYTES, MAX_IMPORT_ENTRIES};

/// Why an importer refused its input outright. Every importer checks these
/// itself, so they hold for any caller (the `ffi` crate, a fuzz target, a
/// test) rather than depending on one of them remembering to.
///
/// - The **size** is checked before the input is parsed at all.
/// - The **counts** are checked as records are read, so an importer stops
///   at the first record past a limit instead of building a result it is
///   about to throw away — and always before anything is handed back to be
///   merged into a vault.
///
/// `TooManyUnusable` bounds the other list an importer returns — bad lines,
/// skipped records — to the same number as the accounts. Without it the
/// account limit alone would not bound the result: 8 MiB of two-character
/// lines is four million bad-line records, each with its reason text.
///
/// The messages are fixed text. Nothing from the input is ever quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportLimit {
    /// More than [`MAX_IMPORT_BYTES`] of input.
    #[error("{}", vault::IMPORT_TOO_LARGE)]
    TooLarge,
    /// More than [`MAX_IMPORT_ENTRIES`] accounts.
    #[error("{}", vault::IMPORT_TOO_MANY_ENTRIES)]
    TooManyAccounts,
    /// More than [`MAX_IMPORT_ENTRIES`] lines or records that could not be
    /// turned into an account.
    #[error("{IMPORT_TOO_MANY_UNUSABLE}")]
    TooManyUnusable,
}

/// What [`ImportLimit::TooManyUnusable`] says.
pub const IMPORT_TOO_MANY_UNUSABLE: &str = "the import holds more than 5,000 lines or records that could not be used";

impl ImportLimit {
    /// This limit's message, as the fixed text it is.
    pub fn text(self) -> &'static str {
        match self {
            ImportLimit::TooLarge => vault::IMPORT_TOO_LARGE,
            ImportLimit::TooManyAccounts => vault::IMPORT_TOO_MANY_ENTRIES,
            ImportLimit::TooManyUnusable => IMPORT_TOO_MANY_UNUSABLE,
        }
    }
}

impl ImportLimit {
    /// The first thing every importer does with its input.
    pub(crate) fn check_size(input_len: usize) -> Result<(), ImportLimit> {
        if input_len > MAX_IMPORT_BYTES {
            Err(ImportLimit::TooLarge)
        } else {
            Ok(())
        }
    }

    /// Called before an importer keeps one more account: `kept` is how many
    /// it holds already.
    pub(crate) fn room_for_account(kept: usize) -> Result<(), ImportLimit> {
        if kept >= MAX_IMPORT_ENTRIES {
            Err(ImportLimit::TooManyAccounts)
        } else {
            Ok(())
        }
    }

    /// Called before an importer keeps one more bad line or skipped
    /// record: `kept` is how many it holds already.
    pub(crate) fn room_for_unusable(kept: usize) -> Result<(), ImportLimit> {
        if kept >= MAX_IMPORT_ENTRIES {
            Err(ImportLimit::TooManyUnusable)
        } else {
            Ok(())
        }
    }
}

/// Parses another app's export — JSON, with every account's seed in it —
/// into a tree that is wiped when the importer is done with it
/// ([`vault::SecretJson`]: every string in it is overwritten when it is
/// dropped, on success and on every error path alike). The JSON importers
/// all read their input through this, and take what they need out of the
/// tree by reference; none of them holds a second, plain copy of it.
///
/// The error is [`vault::json_fault`]'s: the kind of problem and its line
/// and column, never the parser's own message.
pub(crate) fn read_secret_json(text: &str) -> Result<vault::SecretJson, String> {
    serde_json::from_str::<vault::SecretJson>(text).map_err(|e| vault::json_fault(&e))
}

/// Why one record of another app's export was not imported, as it is shown
/// on the import result screen.
///
/// **A reason cannot contain anything from the file.** It can only be made
/// from text written in this crate, from a number that goes through
/// `uri::reported_number`, or from a `uri::UriError` (whose own types rule
/// out input text). There is no way to make one from a `String`. A record
/// that is skipped can still hold a live secret — in the right field, or in
/// the wrong one — and the reason is put on screen as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reason(String);

impl Reason {
    /// "`what` must be between `min` and `max``unit`, got `got`". `got` is
    /// what the file said; it is repeated only while it is small.
    pub(crate) fn out_of_range(what: &'static str, min: u64, max: u64, unit: &'static str, got: u64) -> Self {
        Reason(format!(
            "{what} must be between {min} and {max}{unit}, got {}",
            uri::ReportedNumber(uri::reported_number(got))
        ))
    }

    /// `what`, a colon, and what `uri` says is wrong with a secret or a
    /// link — fixed text and positions, by `uri::UriError`'s types.
    pub(crate) fn from_uri(what: &'static str, error: &uri::UriError) -> Self {
        Reason(format!("{what}: {error}"))
    }

    /// For a record whose type this importer does not read. The kinds this
    /// crate knows by name are named — from the list here, not by repeating
    /// what the file had in the place of a type.
    pub(crate) fn unsupported_type(found: &str) -> Self {
        const KNOWN: [(&str, &str); 3] = [
            ("steam", "Steam codes are not supported"),
            ("motp", "mOTP codes are not supported"),
            ("yandex", "Yandex codes are not supported"),
        ];
        KNOWN
            .iter()
            .find(|(name, _)| found.eq_ignore_ascii_case(name))
            .map_or(Reason::from("this type of entry is not supported"), |(_, reason)| Reason::from(*reason))
    }

    /// For a record whose algorithm is not one of the three this app
    /// generates codes with.
    pub(crate) fn unsupported_algorithm(found: &str) -> Self {
        if found.eq_ignore_ascii_case("md5") {
            Reason::from("the MD5 algorithm is not supported")
        } else {
            Reason::from("unsupported algorithm (only SHA1, SHA256 and SHA512 are read)")
        }
    }

    pub(crate) fn into_text(self) -> String {
        self.0
    }
}

/// Text written in this crate.
impl From<&'static str> for Reason {
    fn from(text: &'static str) -> Self {
        Reason(text.to_string())
    }
}

/// The most characters of a record's name that its context shows, the
/// ellipsis included.
pub const MAX_NAME_IN_CONTEXT: usize = 80;

/// A skipped record's name as its context shows it, or `None` if there is
/// nothing left of it to show.
///
/// The name comes from the file and is put on screen, in a list with one
/// row per skipped record, so it is made safe for exactly that:
///
/// - **one line.** Every whitespace or control character — a line break, a
///   tab, a NUL, U+2028 — counts as a gap between words; each gap becomes a
///   single space, and gaps at either end are dropped. A name cannot start a
///   new row, or push the real reason off the row it is on.
/// - **no reordering.** The characters that override the direction text is
///   laid out in (U+202A–U+202E, U+2066–U+2069) are removed, so a name
///   cannot make the text that follows it read backwards.
/// - **bounded.** At most [`MAX_NAME_IN_CONTEXT`] characters: a longer name
///   is cut — between characters, never inside one — and ends in `…`.
///
/// Nothing else is changed: letters, digits, punctuation, quotation marks
/// and emoji are the user's own.
pub fn name_for_context(name: &str) -> Option<String> {
    let overrides_direction = |c: char| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');

    let mut shown = String::new();
    let mut characters = 0usize;
    let mut gap = false;
    let mut cut = false;
    for c in name.chars().filter(|c| !overrides_direction(*c)) {
        if c.is_whitespace() || c.is_control() {
            gap = true;
            continue;
        }
        // One more word character, and the space before it if there is a
        // gap to close (never a leading one).
        let needed = if gap && characters > 0 { 2 } else { 1 };
        if characters + needed > MAX_NAME_IN_CONTEXT {
            cut = true;
            break;
        }
        if needed == 2 {
            shown.push(' ');
        }
        shown.push(c);
        characters += needed;
        gap = false;
    }

    if cut {
        // Room for the ellipsis: the cap counts it.
        while characters >= MAX_NAME_IN_CONTEXT {
            shown.pop();
            characters -= 1;
        }
        let kept = shown.trim_end().len();
        shown.truncate(kept);
        shown.push('…');
    }
    if shown.is_empty() {
        None
    } else {
        Some(shown)
    }
}

/// The part of a context that names the record: a space and the name in
/// parentheses and quotes — ` ("GitHub: alice")` — or nothing at all when
/// the record has no name to show. `name` is what the file has in the
/// record's name field; it goes through [`name_for_context`].
pub(crate) fn named(name: &str) -> String {
    match name_for_context(name) {
        Some(name) => format!(" (\"{name}\")"),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    /// Compiles only while the JSON importers' one way of reading a file
    /// gives back the tree type that is wiped when it is dropped
    /// (`vault::SecretJson`, whose wiping is tested in `vault`).
    #[test]
    fn another_apps_export_is_parsed_into_a_tree_that_is_wiped_when_dropped() {
        let tree: vault::SecretJson = super::read_secret_json(r#"{"entries":[{"secret":"JBSWY3DPEHPK3PXP"}]}"#).unwrap();
        assert_eq!(tree.expose()["entries"][0]["secret"], "JBSWY3DPEHPK3PXP");
        assert_eq!(format!("{tree:?}"), "SecretJson(..)");

        // For text that is not JSON: what kind of problem and where — not
        // the parser's message.
        let error = super::read_secret_json("{ not json").unwrap_err();
        assert_eq!(error, "it is not valid JSON (line 1, column 3)");
    }

    // ---- A skipped record's name, as its context shows it -----------------

    use super::{name_for_context, named, MAX_NAME_IN_CONTEXT};

    fn shown(name: &str) -> String {
        name_for_context(name).unwrap_or_else(|| panic!("{name:?} has something to show"))
    }

    #[test]
    fn an_ordinary_name_is_shown_as_it_is() {
        for name in [
            "GitHub",
            "GitHub: alice@example.com",
            "Bob's \"work\" account (old)",
            "Żółć — 東京 — Ελληνικά — العربية",
            "family 👨\u{200d}👩\u{200d}👧",
            "a",
        ] {
            assert_eq!(shown(name), name);
            assert_eq!(named(name), format!(" (\"{name}\")"));
        }
    }

    #[test]
    fn a_name_is_shown_on_one_line_whatever_it_contains() {
        // Space around it goes; a gap inside it — however it is made, and
        // however long — is one space.
        assert_eq!(shown("  GitHub \t\n alice  "), "GitHub alice");
        assert_eq!(shown("\r\n\tGitHub\u{a0}\u{2003}alice\n"), "GitHub alice");

        // A name written to look like more rows of the report is one name
        // on one row.
        let forged = "GitHub\nentry 9: imported\r\nentry 10: imported\u{2028}entry 11: imported\u{2029}";
        assert_eq!(shown(forged), "GitHub entry 9: imported entry 10: imported entry 11: imported");

        // Control characters are gaps too — NUL, escape (so no terminal
        // colour codes), delete, next-line.
        assert_eq!(shown("a\0b\u{1b}[31mc\u{7f}d\u{85}e"), "a b [31mc d e");

        // The characters that override the direction text runs in are
        // dropped, where they stand: what follows the name cannot be made
        // to read backwards.
        assert_eq!(shown("abc\u{202e}fed\u{202c}"), "abcfed");
        assert_eq!(shown("\u{2066}abc\u{2069} \u{202a}d\u{202b}e\u{202d}f"), "abc def");

        // Every character there is in the ranges where such characters
        // live: between two letters, it leaves the two letters, apart or
        // together, and nothing that is not a plain space.
        let candidates = ('\0'..='\u{3000}').chain('\u{fe00}'..='\u{ffff}');
        for c in candidates {
            let result = shown(&format!("a{c}b"));
            assert!(result.starts_with('a') && result.ends_with('b'), "{c:?} -> {result:?}");
            for kept in result.chars() {
                assert!(!kept.is_control(), "{c:?} -> {result:?}");
                assert!(kept == ' ' || !kept.is_whitespace(), "{c:?} -> {result:?}");
                assert!(!matches!(kept, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'), "{c:?} -> {result:?}");
            }
        }
    }

    #[test]
    fn a_long_name_is_cut_to_eighty_characters_between_characters_and_ends_in_an_ellipsis() {
        assert_eq!(MAX_NAME_IN_CONTEXT, 80);
        let count = |text: &str| text.chars().count();

        // Up to the cap: as it is.
        let exactly = "x".repeat(80);
        assert_eq!(shown(&exactly), exactly);

        // One more: seventy-nine of them and the ellipsis — eighty in all.
        let one_over = "x".repeat(81);
        assert_eq!(shown(&one_over), format!("{}…", "x".repeat(79)));
        assert_eq!(count(&shown(&one_over)), 80);

        // Characters, not bytes: two-, three- and four-byte characters are
        // counted as one each and never cut through.
        for character in ["é", "東", "👍"] {
            let long = character.repeat(500);
            let cut = shown(&long);
            assert_eq!(cut, format!("{}…", character.repeat(79)), "{character}");
            assert_eq!(count(&cut), 80);
        }

        // Cut at a gap, the gap is not left hanging before the ellipsis.
        assert_eq!(shown(&format!("{} bcd", "x".repeat(79))), format!("{}…", "x".repeat(79)));
        assert_eq!(shown(&format!("{} bcd", "x".repeat(78))), format!("{}…", "x".repeat(78)));
        assert_eq!(shown(&format!("{} bcd", "x".repeat(76))), format!("{} bcd", "x".repeat(76)));

        // What is thrown away to make it one line does not count towards
        // the cap, and a megabyte of name is still eighty characters.
        assert_eq!(shown(&format!("{}{}", " \n\t".repeat(1_000), "x".repeat(80))), "x".repeat(80));
        assert_eq!(count(&shown(&"JBSWY3DP ".repeat(120_000))), 80);
    }

    #[test]
    fn a_name_with_nothing_to_show_is_no_name() {
        for nothing in ["", " ", "   \t\n", "\0\u{1b}\u{7f}", "\u{202e}\u{2066}\u{2069}", "\u{2028}\u{2029}\u{a0}"] {
            assert_eq!(name_for_context(nothing), None, "{nothing:?}");
            assert_eq!(named(nothing), "", "{nothing:?}");
        }
    }
}

/// One record (an entry, a credential, a service — whatever the source
/// format calls it) that didn't become a [`vault::Entry`], with enough
/// context to show *why* on an import result screen, without ever carrying
/// the record's own secret (see this module's doc comment).
///
/// Shared by [`cxf`], [`aegis`], [`twofas`], and [`proton`] — the four
/// formats here whose records can fail *individually* while the rest of the
/// file still imports (mirroring `plain_list::BadLine`'s one-bad-line-
/// doesn't-fail-the-batch design). `ente`'s plaintext format reuses
/// `plain_list::BadLine` directly instead, since it genuinely is the same
/// one-`otpauth://`-URI-per-line wire format, not a new shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportWarning {
    /// Which record this is: its position in the file, counted from 1, and
    /// — when the file gives it one — its name, in quotes: `entry 3
    /// ("GitHub: alice")`, `service 1 ("Steam")`, `account 1, item 2 ("Work
    /// email"), credential 1`.
    ///
    /// The name is the one piece of the file an importer says back; it is
    /// the record's name field and nothing else, as [`name_for_context`]
    /// leaves it (one line, at most [`MAX_NAME_IN_CONTEXT`] characters).
    pub context: String,
    /// Why the record was skipped: text written in this crate (see
    /// `Reason`). It repeats nothing from the file but a small number — a
    /// digit count, a period — where that is what was wrong.
    pub reason: String,
}
