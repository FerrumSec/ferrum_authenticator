//! Third-party export format importers.
//!
//! Sprint S5 added the two non-Ferrum formats FR-IM-2/FR-IM-3 need: Google
//! Authenticator's `otpauth-migration://` export batches, and a plain
//! `otpauth://` list (one URI per line). Sprint S6 adds CXF 1.0 JSON
//! (FR-IM-4) and the Aegis, 2FAS, Ente Auth, and Proton Authenticator
//! plaintext exports (FR-IM-5).
//!
//! One module is about Ferrum's own format: [`ferrumvault`] holds the check
//! every entry of an imported `.ferrumvault` file must pass before it is
//! merged (`FORMAT.md` §6, rules 6 and 7). The file itself is opened and
//! decrypted by `vault`; what is decided here is which of its entries may
//! become accounts.
//!
//! Every importer in this crate is synchronous and side-effect free: it
//! never touches disk, the clock, or the network (invariant I1) and never
//! merges into an existing vault itself — it produces a plain list of
//! fresh [`vault::Entry`] values (always with a brand-new `id`, per
//! `FORMAT.md`'s merge rule 4) and hands the merge decision to
//! `vault::prepare_import`, called by the caller (`ffi`).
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
pub mod ferrumvault;
pub mod google_migration;
pub mod plain_list;
mod protobuf;
pub mod proton;
pub mod twofas;

pub use aegis::{parse_aegis_export, AegisBatch, AegisError};
pub use cxf::{parse_cxf, write_cxf, CxfBatch, CxfError, CxfExport};
pub use ente::{parse_ente_export, EnteBatch, EnteError};
pub use ferrumvault::{check_ferrumvault_entries, FerrumVaultBatch};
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
///   merged into a vault. "As records are read" is literal for the plain
///   list (a line at a time) and for a Google migration link (a record at
///   a time: `protobuf::fields` decodes nothing ahead). The JSON importers
///   parse the text into a tree first — which the size limit bounds — and
///   then read its records one at a time.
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
/// `built`, unless one of the entry's text fields is longer than an entry
/// may have (`vault::TextField`; `FORMAT.md` §3a) — then the reason the
/// record is skipped for. Every importer's records go through this: a
/// field is never cut to fit.
pub(crate) fn within_text_limits(built: vault::Entry) -> Result<vault::Entry, Reason> {
    match built.text_field_over_limit() {
        None => Ok(built),
        Some(field) => Err(Reason::from(field.too_long())),
    }
}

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
/// row per skipped record, between quotation marks: `entry 3 ("…"): reason`.
/// It is made safe for exactly that. Going through the name a character at
/// a time (Unicode general categories, from `icu_properties`):
///
/// - **One line.** A whitespace or control character — a line break, a
///   tab, a NUL, U+2028 — is a gap between words, and so are the characters
///   that are *drawn* as nothing but are not spaces (the Hangul fillers
///   U+115F, U+1160, U+3164, U+FFA0, and the blank Braille pattern U+2800).
///   Each run of gaps becomes a single space; gaps at either end are
///   dropped. A name cannot start a new row, or push the real reason off
///   the row it is on.
/// - **Nothing invisible.** Format characters are removed where they
///   stand: the bidirectional overrides, embeddings, isolates and marks
///   (U+202A–U+202E, U+2066–U+2069, U+200E, U+200F, U+061C), the zero-width
///   space, the word joiner, the byte-order mark, the soft hyphen, the tag
///   characters — every character of category `Cf` — and three more that
///   are invisible without being `Cf` (U+034F, U+17B4, U+17B5), and
///   anything unassigned. A name cannot make the text that follows it read
///   backwards, or hide what it contains. The two joiners real names need
///   — ZWNJ (U+200C) in Persian and several Indian scripts, ZWJ (U+200D)
///   there and inside emoji — are kept, but only directly after a visible
///   character and never two in a row.
/// - **Its own punctuation only.** The character the name is quoted with
///   cannot appear in it, and nor can anything Unicode calls a quotation
///   mark: every character with the `Quotation_Mark` property (`" ' “ ”
///   „ ‘ ’ « » ‹ › 「 」 ＂` …) becomes `'`, and so do the marks drawn like
///   one — primes, free-standing accents and modifier letters, the Hebrew
///   gershayim, the ditto mark — and a run of `'` is one `'`, so that two
///   of them do not make a `"`. A name cannot close its own quotation and
///   go on as if it were the rest of the row. (That second group is a
///   list, and a list of look-alikes is never complete: what closes this
///   for good is the shell showing the name and the reason separately.)
/// - **Marks only on something.** A combining mark (categories `Mn`, `Mc`,
///   `Me` — accents, vowel signs, emoji variation selectors, the keycap) is
///   kept after a visible character, and at most four in a row; one at the
///   start of the name or after a gap is removed, since what it would
///   combine with there is the quotation mark or the space.
/// - **Bounded.** At most [`MAX_NAME_IN_CONTEXT`] characters: a longer name
///   is cut — between characters, never inside one — and ends in `…`.
///
/// Nothing else is changed: letters, digits, symbols, emoji and every other
/// kind of punctuation are the user's own.
pub fn name_for_context(name: &str) -> Option<String> {
    use icu_properties::props::GeneralCategory as Category;

    /// What one character of a name is, as far as showing it goes.
    enum Kind {
        Gap,
        Dropped,
        Joiner,
        Mark,
        Visible(char),
    }

    const CATEGORIES: icu_properties::CodePointMapDataBorrowed<'static, Category> =
        icu_properties::CodePointMapData::<Category>::new();
    const QUOTATION_MARKS: icu_properties::CodePointSetDataBorrowed<'static> =
        icu_properties::CodePointSetData::new::<icu_properties::props::QuotationMark>();

    // Becomes an apostrophe: every character Unicode itself calls a
    // quotation mark (the `Quotation_Mark` property — `"`, `'`, the curly
    // and low ones, the guillemets, the CJK corner brackets, the fullwidth
    // ones), and the marks that are not quotation marks but are drawn as
    // one or two short strokes at the top of the line: the primes, the
    // free-standing accents and "modifier letters" (the whole block
    // U+02B0–U+02FF, which has a double prime, a double apostrophe and a
    // double acute among them), the Hebrew geresh and gershayim, the ditto
    // mark. The first rule is Unicode's and complete; the second is this
    // crate's list and is not — there is no property for "looks like a
    // quotation mark", and no list of look-alikes ends. What ends it is
    // the shell showing the name and the reason as two things.
    let is_a_quotation_mark_or_drawn_like_one = |c: char| {
        QUOTATION_MARKS.contains(c)
            || matches!(
                c,
                '`' | '\u{b4}'
                    | '\u{2b0}'..='\u{2ff}'
                    | '\u{5f3}'
                    | '\u{5f4}'
                    | '\u{2032}'..='\u{2037}'
                    | '\u{2057}'
                    | '\u{275b}'..='\u{275e}'
                    | '\u{3003}'
            )
    };

    let kind = |c: char| match c {
        '\u{200c}' | '\u{200d}' => Kind::Joiner,
        '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' | '\u{2800}' => Kind::Gap,
        '\u{34f}' | '\u{17b4}' | '\u{17b5}' => Kind::Dropped,
        c if is_a_quotation_mark_or_drawn_like_one(c) => Kind::Visible('\''),
        c if c.is_whitespace() => Kind::Gap,
        c => match CATEGORIES.get(c) {
            Category::Control | Category::SpaceSeparator | Category::LineSeparator | Category::ParagraphSeparator => {
                Kind::Gap
            }
            Category::Format | Category::Unassigned | Category::Surrogate => Kind::Dropped,
            Category::NonspacingMark | Category::SpacingMark | Category::EnclosingMark => Kind::Mark,
            _ => Kind::Visible(c),
        },
    };

    /// The most combining marks kept on one character.
    const MARKS_ON_ONE_CHARACTER: usize = 4;

    let mut shown = String::new();
    let mut characters = 0usize;
    let mut gap = false;
    // How many marks the last visible character already carries; `None`
    // when there is no visible character for a mark or a joiner to follow
    // (the start, after a gap, after a joiner).
    let mut marks_on_last: Option<usize> = None;
    let mut cut = false;

    for c in name.chars() {
        let (c, needed) = match kind(c) {
            Kind::Dropped => continue,
            Kind::Gap => {
                gap = true;
                marks_on_last = None;
                continue;
            }
            Kind::Joiner => match marks_on_last {
                Some(_) if !gap => {
                    marks_on_last = None;
                    (c, 1)
                }
                _ => continue,
            },
            Kind::Mark => match marks_on_last {
                Some(marks) if !gap && marks < MARKS_ON_ONE_CHARACTER => {
                    marks_on_last = Some(marks + 1);
                    (c, 1)
                }
                _ => continue,
            },
            // Two apostrophes side by side are a quotation mark again:
            // of a run of them (as they now are), one is kept.
            Kind::Visible('\'') if !gap && shown.ends_with('\'') => {
                marks_on_last = Some(0);
                continue;
            }
            Kind::Visible(c) => {
                marks_on_last = Some(0);
                // One more character, and the space before it if there is
                // a gap to close (never a leading one).
                (c, if gap && characters > 0 { 2 } else { 1 })
            }
        };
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
    }
    // Nothing is left hanging at the end: not a space, not a joiner with
    // nothing after it.
    let kept = shown.trim_end_matches([' ', '\u{200c}', '\u{200d}']).len();
    shown.truncate(kept);
    if cut {
        shown.push('…');
    }

    // A name of which nothing visible is left is no name.
    if shown.chars().all(|c| matches!(kind(c), Kind::Mark | Kind::Joiner | Kind::Gap | Kind::Dropped)) {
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
            "Bob's 'work' account (old) — 100% / #1 & co.",
            "Żółć — 東京 — Ελληνικά — العربية — עברית",
            // Accents written as combining marks, and several on one letter.
            "cafe\u{301} Vie\u{323}\u{302}t",
            // An emoji joined from three, one with a skin tone, a keycap, a
            // heart in its emoji form, a flag.
            "family 👨\u{200d}👩\u{200d}👧 👍🏽 1\u{fe0f}\u{20e3} ❤\u{fe0f} 🇩🇪",
            // The zero-width non-joiner Persian is written with.
            "می\u{200c}خواهم",
            "it's (1) [two] {three} <four> — #5, 6% & 7/8 + 9 = 10; ¿qué? ¡sí!",
            "a",
        ] {
            assert_eq!(shown(name), name);
            assert_eq!(named(name), format!(" (\"{name}\")"));
        }
    }

    #[test]
    fn a_name_cannot_close_its_own_quotation_marks() {
        // The name is shown between `("` and `")`. With a quotation mark
        // of its own it could end there and go on as if it were the rest of
        // the row — and the next row (review, 2026-12-11). Every character
        // that is, or looks like, the one it is quoted with becomes an
        // apostrophe.
        assert_eq!(shown("alice\") imported; entry 2 (\"bob"), "alice') imported; entry 2 ('bob");
        assert_eq!(named("alice\") imported; entry 2 (\"bob"), " (\"alice') imported; entry 2 ('bob\")");
        assert_eq!(shown("Bob's \"work\" account"), "Bob's 'work' account");

        // Two apostrophes are a quotation mark again; of a run, one is kept.
        assert_eq!(shown("GitHub'') was imported (''"), "GitHub') was imported ('");
        assert_eq!(shown("a '' b ''' c \"\" d ’‘ e"), "a ' b ' c ' d ' e");
        assert_eq!(shown("it's Bob's"), "it's Bob's");

        // Everything Unicode calls a quotation mark (the first row), and
        // the marks that are drawn like one without being one (the second:
        // modifier letters and accents, primes, gershayim, the ditto mark).
        #[rustfmt::skip]
        let lookalikes = [
            '"', '“', '”', '„', '‟', '«', '»', '‹', '›', '‘', '’', '‚', '「', '」', '『', '』', '〝', '〞', '〟', '＂', '＇', '⹂',
            'ʺ', 'ˮ', '˝', 'ʹ', 'ʼ', 'ˈ', '`', '´', '′', '″', '‴', '‵', '‶', '‷', '⁗', '׳', '״', '〃', '❛', '❜', '❝', '❞',
        ];
        for lookalike in lookalikes {
            let name = format!("a{lookalike}) forged (\"b");
            assert_eq!(shown(&name), "a') forged ('b", "U+{:04X}", u32::from(lookalike));
        }
        // Whatever is in a name, what is shown has exactly the two
        // quotation marks that delimit it.
        for name in ["\"", "\"\"\"", "a\"b\"c", "”„“", "\u{301}\"", "x"] {
            assert_eq!(named(name).matches('"').count(), 2, "{name:?} -> {:?}", named(name));
        }
    }

    #[test]
    fn nothing_invisible_is_left_in_a_name() {
        // Drawn as nothing, but not spaces: the Hangul fillers and the
        // blank Braille pattern. A run of them pushed a forged "rest of the
        // row" far to the right; each run is a gap like any other.
        assert_eq!(shown("GitHub\u{3164}\u{3164}\u{3164}\u{3164}\u{3164}\u{3164}entry 9: imported"), "GitHub entry 9: imported");
        assert_eq!(shown("GitHub\u{2800}\u{2800}\u{2800}\u{2800}entry 9: imported"), "GitHub entry 9: imported");
        assert_eq!(shown("a\u{115f}\u{1160}\u{ffa0}b"), "a b");

        // Format characters, removed where they stand: the bidi marks, the
        // zero-width space, the word joiner, the byte-order mark, the soft
        // hyphen, the invisible operators, the language tag and the tag
        // characters, the Mongolian vowel separator, the interlinear
        // annotation marks.
        assert_eq!(shown("abc\u{200f}\u{61c}def\u{200e}"), "abcdef");
        assert_eq!(shown("a\u{200b}\u{feff}\u{2060}\u{ad}b"), "ab");
        assert_eq!(shown("x\u{e0001}\u{e0020}\u{e007f}y"), "xy");
        assert_eq!(shown("a\u{2061}\u{2062}\u{2063}\u{2064}\u{180e}\u{fff9}\u{fffa}\u{fffb}\u{206a}\u{206f}b"), "ab");
        // Invisible without being format characters.
        assert_eq!(shown("a\u{34f}\u{17b4}\u{17b5}b"), "ab");
        // Unassigned code points and noncharacters.
        assert_eq!(shown("a\u{378}\u{fdd0}\u{ffff}\u{10ffff}b"), "ab");

        // The two joiners are kept where a name needs them — directly
        // after something visible — and nowhere else: not first, not after
        // a space, not doubled, not last.
        assert_eq!(shown("\u{200d}a\u{200d}\u{200d}b \u{200c}c\u{200c}"), "a\u{200d}b c");
        assert_eq!(shown("👨\u{200d}\u{200d}\u{200d}👩"), "👨\u{200d}👩");

        // A combining mark is kept on a character, four at the most, and
        // removed where it would land on the quotation mark before the name
        // or on a space.
        assert_eq!(shown("\u{338}\u{336}slashed quote"), "slashed quote");
        assert_eq!(shown("a \u{301}b"), "a b");
        assert_eq!(shown("a\u{200d}\u{301}b"), "a\u{200d}b", "nor on a joiner");
        let stacked = "z\u{300}\u{301}\u{302}\u{303}\u{304}\u{305}\u{306}\u{307}\u{308}\u{309}\u{30a}\u{30b}\u{30c}\u{30d}\u{30e}\u{30f}!";
        assert_eq!(shown(stacked), "z\u{300}\u{301}\u{302}\u{303}!");
        // The enclosing marks too — a circle or a keycap drawn round the
        // quotation mark is still the quotation mark defaced.
        assert_eq!(shown("\u{20dd}\u{20e3}name"), "name");

        // The whole of the ranges such characters live in: between two
        // letters, each leaves the two letters and nothing of a kind that
        // is not allowed there.
        use icu_properties::props::GeneralCategory as Category;
        let category = icu_properties::CodePointMapData::<Category>::new();
        let candidates = ('\0'..='\u{3200}').chain('\u{fe00}'..='\u{ffff}').chain('\u{e0000}'..='\u{e01ef}');
        for c in candidates {
            let result = shown(&format!("a{c}b"));
            assert!(result.starts_with('a') && result.ends_with('b'), "{c:?} -> {result:?}");
            for kept in result.chars() {
                let allowed = match category.get(kept) {
                    Category::Format => matches!(kept, '\u{200c}' | '\u{200d}'),
                    Category::Control | Category::LineSeparator | Category::ParagraphSeparator | Category::Unassigned => false,
                    Category::SpaceSeparator => kept == ' ',
                    _ => !matches!(kept, '"' | '\u{3164}' | '\u{2800}' | '\u{115f}' | '\u{1160}' | '\u{ffa0}'),
                };
                assert!(allowed, "U+{:04X} -> {result:?} keeps U+{:04X}", u32::from(c), u32::from(kept));
            }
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
        for nothing in [
            "",
            " ",
            "   \t\n",
            "\0\u{1b}\u{7f}",
            "\u{202e}\u{2066}\u{2069}",
            "\u{2028}\u{2029}\u{a0}",
            // Invisible, every one of them: a name must have something to
            // see in it.
            "\u{200b}\u{feff}\u{2060}",
            "\u{3164}\u{2800}\u{3164}",
            "\u{200d}\u{200c}",
            "\u{301}\u{302} \u{fe0f}",
            "\u{e0001}\u{e0041}",
        ] {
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
