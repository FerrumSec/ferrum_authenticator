//! Nothing an importer says is *wrong* with a file it could not use — or
//! with one record or one line of it — repeats anything the file contained.
//!
//! What an importer hands back besides accounts is put on screen as it is:
//! a whole-file error, a skipped record's context and reason, a bad line's
//! reason. A file that fails to import is still a file full of seeds, and a
//! seed is not always where it should be: it gets pasted where a link goes,
//! saved under the wrong key, exported by something that put it in the
//! wrong field. Until 2026-12-11 such a seed came back in the error —
//! `serde_json` quotes a value of the wrong type, and the importers quoted
//! the type and the algorithm they found.
//!
//! Each importer is given a seed-shaped string in **wrong-type** positions
//! (text where a list, an object or a number belongs; where a keyword
//! belongs) and in **malformed-value** positions (the right type of value,
//! the wrong content), and everything that would cross to the shell is
//! searched for it — as a message and as `{:?}`.
//!
//! **One thing from the file is said back on purpose: a skipped record's
//! name, in that record's own context**, so that the user can see which
//! account did not come over. A name is the same kind of data whether its
//! record was imported or skipped, and the app shows the names of imported
//! accounts anyway. So a seed that is in a record's *name field* may be in
//! that record's context — it is its name — and the tests say exactly where
//! they expect it. It may be nowhere else: not in a reason, not in an
//! error, not in another record's context. (The accounts an importer does
//! produce are not searched at all.)

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::json;

const UNIX_TIME: i64 = 1_700_000_000;

/// A seed, as it might turn up in the wrong place.
const SEED: &str = "JBSWY3DPEHPK3PXP";
/// A seed that happens to be all digits (Base32 uses `2`–`7`), so that it is
/// a number wherever a number is expected.
const NUMERIC_SEED: u64 = 2_345_672_345_672_345;
/// The same, cut down to fit where only a 32-bit number is read.
const NUMERIC_SEED_32: u32 = 234_567_234;
/// A good secret that is not the one being searched for.
const OTHER_SECRET: &str = "KRSXG5CTMVRXEZLU";

/// What became of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The whole input was refused.
    Refused,
    /// It was read, and at least one record or line of it was reported as
    /// unusable.
    Reported,
    /// It was read and nothing was reported: the seed was simply not
    /// somewhere this importer looks.
    Quiet,
}
use Outcome::{Quiet, Refused, Reported};

/// Fails if `shown` — everything an importer said about an input —
/// contains either seed, or any six characters in a row of either, in any
/// letter case (`url` lower-cases a scheme and a host before an importer
/// sees them).
fn assert_nothing_of_the_seeds(importer: &str, case: &str, shown: &str) {
    let shown = shown.to_lowercase();
    for seed in [SEED.to_lowercase(), NUMERIC_SEED.to_string()] {
        for start in 0..=seed.len() - 6 {
            let piece = &seed[start..start + 6];
            assert!(!shown.contains(piece), "{importer}, {case}: {shown:?} repeats {piece:?} of the input");
        }
    }
}

/// Everything an importer said about one input.
struct Said {
    outcome: Outcome,
    /// A whole-input error, as a message and as `{:?}`; empty if there was
    /// none.
    error: String,
    /// Each skipped record or bad line: which one (its context, or its line
    /// number) and why.
    reported: Vec<(String, String)>,
}

impl Said {
    fn refused(error: impl std::fmt::Display + std::fmt::Debug) -> Self {
        Said { outcome: Refused, error: format!("{error} | {error:?}"), reported: Vec::new() }
    }

    fn read(reported: Vec<(String, String)>) -> Self {
        Said { outcome: if reported.is_empty() { Quiet } else { Reported }, error: String::new(), reported }
    }

    fn skipped(warnings: &[import::ImportWarning]) -> Self {
        // The warning as `{:?}` is the same two strings; both are taken
        // from it as they are.
        Said::read(warnings.iter().map(|w| (w.context.clone(), w.reason.clone())).collect())
    }
}

/// One input, what should become of it, and — only for an input that has
/// the seed in a record's *name field* — exactly what the contexts of its
/// skipped records should be. For every other input no context may contain
/// anything of the seed.
struct Case {
    what: &'static str,
    expect: Outcome,
    input: String,
    contexts: Option<Vec<String>>,
}

fn case(what: &'static str, expect: Outcome, input: String) -> Case {
    Case { what, expect, input, contexts: None }
}

/// An input whose skipped records are named after the seed: `contexts` is
/// what each one's context must be, in order.
fn named_after_the_seed(what: &'static str, input: String, contexts: &[String]) -> Case {
    Case { what, expect: Reported, input, contexts: Some(contexts.to_vec()) }
}

/// Runs every case through `run`.
fn check(importer: &str, cases: Vec<Case>, run: impl Fn(&str) -> Said) {
    for Case { what, expect, input, contexts } in cases {
        let said = run(&input);
        assert_eq!(said.outcome, expect, "{importer}, {what}: {} {:?}", said.error, said.reported);

        // An error, and every reason: nothing of the seed, ever.
        assert_nothing_of_the_seeds(importer, what, &said.error);
        for (_, reason) in &said.reported {
            assert!(!reason.is_empty(), "{importer}, {what}: a reason must be given");
            assert_nothing_of_the_seeds(importer, what, reason);
        }
        if said.outcome == Refused {
            assert!(!said.error.is_empty(), "{importer}, {what}: something must be said");
        }

        // The contexts: exactly what is expected where a record is named
        // after the seed, and nothing of the seed anywhere otherwise.
        let places: Vec<String> = said.reported.iter().map(|(place, _)| place.clone()).collect();
        match contexts {
            Some(expected) => assert_eq!(places, expected, "{importer}, {what}"),
            None => {
                for place in &places {
                    assert_nothing_of_the_seeds(importer, what, place);
                }
            }
        }
    }
}

fn with_stray_character() -> String {
    format!("{}!", &SEED[..15])
}

// ---- CXF --------------------------------------------------------------

#[test]
fn cxf_says_nothing_of_a_seed_in_the_wrong_place() {
    let credential = |fields: serde_json::Value| {
        let mut credential = json!({ "type": "totp", "secret": OTHER_SECRET });
        for (key, value) in fields.as_object().unwrap() {
            credential[key] = value.clone();
        }
        json!({ "accounts": [{ "items": [{ "title": "An account", "credentials": [credential] }] }] }).to_string()
    };

    let cases = vec![
        // Wrong type. Until this was fixed the first of these came back as
        // `invalid type: string "JBSWY3DPEHPK3PXP", expected a sequence`.
        case("the file is the seed", Refused, SEED.to_string()),
        case("the file is the seed as JSON text", Refused, json!(SEED).to_string()),
        case("accounts is text", Refused, json!({ "accounts": SEED }).to_string()),
        case("an account is text", Refused, json!({ "accounts": [SEED] }).to_string()),
        case("items is text", Refused, json!({ "accounts": [{ "items": SEED }] }).to_string()),
        case(
            "credentials is text",
            Refused,
            json!({ "accounts": [{ "items": [{ "credentials": SEED }] }] }).to_string(),
        ),
        case(
            "title is a list",
            Refused,
            json!({ "accounts": [{ "items": [{ "title": [SEED], "credentials": [] }] }] }).to_string(),
        ),
        case(
            "a credential is text",
            Reported,
            json!({ "accounts": [{ "items": [{ "credentials": [SEED] }] }] }).to_string(),
        ),
        case("type is a list", Reported, credential(json!({ "type": [SEED] }))),
        case("secret is a list", Reported, credential(json!({ "secret": [SEED] }))),
        case("digits is text", Reported, credential(json!({ "digits": SEED }))),
        case("period is text", Reported, credential(json!({ "period": SEED }))),
        // Malformed value.
        case("type is the seed", Reported, credential(json!({ "type": SEED }))),
        case("algorithm is the seed", Reported, credential(json!({ "algorithm": SEED }))),
        case("secret has a stray character", Reported, credential(json!({ "secret": with_stray_character() }))),
        case("digits is a seed of digits", Reported, credential(json!({ "digits": NUMERIC_SEED }))),
        case("digits is a shorter seed of digits", Reported, credential(json!({ "digits": NUMERIC_SEED_32 }))),
        case("period is a seed of digits", Reported, credential(json!({ "period": NUMERIC_SEED }))),
        // The seed in other fields of a credential that is skipped — its
        // username and issuer, its secret: none of them is its name here
        // (the item's title is), and none is said back.
        case(
            "username and issuer are the seed and the credential is unusable",
            Reported,
            credential(json!({ "username": SEED, "issuer": SEED, "digits": 42 })),
        ),
        // The seed as the item's title, which *is* the name a skipped
        // credential is reported under: there, and nowhere else — not in
        // the reason, and not in the context of the item after it.
        named_after_the_seed(
            "title is the seed and the credential is unusable",
            json!({ "accounts": [{ "items": [
                { "title": SEED, "credentials": [{ "type": "hotp", "secret": SEED }, { "type": SEED }] },
                { "title": "The next item", "credentials": [{ "type": "hotp", "secret": SEED }] },
            ] }] })
            .to_string(),
            &[
                format!("account 1, item 1 (\"{SEED}\"), credential 1"),
                format!("account 1, item 1 (\"{SEED}\"), credential 2"),
                "account 1, item 2 (\"The next item\"), credential 1".to_string(),
            ],
        ),
    ];

    check("CXF", cases, |text| match import::parse_cxf(text, UNIX_TIME) {
        Err(error) => Said::refused(error),
        Ok(batch) => Said::skipped(&batch.skipped),
    });
}

// ---- Aegis ------------------------------------------------------------

#[test]
fn aegis_says_nothing_of_a_seed_in_the_wrong_place() {
    let file = |entries: serde_json::Value| {
        json!({ "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": entries } })
            .to_string()
    };
    let entry = |fields: serde_json::Value, info: serde_json::Value| {
        let mut entry = json!({
            "type": "totp", "name": "An account", "issuer": "Example",
            "info": { "secret": OTHER_SECRET, "algo": "SHA1", "digits": 6, "period": 30 }
        });
        for (key, value) in fields.as_object().unwrap() {
            entry[key] = value.clone();
        }
        for (key, value) in info.as_object().unwrap() {
            entry["info"][key] = value.clone();
        }
        file(json!([entry]))
    };

    let cases = vec![
        // Wrong type.
        case("the file is the seed", Refused, SEED.to_string()),
        case("the file stops inside the seed", Refused, format!("{{\"db\": \"{}", &SEED[..12])),
        case("the file is the seed as JSON text", Refused, json!(SEED).to_string()),
        case("db is the seed", Refused, json!({ "header": {}, "db": SEED }).to_string()),
        case("entries is text", Quiet, file(json!(SEED))),
        case("an entry is text", Reported, file(json!([SEED]))),
        case("type is a list", Reported, entry(json!({ "type": [SEED] }), json!({}))),
        case("info is text", Reported, entry(json!({ "info": SEED }), json!({}))),
        case("secret is a list", Reported, entry(json!({}), json!({ "secret": [SEED] }))),
        case("digits is text", Reported, entry(json!({}), json!({ "digits": SEED }))),
        case("period is text", Reported, entry(json!({}), json!({ "period": SEED }))),
        // Malformed value.
        case("type is the seed", Reported, entry(json!({ "type": SEED }), json!({}))),
        case("algo is the seed", Reported, entry(json!({}), json!({ "algo": SEED }))),
        case("secret has a stray character", Reported, entry(json!({}), json!({ "secret": with_stray_character() }))),
        case("digits is a seed of digits", Reported, entry(json!({}), json!({ "digits": NUMERIC_SEED }))),
        case("digits is a shorter seed of digits", Reported, entry(json!({}), json!({ "digits": NUMERIC_SEED_32 }))),
        case("period is a seed of digits", Reported, entry(json!({}), json!({ "period": NUMERIC_SEED }))),
        // The seed in a field of a skipped entry that is not its name — its
        // note, its secret — or in the name field but not as text: not said
        // back.
        case(
            "note and secret are the seed and the entry is unusable",
            Reported,
            entry(json!({ "type": "steam", "note": SEED }), json!({ "secret": SEED })),
        ),
        case(
            "name and issuer are lists holding the seed",
            Reported,
            entry(json!({ "type": "steam", "name": [SEED], "issuer": { "is": SEED } }), json!({})),
        ),
        // …whichever of its two name fields the entry has.
        case(
            "note and secret are the seed, in an entry with a name and no issuer",
            Reported,
            file(json!([{ "type": "steam", "name": "Only a name", "note": SEED, "info": { "secret": SEED } }])),
        ),
        case(
            "note and secret are the seed, in an entry with an issuer and no name",
            Reported,
            file(json!([{ "type": "steam", "issuer": "Only an issuer", "note": SEED, "info": { "secret": SEED } }])),
        ),
        // The seed as the entry's name and issuer, which *are* what a
        // skipped entry is reported under: there, and nowhere else — not in
        // the reason, and not in the context of the entry after it.
        named_after_the_seed(
            "name and issuer are the seed and the entry is unusable",
            file(json!([
                { "type": "steam", "name": SEED, "issuer": SEED, "note": SEED, "info": { "secret": SEED } },
                { "type": SEED, "name": "The next entry", "info": { "secret": SEED } },
                { "type": "steam", "name": SEED, "info": {} },
                { "type": "steam", "issuer": SEED },
            ])),
            &[
                format!("entry 1 (\"{SEED}: {SEED}\")"),
                "entry 2 (\"The next entry\")".to_string(),
                format!("entry 3 (\"{SEED}\")"),
                format!("entry 4 (\"{SEED}\")"),
            ],
        ),
    ];

    check("Aegis", cases, |text| match import::parse_aegis_export(text, UNIX_TIME) {
        Err(error) => Said::refused(error),
        Ok(batch) => Said::skipped(&batch.skipped),
    });
}

// ---- 2FAS -------------------------------------------------------------

#[test]
fn twofas_says_nothing_of_a_seed_in_the_wrong_place() {
    let file = |services: serde_json::Value| json!({ "services": services, "schemaVersion": 4 }).to_string();
    let service = |fields: serde_json::Value, otp: serde_json::Value| {
        let mut service = json!({
            "name": "An account", "secret": OTHER_SECRET,
            "otp": { "tokenType": "TOTP", "source": "Manual", "digits": 6, "period": 30 }
        });
        for (key, value) in fields.as_object().unwrap() {
            service[key] = value.clone();
        }
        for (key, value) in otp.as_object().unwrap() {
            service["otp"][key] = value.clone();
        }
        file(json!([service]))
    };
    let link = |link: String| service(json!({}), json!({ "source": "Link", "link": link }));

    let cases = vec![
        // Wrong type.
        case("the file is the seed", Refused, SEED.to_string()),
        case("the file is the seed as JSON text", Quiet, json!(SEED).to_string()),
        case("services is text", Quiet, file(json!(SEED))),
        case("a service is text", Reported, file(json!([SEED]))),
        case("otp is text", Reported, service(json!({ "otp": SEED }), json!({}))),
        case("tokenType is a list", Reported, service(json!({}), json!({ "tokenType": [SEED] }))),
        case("secret is a list", Reported, service(json!({ "secret": [SEED] }), json!({}))),
        // Malformed value.
        case("tokenType is the seed", Reported, service(json!({}), json!({ "tokenType": SEED }))),
        case("algorithm is the seed", Reported, service(json!({}), json!({ "algorithm": SEED }))),
        case("secret has a stray character", Reported, service(json!({ "secret": with_stray_character() }), json!({}))),
        case("digits is a seed of digits", Reported, service(json!({}), json!({ "digits": NUMERIC_SEED }))),
        case("digits is a shorter seed of digits", Reported, service(json!({}), json!({ "digits": NUMERIC_SEED_32 }))),
        case("period is a seed of digits", Reported, service(json!({}), json!({ "period": NUMERIC_SEED }))),
        // A link that is not one falls back to the service's own fields,
        // which here are fine: nothing to report, and nothing said.
        case("link is the seed", Quiet, link(SEED.to_string())),
        case("link has the seed for a scheme", Quiet, link(format!("{SEED}:alice"))),
        // The seed in fields of a skipped service that are not its name —
        // its label, issuer and account, its secret: not said back.
        case(
            "label, issuer and account are the seed and the service is unusable",
            Reported,
            service(json!({ "secret": SEED }), json!({ "tokenType": "STEAM", "label": SEED, "issuer": SEED, "account": SEED })),
        ),
        case("name is a list holding the seed", Reported, service(json!({ "name": [SEED] }), json!({ "tokenType": "STEAM" }))),
        // The seed as the service's name, which *is* what a skipped service
        // is reported under: there, and nowhere else.
        named_after_the_seed(
            "name is the seed and the service is unusable",
            file(json!([
                { "name": SEED, "secret": SEED, "otp": { "tokenType": "STEAM", "label": SEED } },
                { "name": "The next service", "secret": SEED, "otp": { "tokenType": SEED } },
            ])),
            &[format!("service 1 (\"{SEED}\")"), "service 2 (\"The next service\")".to_string()],
        ),
    ];

    check("2FAS", cases, |text| match import::parse_twofas_export(text, UNIX_TIME) {
        Err(error) => Said::refused(error),
        Ok(batch) => Said::skipped(&batch.skipped),
    });
}

// ---- Proton Authenticator ---------------------------------------------

#[test]
fn proton_says_nothing_of_a_seed_in_the_wrong_place() {
    let file = |entries: serde_json::Value| json!({ "version": 1, "entries": entries }).to_string();
    let entry = |content: serde_json::Value| {
        let mut entry = json!({
            "id": "e1", "note": "",
            "content": { "uri": format!("otpauth://totp/Example:alice?secret={OTHER_SECRET}"), "entry_type": "Totp" }
        });
        for (key, value) in content.as_object().unwrap() {
            entry["content"][key] = value.clone();
        }
        file(json!([entry]))
    };
    let link = |link: String| entry(json!({ "uri": link }));
    let good = format!("otpauth://totp/Example:alice?secret={OTHER_SECRET}");

    let cases = vec![
        // Wrong type.
        case("the file is the seed", Refused, SEED.to_string()),
        case("the file is the seed as JSON text", Refused, json!(SEED).to_string()),
        case("version is text", Refused, json!({ "version": SEED, "entries": [] }).to_string()),
        case("entries is text", Refused, file(json!(SEED))),
        case("an entry is text", Reported, file(json!([SEED]))),
        case("content is text", Reported, file(json!([{ "content": SEED }]))),
        case("entry_type is a list", Reported, entry(json!({ "entry_type": [SEED] }))),
        case("uri is a list", Reported, entry(json!({ "uri": [SEED] }))),
        // Malformed value.
        case("version is a seed of digits", Refused, json!({ "version": NUMERIC_SEED, "entries": [] }).to_string()),
        case("entry_type is the seed", Reported, entry(json!({ "entry_type": SEED }))),
        case("uri is the seed", Reported, link(SEED.to_string())),
        case("uri has the seed for a scheme", Reported, link(format!("{SEED}:alice"))),
        case("uri has the seed for a type", Reported, link(format!("otpauth://{SEED}/alice?secret={OTHER_SECRET}"))),
        case("uri has the seed for an algorithm", Reported, link(format!("{good}&algorithm={SEED}"))),
        case("uri has the seed for its digits", Reported, link(format!("{good}&digits={SEED}"))),
        case("uri has a seed of digits for its digits", Reported, link(format!("{good}&digits={NUMERIC_SEED_32}"))),
        case("uri has a seed of digits for its period", Reported, link(format!("{good}&period={NUMERIC_SEED}"))),
        case("uri has a secret with a stray character", Reported, link(format!("otpauth://totp/a?secret={}", with_stray_character()))),
        case("uri gives the secret twice", Reported, link(format!("{good}&secret={SEED}"))),
        case("uri has the seed for a label and no secret", Reported, link(format!("otpauth://totp/{SEED}"))),
        // The seed in a skipped entry's note, or in its name field but not
        // as text: not said back.
        case(
            "note is the seed and the entry is unusable",
            Reported,
            file(json!([{ "note": SEED, "content": { "entry_type": "Steam", "uri": SEED, "name": [SEED] } }])),
        ),
        // The seed as the entry's name, which *is* what a skipped entry is
        // reported under: there, and nowhere else.
        named_after_the_seed(
            "name is the seed and the entry is unusable",
            file(json!([
                { "note": SEED, "content": { "entry_type": "Steam", "uri": SEED, "name": SEED } },
                { "content": { "entry_type": SEED, "uri": SEED, "name": "The next entry" } },
            ])),
            &[format!("entry 1 (\"{SEED}\")"), "entry 2 (\"The next entry\")".to_string()],
        ),
    ];

    check("Proton", cases, |text| match import::parse_proton_export(text, UNIX_TIME) {
        Err(error) => Said::refused(error),
        Ok(batch) => Said::skipped(&batch.skipped),
    });
}

// ---- A plain list, and Ente Auth's export (which is one) ----------------

#[test]
fn a_plain_list_and_an_ente_export_say_nothing_of_a_seed_in_the_wrong_place() {
    let good = format!("otpauth://totp/Example:alice?secret={OTHER_SECRET}");

    let cases = || {
        vec![
            // Not a link where a link goes (the wrong type of line).
            case("a line is the seed", Reported, SEED.to_string()),
            case("a line is the seed and a label", Reported, format!("{SEED}:alice")),
            case("a line is the seed for a scheme", Reported, format!("{SEED}://totp/alice?secret={SEED}")),
            case("a line is a migration link", Reported, format!("otpauth-migration://offline?data={SEED}")),
            // A link with a malformed value.
            case("the type is the seed", Reported, format!("otpauth://{SEED}/alice?secret={OTHER_SECRET}")),
            case("the algorithm is the seed", Reported, format!("{good}&algorithm={SEED}")),
            case("the digits are the seed", Reported, format!("{good}&digits={SEED}")),
            case("the digits are a seed of digits", Reported, format!("{good}&digits={NUMERIC_SEED_32}")),
            case("the period is the seed", Reported, format!("{good}&period={SEED}")),
            case("the period is a seed of digits", Reported, format!("{good}&period={NUMERIC_SEED}")),
            case("the counter is the seed", Reported, format!("otpauth://hotp/alice?secret={OTHER_SECRET}&counter={SEED}")),
            case("the secret has a stray character", Reported, format!("otpauth://totp/a?secret={}", with_stray_character())),
            case("the secret is given twice", Reported, format!("{good}&secret={SEED}")),
            case("the seed is the label and there is no secret", Reported, format!("otpauth://totp/{SEED}")),
            case("the label is not UTF-8", Reported, format!("otpauth://totp/{SEED}%FF?secret={SEED}")),
            // Among good lines, with its line number.
            case("a bad line between two good ones", Reported, format!("{good}\n{SEED}:alice\n{good}")),
        ]
    };

    check("plain list", cases(), |text| match import::parse_plain_otpauth_list(text, UNIX_TIME) {
        Err(error) => Said::refused(error),
        Ok(batch) => {
            Said::read(batch.bad_lines.iter().map(|bad| (format!("line {}", bad.line_number), bad.reason.clone())).collect())
        }
    });
    check("Ente", cases(), |text| match import::parse_ente_export(text, UNIX_TIME) {
        Err(error) => Said::refused(error),
        Ok(batch) => {
            Said::read(batch.bad_lines.iter().map(|bad| (format!("line {}", bad.line_number), bad.reason.clone())).collect())
        }
    });

    // What is still said: which line, and what was wrong with it.
    let batch = import::parse_plain_otpauth_list(&format!("{good}\n{SEED}:alice\n{good}&digits=9"), UNIX_TIME).unwrap();
    assert_eq!(batch.entries.len(), 1);
    assert_eq!(
        batch.bad_lines.iter().map(|bad| (bad.line_number, bad.reason.as_str())).collect::<Vec<_>>(),
        vec![(2, "not an otpauth:// link"), (3, "digits must be between 6 and 8, got 9")]
    );
}

// ---- Google Authenticator's migration link ----------------------------

#[test]
fn a_google_migration_link_says_nothing_of_a_seed_in_the_wrong_place() {
    // A payload that is not one: the seed's own bytes, and a record cut
    // short in the middle of them.
    let seed_as_payload = BASE64.encode(SEED.as_bytes());
    let mut cut_short = vec![0x0a, 0x40]; // field 1, a record said to be 64 bytes long…
    cut_short.extend_from_slice(SEED.as_bytes()); // …of which sixteen are there
    let cut_short = BASE64.encode(cut_short);

    let cases = vec![
        // Not a migration link where one goes.
        case("the text is the seed", Refused, SEED.to_string()),
        case("the text is the seed and a label", Refused, format!("{SEED}:alice")),
        case("the seed is the scheme", Refused, format!("{SEED}://offline?data={SEED}")),
        case("an otpauth link instead", Refused, format!("otpauth://totp/alice?secret={SEED}")),
        case("no data, the seed elsewhere", Refused, format!("otpauth-migration://offline?secret={SEED}")),
        // A malformed value.
        case("the data is the seed with a stray character", Refused, format!("otpauth-migration://offline?data={}", with_stray_character())),
        case("the data is the seed's own bytes", Refused, format!("otpauth-migration://offline?data={seed_as_payload}")),
        case("the data is a record cut short", Refused, format!("otpauth-migration://offline?data={cut_short}")),
    ];

    // (An account this importer cannot use is only counted: there is no
    // text about it at all.)
    check("Google migration", cases, |text| match import::parse_migration_uri(text, UNIX_TIME) {
        Err(error) => Said::refused(error),
        Ok(batch) => Said::read(
            (0..batch.unsupported).map(|_| ("an account".to_string(), "it was counted as unsupported".to_string())).collect(),
        ),
    });
}

// ---- A name is one line of bounded length, whoever wrote it -------------

#[test]
fn a_skipped_records_name_cannot_add_rows_to_the_report_or_run_on_for_ever() {
    // A name written to look like two more rows, one of them saying that
    // everything was imported; and a name a megabyte long.
    let forged = "Steam\r\nentry 2 (\"Bank\"): imported\nentry 3 (\"Mail\"): imported\u{2028}\u{202e}";
    let endless = "JBSWY3DP".repeat(125_000);
    // (Its quotation marks have become apostrophes: a name cannot close
    // the quotation it is shown in.)
    let one_line = "Steam entry 2 ('Bank'): imported entry 3 ('Mail'): imported";
    let cut_short = format!("{}…", &"JBSWY3DP".repeat(10)[..79]);

    let contexts_of = |skipped: &[import::ImportWarning]| skipped.iter().map(|w| w.context.clone()).collect::<Vec<_>>();

    let aegis = json!({ "header": {}, "db": { "entries": [
        { "type": "steam", "name": forged }, { "type": "steam", "name": endless },
    ] } });
    let twofas = json!({ "services": [
        { "name": forged, "otp": { "tokenType": "STEAM" } }, { "name": endless, "otp": { "tokenType": "STEAM" } },
    ] });
    let proton = json!({ "version": 1, "entries": [
        { "content": { "entry_type": "Steam", "name": forged } }, { "content": { "entry_type": "Steam", "name": endless } },
    ] });
    let cxf = json!({ "accounts": [{ "items": [
        { "title": forged, "credentials": [{ "type": "hotp" }] }, { "title": endless, "credentials": [{ "type": "hotp" }] },
    ] }] });

    let all = [
        (
            contexts_of(&import::parse_aegis_export(&aegis.to_string(), UNIX_TIME).unwrap().skipped),
            vec![format!("entry 1 (\"{one_line}\")"), format!("entry 2 (\"{cut_short}\")")],
        ),
        (
            contexts_of(&import::parse_twofas_export(&twofas.to_string(), UNIX_TIME).unwrap().skipped),
            vec![format!("service 1 (\"{one_line}\")"), format!("service 2 (\"{cut_short}\")")],
        ),
        (
            contexts_of(&import::parse_proton_export(&proton.to_string(), UNIX_TIME).unwrap().skipped),
            vec![format!("entry 1 (\"{one_line}\")"), format!("entry 2 (\"{cut_short}\")")],
        ),
        (
            contexts_of(&import::parse_cxf(&cxf.to_string(), UNIX_TIME).unwrap().skipped),
            vec![
                format!("account 1, item 1 (\"{one_line}\"), credential 1"),
                format!("account 1, item 2 (\"{cut_short}\"), credential 1"),
            ],
        ),
    ];

    for (contexts, expected) in all {
        assert_eq!(contexts, expected);
        for context in &contexts {
            // The only quotation marks in a row are the two round its name.
            assert_eq!(context.matches('"').count(), 2, "{context:?}");
            // One row each: nothing in it that ends a line or reverses one.
            assert!(!context.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202e}')), "{context:?}");
            // And never long: the name is at most eighty characters of it.
            assert!(context.chars().count() <= 80 + "account 1, item 2 (\"\"), credential 1".len(), "{context:?}");
        }
    }
}

#[test]
fn a_skipped_records_name_cannot_imitate_the_rest_of_its_row() {
    // The reviewer's case: a name that closes its own quotation and carries
    // on as "imported", and as the start of the next row.
    let aegis = json!({ "header": {}, "db": { "entries": [
        { "type": "steam", "name": "alice\") imported; entry 2 (\"bob", "issuer": "GitHub", "info": { "secret": SEED } },
        // And with invisible padding to push the real reason out of sight.
        { "type": "steam", "name": "carol\u{3164}\u{3164}\u{2800}\u{200b}\u{feff}: imported\u{200f}\u{61c}", "info": {} },
    ] } });
    let batch = import::parse_aegis_export(&aegis.to_string(), UNIX_TIME).unwrap();
    assert_eq!(
        batch.skipped.iter().map(|w| (w.context.as_str(), w.reason.as_str())).collect::<Vec<_>>(),
        vec![
            ("entry 1 (\"GitHub: alice') imported; entry 2 ('bob\")", "Steam codes are not supported"),
            ("entry 2 (\"carol : imported\")", "Steam codes are not supported"),
        ]
    );
}

// ---- What is still said -----------------------------------------------

#[test]
fn what_an_importer_says_is_the_place_and_the_kind_of_problem() {
    // The whole file: what kind of problem, and its line and column.
    let error = import::parse_cxf(&json!({ "accounts": SEED }).to_string(), UNIX_TIME).unwrap_err();
    assert_eq!(
        error.to_string(),
        "not valid CXF JSON: its JSON does not have the expected structure (line 1, column 30)"
    );
    let error = import::parse_aegis_export("{ \"header\": ", UNIX_TIME).unwrap_err();
    assert_eq!(error.to_string(), "not valid Aegis export JSON: it ends before its JSON does (line 1, column 12)");

    // One record: which it is — its position, counted from 1, and its name
    // if it has one — and what is wrong, naming a kind of code or an
    // algorithm only when it is one this crate knows by name.
    let aegis = json!({ "header": {}, "db": { "entries": [
        { "type": "steam", "name": "Steam", "issuer": "Valve", "info": { "secret": OTHER_SECRET } },
        { "type": "totp", "name": "Old", "info": { "secret": OTHER_SECRET, "algo": "MD5" } },
        { "type": "totp", "name": "Odd", "info": { "secret": OTHER_SECRET, "algo": "WHIRLPOOL" } },
        { "type": "totp", "name": "Long", "info": { "secret": OTHER_SECRET, "digits": 10 } },
        { "type": "totp", "name": "Slow", "info": { "secret": OTHER_SECRET, "period": 86_400 } },
        { "type": "nonsense", "name": "", "info": { "secret": OTHER_SECRET } },
    ] } })
    .to_string();
    let batch = import::parse_aegis_export(&aegis, UNIX_TIME).unwrap();
    assert!(batch.entries.is_empty());
    assert_eq!(
        batch.skipped.iter().map(|w| (w.context.as_str(), w.reason.as_str())).collect::<Vec<_>>(),
        vec![
            ("entry 1 (\"Valve: Steam\")", "Steam codes are not supported"),
            ("entry 2 (\"Old\")", "the MD5 algorithm is not supported"),
            ("entry 3 (\"Odd\")", "unsupported algorithm (only SHA1, SHA256 and SHA512 are read)"),
            ("entry 4 (\"Long\")", "digits must be between 6 and 8, got 10"),
            ("entry 5 (\"Slow\")", "period must be between 15 and 300 seconds, got 86400"),
            ("entry 6", "this type of entry is not supported"),
        ]
    );

    // A number that could not have been meant is not said back.
    let huge = json!({ "header": {}, "db": { "entries": [
        { "type": "totp", "name": "x", "info": { "secret": OTHER_SECRET, "period": NUMERIC_SEED } },
    ] } })
    .to_string();
    let batch = import::parse_aegis_export(&huge, UNIX_TIME).unwrap();
    assert_eq!(batch.skipped[0].reason, "period must be between 15 and 300 seconds, got 100000 or more");

    let error = import::parse_proton_export(&json!({ "version": NUMERIC_SEED, "entries": [] }).to_string(), UNIX_TIME)
        .unwrap_err();
    assert_eq!(error, import::ProtonError::UnsupportedVersion(100_000));
    assert_eq!(
        error.to_string(),
        "unsupported Proton Authenticator export version 100000 or more (this build only reads version 1)"
    );
    let error = import::parse_proton_export(&json!({ "version": 2, "entries": [] }).to_string(), UNIX_TIME).unwrap_err();
    assert_eq!(
        error.to_string(),
        "unsupported Proton Authenticator export version 2 (this build only reads version 1)"
    );
}
