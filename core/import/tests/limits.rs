//! Every importer is held to the same limits (owner's decision,
//! 2026-12-11; the PRD's T-07 "size and count limits"):
//!
//! - an import is at most 8 MiB — checked before it is parsed;
//! - an import yields at most 5,000 accounts — checked as it is read, and so
//!   before anything is handed back to be merged;
//! - and, so that the other list an importer returns is bounded too, at
//!   most 5,000 lines or records that could not be used.
//!
//! Each test below runs against all seven entry points of this crate, at
//! the boundary: exactly at the limit is read, one past it is refused with
//! the limit's fixed message. (`.ferrumvault` files have the same limits;
//! those live in, and are tested by, the `vault` crate.)
//!
//! Before these limits existed a 20,000-line list was parsed and merged in
//! full while the vault was locked for it, and 8 MiB of two-character lines
//! would have come back as four million bad-line records.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use import::{
    AegisError, CxfError, GoogleMigrationError, ImportLimit, ProtonError, TwoFasError, MAX_IMPORT_BYTES,
    MAX_IMPORT_ENTRIES,
};

const UNIX_TIME: i64 = 1_700_000_000;
const SECRET: &str = "JBSWY3DPEHPK3PXP";

/// Any importer's whole-input rejection, so one table can hold all seven.
#[derive(Debug, PartialEq)]
enum Refused {
    PlainList(ImportLimit),
    Cxf(CxfError),
    Aegis(AegisError),
    TwoFas(TwoFasError),
    Proton(ProtonError),
    Google(GoogleMigrationError),
}

/// How many accounts an importer produced, and how many lines or records it
/// reported as unusable.
type Counts = (usize, usize);

struct Importer {
    name: &'static str,
    /// Runs the importer on `input`.
    run: fn(&str) -> Result<Counts, Refused>,
    /// What this importer answers when `limit` is exceeded.
    refusal: fn(ImportLimit) -> Refused,
    /// A well-formed input of `good` records that import and `bad` that are
    /// reported as unusable.
    build: fn(usize, usize) -> String,
    /// `input` made exactly `len` bytes long without changing what it says.
    pad: fn(String, usize) -> String,
}

// ---- Inputs -----------------------------------------------------------

fn pad_with_trailing_spaces(mut input: String, len: usize) -> String {
    assert!(input.len() <= len, "the unpadded input is already longer than {len}");
    input.push_str(&" ".repeat(len - input.len()));
    input
}

/// For a line list the padding goes on a line of its own (a line of
/// nothing but spaces is blank, and blank lines are skipped).
fn pad_with_a_blank_line(mut input: String, len: usize) -> String {
    input.push('\n');
    pad_with_trailing_spaces(input, len)
}

fn build_plain_list(good: usize, bad: usize) -> String {
    let mut lines: Vec<String> = (0..good)
        .map(|i| format!("otpauth://totp/Example:user{i}@example.com?secret={SECRET}&issuer=Example"))
        .collect();
    lines.extend((0..bad).map(|i| format!("this is not a link {i}")));
    lines.join("\n")
}

fn build_cxf(good: usize, bad: usize) -> String {
    let mut credentials: Vec<serde_json::Value> = (0..good)
        .map(|i| serde_json::json!({ "type": "totp", "secret": SECRET, "username": format!("user{i}@example.com"), "issuer": "Example" }))
        .collect();
    credentials.extend((0..bad).map(|_| serde_json::json!({ "type": "basic-auth" })));
    serde_json::json!({
        "version": { "major": 1, "minor": 0 },
        "accounts": [{ "items": [{ "title": "Everything", "credentials": credentials }] }]
    })
    .to_string()
}

fn build_aegis(good: usize, bad: usize) -> String {
    let mut entries: Vec<serde_json::Value> = (0..good)
        .map(|i| {
            serde_json::json!({
                "type": "totp", "name": format!("user{i}@example.com"), "issuer": "Example",
                "info": { "secret": SECRET, "algo": "SHA1", "digits": 6, "period": 30 }
            })
        })
        .collect();
    entries.extend((0..bad).map(|i| serde_json::json!({ "type": "steam", "name": format!("steam{i}"), "info": { "secret": SECRET } })));
    serde_json::json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": { "version": 3, "entries": entries }
    })
    .to_string()
}

fn build_twofas(good: usize, bad: usize) -> String {
    let mut services: Vec<serde_json::Value> = (0..good)
        .map(|i| {
            serde_json::json!({
                "name": "Example", "secret": SECRET,
                "otp": { "tokenType": "TOTP", "source": "Manual", "account": format!("user{i}@example.com"), "issuer": "Example" }
            })
        })
        .collect();
    services.extend((0..bad).map(|i| serde_json::json!({ "name": format!("steam{i}"), "secret": SECRET, "otp": { "tokenType": "STEAM" } })));
    serde_json::json!({ "services": services, "schemaVersion": 4 }).to_string()
}

fn build_proton(good: usize, bad: usize) -> String {
    let mut entries: Vec<serde_json::Value> = (0..good)
        .map(|i| {
            serde_json::json!({
                "id": format!("e{i}"),
                "content": {
                    "uri": format!("otpauth://totp/Example:user{i}@example.com?secret={SECRET}&issuer=Example"),
                    "entry_type": "Totp"
                }
            })
        })
        .collect();
    entries.extend((0..bad).map(|i| serde_json::json!({ "id": format!("s{i}"), "content": { "uri": "steam://x", "entry_type": "Steam" } })));
    serde_json::json!({ "version": 1, "entries": entries }).to_string()
}

fn protobuf_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn protobuf_bytes_field(number: u64, bytes: &[u8], out: &mut Vec<u8>) {
    protobuf_varint((number << 3) | 2, out);
    protobuf_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn protobuf_varint_field(number: u64, value: u64, out: &mut Vec<u8>) {
    protobuf_varint(number << 3, out);
    protobuf_varint(value, out);
}

/// One `OtpParameters` record of Google's migration payload: a SHA-1 TOTP
/// account, or (algorithm 4, MD5) one this app counts as unsupported.
fn google_account(name: &str, supported: bool) -> Vec<u8> {
    let mut record = Vec::new();
    protobuf_bytes_field(1, b"Hello!\xde\xad\xbe\xef", &mut record); // secret
    protobuf_bytes_field(2, name.as_bytes(), &mut record); // name
    protobuf_bytes_field(3, b"Example", &mut record); // issuer
    protobuf_varint_field(4, if supported { 1 } else { 4 }, &mut record); // algorithm
    protobuf_varint_field(5, 1, &mut record); // six digits
    protobuf_varint_field(6, 2, &mut record); // TOTP
    record
}

fn build_google_migration(good: usize, bad: usize) -> String {
    let mut payload = Vec::new();
    for i in 0..good {
        protobuf_bytes_field(1, &google_account(&format!("user{i}@example.com"), true), &mut payload);
    }
    for i in 0..bad {
        protobuf_bytes_field(1, &google_account(&format!("md5-{i}@example.com"), false), &mut payload);
    }
    format!("otpauth-migration://offline?data={}", URL_SAFE_NO_PAD.encode(payload))
}

/// A link is padded with one more query parameter, which the importer
/// ignores.
fn pad_with_a_query_parameter(mut input: String, len: usize) -> String {
    const PREFIX: &str = "&pad=";
    assert!(input.len() + PREFIX.len() <= len);
    input.push_str(PREFIX);
    let missing = len - input.len();
    input.push_str(&"a".repeat(missing));
    input
}

// ---- The seven entry points ---------------------------------------------

fn importers() -> Vec<Importer> {
    vec![
        Importer {
            name: "plain list",
            run: |input| {
                import::parse_plain_otpauth_list(input, UNIX_TIME)
                    .map(|batch| (batch.entries.len(), batch.bad_lines.len()))
                    .map_err(Refused::PlainList)
            },
            refusal: Refused::PlainList,
            build: build_plain_list,
            pad: pad_with_a_blank_line,
        },
        Importer {
            name: "Ente",
            run: |input| {
                import::parse_ente_export(input, UNIX_TIME)
                    .map(|batch| (batch.entries.len(), batch.bad_lines.len()))
                    .map_err(Refused::PlainList)
            },
            refusal: Refused::PlainList,
            build: build_plain_list,
            pad: pad_with_a_blank_line,
        },
        Importer {
            name: "CXF",
            run: |input| {
                import::parse_cxf(input, UNIX_TIME)
                    .map(|batch| (batch.entries.len(), batch.skipped.len()))
                    .map_err(Refused::Cxf)
            },
            refusal: |limit| Refused::Cxf(CxfError::Malformed(limit.to_string())),
            build: build_cxf,
            pad: pad_with_trailing_spaces,
        },
        Importer {
            name: "Aegis",
            run: |input| {
                import::parse_aegis_export(input, UNIX_TIME)
                    .map(|batch| (batch.entries.len(), batch.skipped.len()))
                    .map_err(Refused::Aegis)
            },
            refusal: |limit| Refused::Aegis(AegisError::Malformed(limit.to_string())),
            build: build_aegis,
            pad: pad_with_trailing_spaces,
        },
        Importer {
            name: "2FAS",
            run: |input| {
                import::parse_twofas_export(input, UNIX_TIME)
                    .map(|batch| (batch.entries.len(), batch.skipped.len()))
                    .map_err(Refused::TwoFas)
            },
            refusal: |limit| Refused::TwoFas(TwoFasError::Malformed(limit.to_string())),
            build: build_twofas,
            pad: pad_with_trailing_spaces,
        },
        Importer {
            name: "Proton",
            run: |input| {
                import::parse_proton_export(input, UNIX_TIME)
                    .map(|batch| (batch.entries.len(), batch.skipped.len()))
                    .map_err(Refused::Proton)
            },
            refusal: |limit| Refused::Proton(ProtonError::Malformed(limit.to_string())),
            build: build_proton,
            pad: pad_with_trailing_spaces,
        },
        Importer {
            name: "Google migration",
            run: |input| {
                import::parse_migration_uri(input, UNIX_TIME)
                    .map(|batch| (batch.entries.len(), batch.unsupported))
                    .map_err(Refused::Google)
            },
            refusal: |limit| Refused::Google(GoogleMigrationError::Malformed(limit.to_string())),
            build: build_google_migration,
            pad: pad_with_a_query_parameter,
        },
    ]
}

// ---- The limits themselves ------------------------------------------------

#[test]
fn the_limits_are_the_ones_that_were_decided_and_the_same_as_the_vault_readers() {
    assert_eq!(MAX_IMPORT_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_IMPORT_ENTRIES, 5_000);
    assert_eq!(MAX_IMPORT_BYTES, vault::MAX_IMPORT_BYTES);
    assert_eq!(MAX_IMPORT_ENTRIES, vault::MAX_IMPORT_ENTRIES);
}

#[test]
fn the_inputs_these_tests_build_mean_what_they_claim() {
    // Otherwise "exactly 5,000 imports" below could pass by importing
    // nothing at all.
    for importer in importers() {
        assert_eq!((importer.run)(&(importer.build)(3, 2)), Ok((3, 2)), "{}", importer.name);
        assert_eq!((importer.run)(&(importer.build)(0, 0)), Ok((0, 0)), "{}", importer.name);
    }
}

// ---- Size: at most 8 MiB, checked before parsing ---------------------------

#[test]
fn input_of_exactly_the_size_limit_is_read_and_one_byte_more_is_refused() {
    for importer in importers() {
        let input = (importer.build)(3, 2);

        let at_the_limit = (importer.pad)(input.clone(), MAX_IMPORT_BYTES);
        assert_eq!(at_the_limit.len(), MAX_IMPORT_BYTES);
        assert_eq!((importer.run)(&at_the_limit), Ok((3, 2)), "{}: exactly 8 MiB must import", importer.name);

        let one_over = (importer.pad)(input, MAX_IMPORT_BYTES + 1);
        assert_eq!(one_over.len(), MAX_IMPORT_BYTES + 1);
        assert_eq!(
            (importer.run)(&one_over),
            Err((importer.refusal)(ImportLimit::TooLarge)),
            "{}: 8 MiB and one byte must be refused",
            importer.name
        );
    }
}

#[test]
fn oversized_input_is_refused_on_its_size_alone_before_it_is_parsed() {
    // Nothing any of these parsers could make sense of. At the limit it
    // reaches the parser (which reports it its own way, or as one bad
    // line); one byte over, it is answered with the size refusal instead —
    // the parser never saw it.
    let garbage_at_the_limit = "x".repeat(MAX_IMPORT_BYTES);
    let garbage_one_over = "x".repeat(MAX_IMPORT_BYTES + 1);

    for importer in importers() {
        let too_large = Err((importer.refusal)(ImportLimit::TooLarge));
        assert_ne!((importer.run)(&garbage_at_the_limit), too_large, "{}", importer.name);
        assert_eq!((importer.run)(&garbage_one_over), too_large, "{}", importer.name);
    }
}

// ---- Count: at most 5,000 accounts, checked before anything is merged -------

#[test]
fn exactly_the_account_limit_imports_and_one_more_is_refused() {
    for importer in importers() {
        assert_eq!(
            (importer.run)(&(importer.build)(MAX_IMPORT_ENTRIES, 0)),
            Ok((MAX_IMPORT_ENTRIES, 0)),
            "{}: exactly 5,000 accounts must import",
            importer.name
        );
        assert_eq!(
            (importer.run)(&(importer.build)(MAX_IMPORT_ENTRIES + 1, 0)),
            Err((importer.refusal)(ImportLimit::TooManyAccounts)),
            "{}: 5,001 accounts must be refused",
            importer.name
        );
    }
}

#[test]
fn exactly_the_limit_of_unusable_records_is_reported_and_one_more_is_refused() {
    for importer in importers() {
        assert_eq!(
            (importer.run)(&(importer.build)(1, MAX_IMPORT_ENTRIES)),
            Ok((1, MAX_IMPORT_ENTRIES)),
            "{}: 5,000 unusable records are still listed",
            importer.name
        );
        assert_eq!(
            (importer.run)(&(importer.build)(1, MAX_IMPORT_ENTRIES + 1)),
            Err((importer.refusal)(ImportLimit::TooManyUnusable)),
            "{}: 5,001 unusable records must be refused",
            importer.name
        );
    }
}

#[test]
fn the_two_counts_are_separate_limits() {
    // 5,000 accounts is within the limit however many unusable records sit
    // beside them (up to their own limit) — the account limit is a limit on
    // accounts.
    for importer in importers() {
        assert_eq!(
            (importer.run)(&(importer.build)(MAX_IMPORT_ENTRIES, MAX_IMPORT_ENTRIES)),
            Ok((MAX_IMPORT_ENTRIES, MAX_IMPORT_ENTRIES)),
            "{}",
            importer.name
        );
    }
}

// ---- The refusals are fixed text ---------------------------------------------

#[test]
fn a_refusal_says_which_limit_and_nothing_from_the_input() {
    assert_eq!(ImportLimit::TooLarge.to_string(), "the import is larger than the 8 MiB limit");
    assert_eq!(ImportLimit::TooManyAccounts.to_string(), "the import holds more than the limit of 5,000 accounts");
    assert_eq!(
        ImportLimit::TooManyUnusable.to_string(),
        "the import holds more than 5,000 lines or records that could not be used"
    );

    for importer in importers() {
        // The input was read far enough to hold thousands of valid secrets
        // before it was refused.
        let refused = (importer.run)(&(importer.build)(MAX_IMPORT_ENTRIES + 1, 0)).unwrap_err();
        let text = format!("{refused:?}");
        for from_the_input in [SECRET, "user0@example.com", "5001"] {
            assert!(!text.contains(from_the_input), "{}: {text}", importer.name);
        }
    }
}
