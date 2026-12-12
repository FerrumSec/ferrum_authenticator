//! An issuer or an account name of more than 255 characters, or a note of
//! more than 4,096, does not come in through any importer (`FORMAT.md`
//! §3a; owner's decision, 2026-12-11): the record is skipped and reported,
//! or — where a format has no rows to report in — counted. Nothing is cut
//! to fit.

use serde_json::{json, Value};

const SEED: &str = "JBSWY3DPEHPK3PXP";
const REASONS: [&str; 3] = [
    "the issuer is longer than 255 characters",
    "the account name is longer than 255 characters",
    "the note is longer than 4,096 characters",
];

fn long(characters: usize) -> String {
    "x".repeat(characters)
}

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn assert_within_limits(entries: &[vault::Entry]) {
    for entry in entries {
        assert_eq!(entry.text_field_over_limit(), None, "an entry came in with a text over its limit");
    }
}

#[test]
fn aegis_skips_a_record_over_a_text_limit_with_its_reason_and_takes_one_at_the_limits_whole() {
    let info = json!({ "secret": SEED, "algo": "SHA1", "digits": 6, "period": 30 });
    let record = |name: String, issuer: String, note: String| json!({ "type": "totp", "name": name, "issuer": issuer, "note": note, "info": info });
    // Three bytes a character: the limit is on characters, not bytes.
    let (name, issuer, note) = ("東".repeat(255), "é".repeat(255), "👍".repeat(4_096));
    let export = json!({ "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": [
        record(name.clone(), issuer.clone(), note.clone()),
        // The review's file: one note of megabytes.
        record("n".into(), "Aegis".into(), long(7_000_000)),
        record("n".into(), "Aegis".into(), long(4_097)),
        record(long(256), "Aegis".into(), String::new()),
        record("n".into(), long(256), String::new()),
    ] } });
    let batch = import::parse_aegis_export(&export.to_string(), 0).unwrap();

    assert_eq!(batch.entries.len(), 1);
    let taken = &batch.entries[0];
    assert_eq!((taken.account.as_str(), taken.issuer.as_deref(), taken.note.as_deref()), (name.as_str(), Some(issuer.as_str()), Some(note.as_str())));
    assert_eq!(
        batch.skipped.iter().map(|w| w.reason.as_str()).collect::<Vec<_>>(),
        vec![REASONS[2], REASONS[2], REASONS[1], REASONS[0]]
    );
    // Reported by position and (cut) name, like any skipped record; the
    // megabytes are in neither.
    assert_eq!(batch.skipped[0].context, "entry 2 (\"Aegis: n\")");
    for warning in &batch.skipped {
        assert!(warning.context.chars().count() < 120, "{}", warning.context.len());
    }
}

/// What an import made of a file: its entries, and its skipped records'
/// reasons.
type Imported = (Vec<vault::Entry>, Vec<String>);

/// The sample imports whole; with one record's names made a character too
/// long, it imports one entry fewer, and one more record is skipped — for
/// its length, and nothing came in cut.
fn assert_one_more_is_skipped_for_its_length(whole: Imported, with_one_too_long: Imported) {
    let (entries, reasons) = with_one_too_long;
    assert_eq!((entries.len(), reasons.len()), (whole.0.len() - 1, whole.1.len() + 1));
    let for_length: Vec<&String> = reasons.iter().filter(|reason| REASONS[..2].contains(&reason.as_str())).collect();
    assert_eq!(for_length.len(), 1, "{reasons:?}");
    assert_within_limits(&entries);
}

#[test]
fn twofas_proton_and_cxf_skip_a_record_over_a_text_limit() {
    let twofas = |file: &Value| {
        let batch = import::parse_twofas_export(&file.to_string(), 0).unwrap();
        (batch.entries, batch.skipped.into_iter().map(|w| w.reason).collect())
    };
    let mut file = fixture("twofas_sample.json");
    let whole = twofas(&file);
    let service = &mut file["services"][0];
    service["name"] = json!(long(256));
    for field in ["label", "account", "issuer"] {
        service["otp"][field] = json!(long(256));
    }
    service["otp"]["link"] = json!(format!("otpauth://totp/{}?secret={SEED}", long(256)));
    assert_one_more_is_skipped_for_its_length(whole, twofas(&file));

    let proton = |file: &Value| {
        let batch = import::parse_proton_export(&file.to_string(), 0).unwrap();
        (batch.entries, batch.skipped.into_iter().map(|w| w.reason).collect())
    };
    let mut file = fixture("proton_authenticator_sample.json");
    let whole = proton(&file);
    file["entries"][0]["content"]["uri"] = json!(format!("otpauth://totp/{}?secret={SEED}", long(256)));
    file["entries"][0]["content"]["name"] = json!(long(256));
    assert_one_more_is_skipped_for_its_length(whole, proton(&file));

    let cxf = |file: &Value| {
        let batch = import::parse_cxf(&file.to_string(), 0).unwrap();
        (batch.entries, batch.skipped.into_iter().map(|w| w.reason).collect())
    };
    let mut file = fixture("cxf_sample.json");
    let whole = cxf(&file);
    let credential = &mut file["accounts"][0]["items"][0]["credentials"][0];
    credential["username"] = json!(long(256));
    credential["issuer"] = json!(long(256));
    assert_one_more_is_skipped_for_its_length(whole, cxf(&file));
}

#[test]
fn a_link_in_a_plain_list_with_a_name_over_the_limit_is_a_bad_line_and_one_at_the_limit_is_an_account() {
    let list = format!(
        "otpauth://totp/{at}?secret={SEED}&issuer={at}\n\
         otpauth://totp/{over}?secret={SEED}\n\
         otpauth://totp/alice?secret={SEED}&issuer={over}\n\
         otpauth://totp/Example:bob?secret={SEED}\n",
        at = long(255),
        over = long(256),
    );
    // (An Ente export is such a list, read by the same code.)
    for batch in [import::parse_plain_otpauth_list(&list, 0).unwrap(), import::parse_ente_export(&list, 0).unwrap()] {
        assert_eq!(batch.entries.len(), 2);
        assert_eq!((batch.entries[0].account.len(), batch.entries[0].issuer.as_ref().map(String::len)), (255, Some(255)));
        assert_eq!(
            batch.bad_lines.iter().map(|line| (line.line_number, line.reason.as_str())).collect::<Vec<_>>(),
            vec![(2, REASONS[1]), (3, REASONS[0])]
        );
    }
}

const SECRET_TOO_LONG: &str = "the secret is longer than 1,024 Base32 characters (640 bytes)";

/// A Base32 secret of `bytes` bytes, in its canonical spelling.
fn secret_of(bytes: usize) -> String {
    let spelled = "GEZDGNBVGY3TQOJQ".repeat(bytes / 10 + 1);
    spelled[..(bytes * 8).div_ceil(5)].to_string()
}

#[test]
fn a_secret_of_640_bytes_comes_in_through_every_importer_and_one_of_641_through_none() {
    let (at, over) = (secret_of(640), secret_of(641));
    assert_eq!((at.len(), over.len()), (1_024, 1_026));
    assert_eq!(uri::decode_base32_secret(&at).unwrap().expose().len(), 640);
    assert_eq!(uri::decode_base32_secret(&over).unwrap().expose().len(), 641);

    // Aegis. (Like every importer, it stores the secret in its canonical
    // spelling, whatever the file's was.)
    let record = |name: &str, secret: &str| json!({ "type": "totp", "name": name, "issuer": "E", "info": { "secret": secret, "algo": "SHA1", "digits": 6, "period": 30 } });
    let export = json!({ "version": 1, "header": { "slots": null, "params": null }, "db": { "version": 3, "entries": [
        record("at", &at), record("over", &over), record("megabytes", &"A".repeat(4_000_000)),
    ] } });
    let batch = import::parse_aegis_export(&export.to_string(), 0).unwrap();
    assert_eq!(batch.entries.iter().map(|e| e.account.as_str()).collect::<Vec<_>>(), vec!["at"]);
    assert_eq!(uri::decode_base32_secret(batch.entries[0].secret.expose()).unwrap().expose().len(), 640);
    assert_eq!(batch.skipped.iter().map(|w| w.reason.as_str()).collect::<Vec<_>>(), vec![SECRET_TOO_LONG, SECRET_TOO_LONG]);

    // A plain list (and Ente's, which is one).
    let list = format!("otpauth://totp/at?secret={at}\notpauth://totp/over?secret={over}\n");
    let batch = import::parse_plain_otpauth_list(&list, 0).unwrap();
    assert_eq!(batch.entries.len(), 1);
    assert_eq!(batch.entries[0].secret.expose().len(), 1_024);
    assert_eq!(batch.bad_lines.iter().map(|l| (l.line_number, l.reason.as_str())).collect::<Vec<_>>(), vec![(2, SECRET_TOO_LONG)]);

    // 2FAS, Proton and CXF, each on its own sample with one secret too long.
    let reasons = |batch_skipped: Vec<import::ImportWarning>| batch_skipped.into_iter().map(|w| w.reason).collect::<Vec<_>>();
    let mut file = fixture("twofas_sample.json");
    let whole = import::parse_twofas_export(&file.to_string(), 0).unwrap();
    file["services"][0]["secret"] = json!(over);
    file["services"][0]["otp"]["link"] = json!(format!("otpauth://totp/myissuer:mylabeldefault?secret={over}&issuer=myissuer"));
    let batch = import::parse_twofas_export(&file.to_string(), 0).unwrap();
    assert_eq!(batch.entries.len(), whole.entries.len() - 1);
    assert!(reasons(batch.skipped).contains(&SECRET_TOO_LONG.to_string()));

    let mut file = fixture("proton_authenticator_sample.json");
    let whole = import::parse_proton_export(&file.to_string(), 0).unwrap();
    file["entries"][0]["content"]["uri"] = json!(format!("otpauth://totp/MYISSUER:alice?secret={over}&issuer=MYISSUER"));
    let batch = import::parse_proton_export(&file.to_string(), 0).unwrap();
    assert_eq!(batch.entries.len(), whole.entries.len() - 1);
    assert!(reasons(batch.skipped).contains(&SECRET_TOO_LONG.to_string()));

    let mut file = fixture("cxf_sample.json");
    let whole = import::parse_cxf(&file.to_string(), 0).unwrap();
    file["accounts"][0]["items"][0]["credentials"][0]["secret"] = json!(over);
    let batch = import::parse_cxf(&file.to_string(), 0).unwrap();
    assert_eq!(batch.entries.len(), whole.entries.len() - 1);
    assert!(reasons(batch.skipped).contains(&SECRET_TOO_LONG.to_string()));
}
