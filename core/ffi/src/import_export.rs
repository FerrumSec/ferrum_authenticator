//! Export/import result types shared by every `VaultHandle` import method
//! (FR-EX-1, FR-IM-1 through FR-IM-3), plus the passphrase-strength
//! heuristic a shell shows while the user is typing an export passphrase.
//!
//! Every type here is a plain data record — the actual untrusted-input
//! parsing happens in `uri`/`import`, and the actual cryptography happens
//! in `crypto`/`vault`; this module only shapes their results for the
//! UniFFI boundary (invariant I3).

/// Counts reported back to an import flow's result screen (`FORMAT.md`
/// merge rule 5), carried across the FFI boundary. Mirrors
/// `vault::MergeReport` field-for-field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Record)]
pub struct FfiMergeReport {
    pub added: u32,
    pub updated: u32,
    pub skipped: u32,
}

impl From<vault::MergeReport> for FfiMergeReport {
    fn from(r: vault::MergeReport) -> Self {
        FfiMergeReport {
            added: r.added as u32,
            updated: r.updated as u32,
            skipped: r.skipped as u32,
        }
    }
}

/// One line from a plain `otpauth://` list (FR-IM-3) that failed to parse,
/// with enough context for a result screen to show *why* — not just that
/// it failed. Mirrors `import::BadLine`.
///
/// Deliberately carries no copy of the line's own text: see `BadLine`'s doc
/// comment in `import::plain_list` for why a "bad" line can still contain a
/// live, valid secret, and why that means this type must never surface one
/// (invariant I2) — not even as an unused field a future screen might
/// render without realizing what it's showing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBadLine {
    pub line_number: u32,
    pub reason: String,
}

impl From<import::BadLine> for FfiBadLine {
    fn from(b: import::BadLine) -> Self {
        FfiBadLine {
            line_number: b.line_number as u32,
            reason: b.reason,
        }
    }
}

/// The result of importing a plain `otpauth://` list (FR-IM-3): the merge
/// counts for every good line, plus every bad line and why.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPlainListImportResult {
    pub report: FfiMergeReport,
    pub bad_lines: Vec<FfiBadLine>,
}

/// One record (an entry, a credential, a service) from a CXF/Aegis/2FAS/
/// Proton Authenticator import that didn't become an entry, with enough
/// context for a result screen to show why. Mirrors `import::ImportWarning`
/// — deliberately never carries the record's own secret (see that type's
/// doc comment for why a seemingly-"bad" record can still contain one).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiImportWarning {
    pub context: String,
    pub reason: String,
}

impl From<import::ImportWarning> for FfiImportWarning {
    fn from(w: import::ImportWarning) -> Self {
        FfiImportWarning { context: w.context, reason: w.reason }
    }
}

/// The result of importing a CXF 1.0, Aegis, 2FAS, or Proton Authenticator
/// export (FR-IM-4, FR-IM-5): the merge counts, how many records this
/// format exposed in total, and every record this build couldn't use
/// (wrong/unsupported type, out-of-range field, missing required field),
/// each with a reason. Shared by all four of
/// [`crate::VaultHandle::import_cxf`], [`crate::VaultHandle::import_aegis`],
/// [`crate::VaultHandle::import_twofas`], and
/// [`crate::VaultHandle::import_proton`] — their underlying formats differ,
/// but the shape of "what happened" doesn't, so this is one type rather
/// than four near-identical ones (keeping the `ffi` surface small).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiThirdPartyImportResult {
    pub report: FfiMergeReport,
    pub total: u32,
    pub skipped: Vec<FfiImportWarning>,
}

/// The result of importing one Google Authenticator migration QR batch
/// (FR-IM-2): the merge counts, how many of the batch's accounts this
/// build could not convert (e.g. MD5), and Google's own batch-position
/// fields (when present) so a shell can show "n of m" progress across
/// *separately scanned* QR codes — this crate does not reassemble batches
/// itself; each call is exactly one scanned code.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGoogleMigrationImportResult {
    pub report: FfiMergeReport,
    pub total: u32,
    pub unsupported: u32,
    pub batch_size: Option<u32>,
    pub batch_index: Option<u32>,
}

/// The result of a plaintext CXF export (FR-EX-3): the file's bytes, how
/// many entries made it in, and how many HOTP entries were excluded and
/// counted rather than silently dropped (CXF 1.0 has no HOTP credential
/// type — `FORMAT.md` §8). Mirrors `import::CxfExport`.
///
/// **This file is never passphrase-protected** — anyone who opens it can
/// read every secret in it. Requiring re-authentication before calling
/// [`crate::VaultHandle::export_cxf`] and warning the user the resulting
/// file is unprotected are the *shell's* job (FR-EX-3); this type and the
/// method that produces it do not enforce either.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCxfExportResult {
    pub data: Vec<u8>,
    pub exported: u32,
    pub skipped_hotp: u32,
}

// `{:?}` says how long the file is and not what is in it: `data` is every
// exported account's seed, in the clear.
impl std::fmt::Debug for FfiCxfExportResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiCxfExportResult")
            .field("data", &format_args!("<{} bytes redacted>", self.data.len()))
            .field("exported", &self.exported)
            .field("skipped_hotp", &self.skipped_hotp)
            .finish()
    }
}

/// A coarse, non-cryptographic passphrase-strength bucket for the export
/// passphrase entry screen (FR-EX-1's "strength shown" requirement). This
/// is a UI hint, not a security control — [`VaultHandle::export_to_passphrase`]'s
/// 12-character minimum is the actual enforced floor, independent of
/// whatever this function returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPassphraseStrength {
    /// Shorter than the 12-character export minimum. Always rejected by
    /// `export_to_passphrase`, regardless of character variety.
    TooShort,
    Weak,
    Fair,
    Good,
    Strong,
}

/// Scores `passphrase` for display purposes only (FR-EX-1): length is the
/// dominant factor (a long passphrase of one character class beats a
/// short one mixing several, matching current passphrase-strength
/// guidance), with a bonus per additional character class used
/// (lowercase, uppercase, digit, other/symbol). Deliberately simple — this
/// is explicitly scoped as "not a cryptographic strength meter", just
/// enough for a UI progress bar.
///
/// What is rated is the passphrase as the key is derived from it: in
/// Unicode NFC (`FORMAT.md` §4a), counted in code points. The same visible
/// passphrase therefore gets the same rating — and is "too short" or not —
/// however its accented characters reached the app, and
/// `VaultHandle::export_to_passphrase`'s minimum, which counts the same
/// way, never disagrees with it.
///
/// The core's copy of `passphrase`, and the normalized copy made to rate
/// it, are overwritten before this returns.
#[uniffi::export]
pub fn passphrase_strength(passphrase: String) -> FfiPassphraseStrength {
    // Both wiped when this function returns.
    let typed = crypto::SecretString::new(passphrase);
    let normalized = crypto::normalize_passphrase(typed.expose());
    let passphrase = normalized.expose().as_str();

    let len = passphrase.chars().count();
    if len < crate::vault_handle::MIN_EXPORT_PASSPHRASE_LEN {
        return FfiPassphraseStrength::TooShort;
    }

    let has_lower = passphrase.chars().any(|c| c.is_lowercase());
    let has_upper = passphrase.chars().any(|c| c.is_uppercase());
    let has_digit = passphrase.chars().any(|c| c.is_ascii_digit());
    let has_other = passphrase
        .chars()
        .any(|c| !c.is_alphanumeric() && !c.is_whitespace());
    let classes = [has_lower, has_upper, has_digit, has_other]
        .iter()
        .filter(|b| **b)
        .count();

    // Length bands roughly following common passphrase guidance (a
    // multi-word passphrase in the 20+ character range is "strong" on
    // length alone); extra character classes nudge a band up, capped at
    // `Strong`.
    let base = match len {
        12..=15 => 1, // Weak
        16..=23 => 2, // Fair
        24..=31 => 3, // Good
        _ => 4,       // Strong
    };
    let bonus = if classes >= 3 { 1 } else { 0 };
    let score = (base + bonus).min(4);

    match score {
        1 => FfiPassphraseStrength::Weak,
        2 => FfiPassphraseStrength::Fair,
        3 => FfiPassphraseStrength::Good,
        _ => FfiPassphraseStrength::Strong,
    }
}

// `Ord`/`PartialOrd` are not part of the UniFFI-exported surface (the
// derive above only gives `PartialEq`/`Eq`) — implemented by hand here
// purely so this module's own tests can compare strength bands with `>=`
// rather than matching out an integer rank by hand in each assertion.
impl PartialOrd for FfiPassphraseStrength {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FfiPassphraseStrength {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        fn rank(s: &FfiPassphraseStrength) -> u8 {
            match s {
                FfiPassphraseStrength::TooShort => 0,
                FfiPassphraseStrength::Weak => 1,
                FfiPassphraseStrength::Fair => 2,
                FfiPassphraseStrength::Good => 3,
                FfiPassphraseStrength::Strong => 4,
            }
        }
        rank(self).cmp(&rank(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_short_below_the_export_minimum() {
        assert_eq!(passphrase_strength("short".to_string()), FfiPassphraseStrength::TooShort);
        assert_eq!(
            passphrase_strength("eleven chr".to_string()), // 10 chars
            FfiPassphraseStrength::TooShort
        );
    }

    #[test]
    fn long_multi_word_passphrase_is_at_least_good() {
        // 28 characters, one character class (lowercase + spaces) ->
        // "Good" under this heuristic's length bands; a true `Strong`
        // additionally wants either more length or more character
        // variety. The point of this test is "a classic long passphrase
        // is not rated Weak/Fair", not pinning the exact band.
        assert!(
            passphrase_strength("correct horse battery staple".to_string())
                >= FfiPassphraseStrength::Good
        );
    }

    #[test]
    fn minimal_length_single_class_is_weak() {
        assert_eq!(
            passphrase_strength("aaaaaaaaaaaa".to_string()), // 12 lowercase letters
            FfiPassphraseStrength::Weak
        );
    }

    #[test]
    fn mixed_classes_score_at_least_as_high_as_same_length_single_class() {
        let single_class = passphrase_strength("aaaaaaaaaaaaaaaa".to_string()); // 16 chars
        let mixed = passphrase_strength("aA1!aA1!aA1!aA1!".to_string()); // 16 chars, 4 classes
        assert!(mixed >= single_class);
    }

    #[test]
    fn longer_is_never_weaker_at_the_same_character_variety() {
        let shorter = passphrase_strength("aaaaaaaaaaaa".to_string()); // 12
        let longer = passphrase_strength("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()); // 32
        assert!(longer >= shorter);
    }
    #[test]
    fn a_plain_text_export_result_does_not_print_the_export() {
        let result = FfiCxfExportResult {
            data: br#"{"accounts":[{"items":[{"credentials":[{"secret":"JBSWY3DPEHPK3PXP"}]}]}]}"#.to_vec(),
            exported: 1,
            skipped_hotp: 2,
        };

        for printed in [format!("{result:?}"), format!("{result:#?}")] {
            assert_eq!(result.data.len(), 74);
            assert!(printed.contains("data: <74 bytes redacted>"), "{printed}");
            assert!(!printed.contains("JBSWY3") && !printed.contains("accounts"), "{printed}");
            // Not as the list of byte values a derived `Debug` prints either
            // (`J`, `B`, `S` are 74, 66, 83).
            assert!(!printed.contains("74, 66, 83"), "{printed}");
            assert!(printed.contains("exported: 1") && printed.contains("skipped_hotp: 2"), "{printed}");
        }
    }
}
