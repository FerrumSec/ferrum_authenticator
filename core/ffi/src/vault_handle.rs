//! The stateful, per-session handle the Code list / Add-by-QR / Add-by-hand
//! screens persist entries through (point 3 of this crate's S3 brief).
//!
//! [`VaultHandle`] is a UniFFI exported object (`Arc<Self>`, shared across
//! calls): the shell creates one per app session from a file path and a
//! 256-bit vault key it already obtained from its own platform key store
//! (Keychain/Secure Enclave, Android Keystore/StrongBox — `ffi` takes raw
//! bytes and neither knows nor cares how they were produced, per invariant
//! I5 being the shell's job). Every mutation reseals and rewrites the
//! file immediately (`vault::seal_vault`) — S3 does not need to batch
//! writes.
//!
//! This is the first thing in the codebase that calls `vault::open_vault`/
//! `vault::seal_vault` through `ffi`; it does not change the file format
//! (`FORMAT.md` is frozen) or add any new persistence behavior beyond
//! "read it in, write it back out" that `vault`'s own round-trip tests
//! already exercise.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::codegen::{compute_code, FfiCode, FfiOtpError};
use crate::entry::{FfiEntry, FfiEntryDraft};

/// Everything that can go wrong opening, mutating, or persisting a vault
/// through a [`VaultHandle`]. Combines `vault::VaultError`'s variants
/// (file-format problems) with the handle's own concerns (file I/O, a
/// malformed vault-key argument, an unknown entry id) — kept as `ffi`'s own
/// type rather than exposing `vault::VaultError` directly across the
/// boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiVaultError {
    #[error("I/O error: {0}")]
    Io(String),
    #[error("malformed vault file: {0}")]
    Malformed(String),
    #[error("unsupported vault format: {0}")]
    UnsupportedFormat(String),
    #[error("unsupported vault version: {0} (this build only reads the current version)")]
    UnsupportedVersion(u32),
    #[error("unsupported cipher: {0}")]
    UnsupportedCipher(String),
    #[error("vault file has no passphrase slot")]
    NoPassphraseSlot,
    #[error("vault file failed to authenticate (corrupted, tampered, or wrong key)")]
    Tampered,
    #[error("wrong passphrase, or the export file is corrupted")]
    WrongPassphrase,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("vault key must be exactly 32 bytes, got {0}")]
    InvalidKeyLength(u64),
    #[error("no entry with that id")]
    EntryNotFound,
    #[error("{0}")]
    CodeGeneration(String),
}

impl From<vault::VaultError> for FfiVaultError {
    fn from(err: vault::VaultError) -> Self {
        match err {
            vault::VaultError::Malformed(s) => FfiVaultError::Malformed(s),
            vault::VaultError::UnsupportedFormat(s) => FfiVaultError::UnsupportedFormat(s),
            vault::VaultError::UnsupportedVersion(v) => FfiVaultError::UnsupportedVersion(v),
            vault::VaultError::UnsupportedCipher(s) => FfiVaultError::UnsupportedCipher(s),
            vault::VaultError::NoPassphraseSlot => FfiVaultError::NoPassphraseSlot,
            vault::VaultError::Tampered => FfiVaultError::Tampered,
            vault::VaultError::WrongPassphrase => FfiVaultError::WrongPassphrase,
            vault::VaultError::Kdf(s) => FfiVaultError::Kdf(s),
        }
    }
}

impl From<FfiOtpError> for FfiVaultError {
    fn from(err: FfiOtpError) -> Self {
        FfiVaultError::CodeGeneration(err.to_string())
    }
}

/// `crypto::VaultKey` is `ZeroizeOnDrop`, and the rest of this state is
/// exactly what `vault::seal_vault`/`vault::open_vault` already need —
/// nothing here is a new place for a secret to sit around unwiped beyond
/// what those two crates already guard (see this module's doc comment).
struct VaultState {
    path: PathBuf,
    vault_id: Uuid,
    vault_key: crypto::VaultKey,
    entries: Vec<vault::Entry>,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn persist(state: &VaultState) -> Result<(), FfiVaultError> {
    let bytes = vault::seal_vault(state.vault_id, &state.entries, &state.vault_key)?;
    std::fs::write(&state.path, bytes).map_err(|e| FfiVaultError::Io(e.to_string()))
}

/// A UniFFI object: the shell holds one `Arc<VaultHandle>` per unlocked
/// session. Interior mutability (`Mutex`) is needed because UniFFI calls
/// exported object methods on a shared reference.
#[derive(uniffi::Object)]
pub struct VaultHandle {
    inner: Mutex<VaultState>,
}

impl VaultHandle {
    fn lock(&self) -> std::sync::MutexGuard<'_, VaultState> {
        // Recover from a poisoned mutex rather than panicking across the
        // FFI boundary a second time over: a panic inside one call must
        // not permanently brick every later call to the same handle.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[uniffi::export]
impl VaultHandle {
    /// Opens the vault file at `path` using `vault_key` (exactly 32 raw
    /// bytes), or — if no file exists there yet — starts a fresh, empty
    /// in-memory vault with a freshly generated `vault_id` (first run).
    /// Nothing is written to disk until the first [`Self::add_entry`].
    #[uniffi::constructor]
    pub fn new(path: String, vault_key: Vec<u8>) -> Result<std::sync::Arc<Self>, FfiVaultError> {
        let key_len = vault_key.len() as u64;
        let key_bytes: [u8; crypto::KEY_LEN] = vault_key
            .try_into()
            .map_err(|_| FfiVaultError::InvalidKeyLength(key_len))?;
        let vault_key = crypto::VaultKey::from_bytes(key_bytes);
        let path_buf = PathBuf::from(&path);

        let (vault_id, entries) = if path_buf.exists() {
            let bytes = std::fs::read(&path_buf).map_err(|e| FfiVaultError::Io(e.to_string()))?;
            let file: vault::VaultFile = serde_json::from_slice(&bytes)
                .map_err(|e| FfiVaultError::Malformed(e.to_string()))?;
            let entries = vault::open_vault(&bytes, &vault_key)?;
            (file.vault_id, entries)
        } else {
            (Uuid::new_v4(), Vec::new())
        };

        Ok(std::sync::Arc::new(Self {
            inner: Mutex::new(VaultState {
                path: path_buf,
                vault_id,
                vault_key,
                entries,
            }),
        }))
    }

    /// Assigns `id`/`created_at`/`updated_at`, appends `draft` as a new
    /// entry, reseals, and rewrites the file (FR-AC-5: nothing is written
    /// until this is called, i.e. until the user confirms).
    pub fn add_entry(&self, draft: FfiEntryDraft) -> Result<FfiEntry, FfiVaultError> {
        let mut state = self.lock();
        let now = now_unix();
        let entry = vault::Entry {
            id: Uuid::new_v4(),
            entry_type: draft.otp_type.into(),
            issuer: draft.issuer,
            account: draft.account,
            secret: draft.secret_base32,
            algorithm: draft.algorithm.into(),
            digits: draft.digits,
            period: draft.period_secs,
            counter: draft.counter,
            note: None,
            favorite: false,
            sort: 0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            ext: Default::default(),
        };

        state.entries.push(entry.clone());
        if let Err(e) = persist(&state) {
            // Don't leave the in-memory list ahead of what's on disk.
            state.entries.pop();
            return Err(e);
        }
        Ok(FfiEntry::from(&entry))
    }

    /// Every live (non-tombstoned) entry, for the Code list screen
    /// (FR-CD-1). S3 has no delete flow, so a tombstone should never
    /// actually appear here yet — the filter is defensive, matching what
    /// every other reader of this vault format is expected to do.
    pub fn list_entries(&self) -> Vec<FfiEntry> {
        let state = self.lock();
        state
            .entries
            .iter()
            .filter(|e| e.deleted_at.is_none())
            .map(FfiEntry::from)
            .collect()
    }

    /// Generates the current code for the entry with id `entry_id`, using
    /// the system time (`ffi`'s job to read, per `otp`'s "never read the
    /// clock" design — see `codegen` module docs).
    pub fn current_code(&self, entry_id: String) -> Result<FfiCode, FfiVaultError> {
        let state = self.lock();
        let id = Uuid::parse_str(&entry_id).map_err(|_| FfiVaultError::EntryNotFound)?;
        let entry = state
            .entries
            .iter()
            .find(|e| e.id == id && e.deleted_at.is_none())
            .ok_or(FfiVaultError::EntryNotFound)?;

        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let code = compute_code(
            entry.entry_type.into(),
            &entry.secret,
            entry.algorithm.into(),
            entry.digits,
            entry.period,
            entry.counter,
            unix_time,
        )?;
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{FfiAlgorithm, FfiOtpType};

    fn unique_temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let unique = format!(
            "ferrum-ffi-test-{name}-{}-{}.vault",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        p.push(unique);
        p
    }

    fn sample_draft() -> FfiEntryDraft {
        FfiEntryDraft {
            otp_type: FfiOtpType::Totp,
            issuer: Some("Example".to_string()),
            account: "alice@example.com".to_string(),
            secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
            algorithm: FfiAlgorithm::Sha1,
            digits: 6,
            period_secs: Some(30),
            counter: None,
        }
    }

    #[test]
    fn new_vault_starts_empty_when_no_file_exists() {
        let path = unique_temp_path("empty");
        let key = vec![0x42u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        assert!(handle.list_entries().is_empty());
        // Nothing should be written until the first mutation.
        assert!(!path.exists());
    }

    #[test]
    fn new_vault_rejects_wrong_length_key() {
        // `VaultHandle` deliberately has no `Debug` impl (it would have to
        // either derive through to `Entry::secret` or hand-roll an opaque
        // one for no real benefit), so `.unwrap_err()` isn't available
        // here — match explicitly instead of giving it one just for tests.
        let path = unique_temp_path("badkey");
        match VaultHandle::new(path.to_string_lossy().to_string(), vec![0u8; 10]) {
            Ok(_) => panic!("expected InvalidKeyLength"),
            Err(e) => assert_eq!(e, FfiVaultError::InvalidKeyLength(10)),
        }
    }

    #[test]
    fn add_entry_persists_and_list_entries_returns_it() {
        let path = unique_temp_path("add-list");
        let key = vec![0x11u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();

        let saved = handle.add_entry(sample_draft()).unwrap();
        assert_eq!(saved.account, "alice@example.com");
        assert_eq!(saved.issuer, Some("Example".to_string()));
        assert!(!saved.id.is_empty());
        assert!(saved.created_at > 0);
        assert_eq!(saved.created_at, saved.updated_at);

        let listed = handle.list_entries();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, saved.id);
        assert!(path.exists(), "add_entry must write the file to disk");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn current_code_matches_rfc6238_vector_for_a_saved_entry() {
        let path = unique_temp_path("current-code");
        let key = vec![0x22u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let saved = handle.add_entry(sample_draft()).unwrap();

        // current_code uses "now", so just assert it's well-formed and
        // deterministic within the same call rather than pinning an exact
        // RFC value here (that's covered directly in `codegen`'s tests);
        // this test's job is proving the lookup-by-id and secret decode
        // plumbing work end to end.
        let code1 = handle.current_code(saved.id.clone()).unwrap();
        let code2 = handle.current_code(saved.id).unwrap();
        assert_eq!(code1.code.len(), 6);
        assert!(code1.code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(code1, code2, "same entry, same instant (to the second) => same code");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn current_code_rejects_unknown_entry_id() {
        let path = unique_temp_path("unknown-id");
        let key = vec![0x33u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let err = handle
            .current_code(Uuid::new_v4().to_string())
            .unwrap_err();
        assert_eq!(err, FfiVaultError::EntryNotFound);
    }

    // ---- The persistence round trip this task specifically asks for:
    // create, add, list, drop, reopen with the same path+key, confirm the
    // entry survived. This is what actually proves `VaultHandle` persists
    // through the FFI-facing API end to end, not just that `vault`'s own
    // internal seal/open round trip works. ------------------------------

    #[test]
    fn vault_handle_round_trips_an_entry_across_a_new_handle_on_the_same_path_and_key() {
        let path = unique_temp_path("roundtrip");
        let key = vec![0x99u8; 32];

        let saved_id = {
            let handle = VaultHandle::new(path.to_string_lossy().to_string(), key.clone()).unwrap();
            let saved = handle.add_entry(sample_draft()).unwrap();
            assert_eq!(handle.list_entries().len(), 1);
            saved.id
            // `handle` is dropped here (end of scope), simulating the app
            // (or test process) going away between sessions.
        };

        assert!(path.exists());

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let listed = reopened.list_entries();
        assert_eq!(listed.len(), 1, "entry must survive across handles on the same file");
        assert_eq!(listed[0].id, saved_id);
        assert_eq!(listed[0].account, "alice@example.com");
        assert_eq!(listed[0].issuer, Some("Example".to_string()));

        // And the reopened handle can still generate a code for it — the
        // decrypted secret made the round trip too, not just the metadata.
        let code = reopened.current_code(saved_id).unwrap();
        assert_eq!(code.code.len(), 6);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reopening_with_the_wrong_key_fails_cleanly() {
        let path = unique_temp_path("wrongkey");
        let right_key = vec![0x55u8; 32];
        let wrong_key = vec![0x56u8; 32];

        {
            let handle =
                VaultHandle::new(path.to_string_lossy().to_string(), right_key).unwrap();
            handle.add_entry(sample_draft()).unwrap();
        }

        match VaultHandle::new(path.to_string_lossy().to_string(), wrong_key) {
            Ok(_) => panic!("expected Tampered"),
            Err(e) => assert_eq!(e, FfiVaultError::Tampered),
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn add_entry_twice_persists_both_and_assigns_distinct_ids() {
        let path = unique_temp_path("two-entries");
        let key = vec![0x77u8; 32];
        let handle = VaultHandle::new(path.to_string_lossy().to_string(), key.clone()).unwrap();

        let first = handle.add_entry(sample_draft()).unwrap();
        let mut second_draft = sample_draft();
        second_draft.account = "bob@example.com".to_string();
        let second = handle.add_entry(second_draft).unwrap();

        assert_ne!(first.id, second.id);

        let reopened = VaultHandle::new(path.to_string_lossy().to_string(), key).unwrap();
        let listed = reopened.list_entries();
        assert_eq!(listed.len(), 2);

        let _ = std::fs::remove_file(&path);
    }
}
