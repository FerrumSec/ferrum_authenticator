//! Does a seed, or the vault key, go back to the allocator without having
//! been overwritten?
//!
//! Every other test of wiping in this workspace looks at memory that is
//! still owned: a buffer at the address it had, seen to be zero before it
//! is let go. That shows the wipe the code means to make. It cannot show a
//! copy the code did not mean to make — a buffer that was outgrown and
//! left behind, a clone that was dropped as it was, a value that was moved
//! and whose old place was freed with the bytes still in it.
//!
//! This test looks at the other end: **every block of heap memory, at the
//! moment it is freed.** The whole test binary runs on an allocator that,
//! while it is told to watch, searches each block it is handed back for the
//! seeds and the key this test uses, and counts the blocks that still hold
//! one. Then it walks an import that has to ask through every way such an
//! import can end — resolved with each of the three choices, resolved with
//! a save that fails, answered wrongly and left waiting, cancelled,
//! displaced by a change to the vault, displaced by another import, locked
//! away, dropped with its handle — and through a backup that asks about
//! one entry by its `id` and another by its account, and requires that
//! count to stay at nought. On the way it makes every kind of change to
//! the vault: each is made to a copy of the whole vault, one of which —
//! the old or the new — is dropped by every call.
//!
//! This is the check the review of 2026-12-11 made by hand on the vault's
//! own secrets ("no block was freed still holding a key or a seed across
//! open, add, code, save, import, lock, drop"), kept here for the one new
//! place seeds are held: the import that waits in a handle for the user's
//! choices (`FORMAT.md` §6 rule 2; `VaultHandle::resolve_import`).
//!
//! # What it can and cannot see
//!
//! - It sees the **heap**, and only blocks **freed while it is watching**.
//!   Not the stack, not registers, not a block that is never freed, and not
//!   what the allocator does with a block afterwards.
//! - It looks for a seed **whole**: as the Base32 text an entry stores, and
//!   as the bytes that text decodes to. A block holding half of one is not
//!   noticed.
//! - It looks at what the **core** frees. The test hands every secret to
//!   the core by value — a `String` or a `Vec` the core then owns, and is
//!   seen here to wipe — and wipes the copies it is itself handed back. The
//!   copies a real shell's binding layer makes on the way in and out are
//!   not in this process at all (`core/README.md` lists those).
//!
//! One test, on purpose: the allocator is the whole binary's, and a second
//! test running beside this one would be watched too.

use std::alloc::{GlobalAlloc, Layout, System};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ferrum_ffi::{
    FfiAlgorithm, FfiConflictChoice, FfiEntryDraft, FfiImportConflict, FfiImportOutcome, FfiMergeReport, FfiOtpType,
    FfiVaultError, VaultHandle,
};

// ---- The allocator ----------------------------------------------------------

/// The system allocator, with every block searched as it is freed.
struct Scanning;

/// Whether freed blocks are being searched.
static WATCHING: AtomicBool = AtomicBool::new(false);
/// How many blocks have been freed, while watching, still holding a secret.
static FREED_HOLDING_A_SECRET: AtomicUsize = AtomicUsize::new(0);
/// How many blocks have been searched at all — so that the test can say
/// the allocator really was in use.
static BLOCKS_SEARCHED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method hands the request to `System`, which upholds
// `GlobalAlloc`'s contract; `dealloc` additionally reads the block it was
// given, before freeing it — see there.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, always: every byte of every block this allocator hands
        // out is then initialized for as long as the block lives, so the
        // search in `dealloc` never reads memory nothing has written.
        // SAFETY: the caller's contract for `alloc` is `alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: passed on as it came.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::SeqCst) {
            // SAFETY: `ptr` is a block of `layout.size()` bytes that this
            // allocator handed out — zeroed, so all of it is initialized —
            // and that the caller is giving back, so nothing else is
            // writing to it. It is read here before it is freed.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            BLOCKS_SEARCHED.fetch_add(1, Ordering::SeqCst);
            if holds_a_secret(block) {
                FREED_HOLDING_A_SECRET.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: passed on as it came.
        unsafe { System.dealloc(ptr, layout) }
    }

    // `realloc` is deliberately the trait's own: it allocates a new block,
    // copies, and frees the old one through `dealloc` above. A buffer that
    // is outgrown with a seed in it — the classic way a secret is left
    // behind — is therefore searched like any other freed block. (The
    // system's `realloc` could move the block without this allocator ever
    // seeing the old one.)
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

/// Whether `block` holds one of [`SECRETS`], whole. Allocates nothing: it
/// runs inside the allocator.
fn holds_a_secret(block: &[u8]) -> bool {
    SECRETS.iter().any(|secret| {
        let (first, rest) = (secret[0], &secret[1..]);
        let mut at = 0;
        while at + secret.len() <= block.len() {
            if block[at] == first && block[at + 1..at + secret.len()] == *rest {
                return true;
            }
            at += 1;
        }
        false
    })
}

/// Runs `action` with freed blocks being searched, and returns what it
/// returned and how many blocks were freed, during it, still holding a
/// secret.
fn watched<R>(action: impl FnOnce() -> R) -> (R, usize) {
    FREED_HOLDING_A_SECRET.store(0, Ordering::SeqCst);
    WATCHING.store(true, Ordering::SeqCst);
    let result = action();
    WATCHING.store(false, Ordering::SeqCst);
    (result, FREED_HOLDING_A_SECRET.load(Ordering::SeqCst))
}

/// Runs `action`, watched, and fails unless no block was freed holding a
/// secret.
fn nothing_freed_holding_a_secret<R>(what: &str, action: impl FnOnce() -> R) -> R {
    let (result, freed) = watched(action);
    assert_eq!(freed, 0, "{what}: {freed} block(s) of heap memory were freed still holding a seed or the key");
    result
}

// ---- The secrets ------------------------------------------------------------
//
// Four seeds of 20 bytes, each as the 32 characters of Base32 an entry
// stores, and one vault key. Fixed, and used nowhere else: a match is one
// of these and nothing else. They are constants — in the binary's own data,
// not on the heap — so the search has something to compare with that is not
// itself a block it could find.

/// The account the phone already has.
const ON_THE_PHONE: &str = "KEP4FXKWDXMKN3Y23W3FESQLTEX2AUTO";
const ON_THE_PHONE_BYTES: [u8; 20] = [
    0x51, 0x1f, 0xc2, 0xdd, 0x56, 0x1d, 0xd8, 0xa6, 0xef, 0x1a, 0xdd, 0xb6, 0x52, 0x4a, 0x0b, 0x99, 0x2f, 0xa0, 0x52, 0x6e,
];
/// An account only the imported file has.
const IN_THE_FILE_ONLY: &str = "5OMSJNWH7MF4VWLOAOWAOIPHXSBYXLHA";
const IN_THE_FILE_ONLY_BYTES: [u8; 20] = [
    0xeb, 0x99, 0x24, 0xb6, 0xc7, 0xfb, 0x0b, 0xca, 0xd9, 0x6e, 0x03, 0xac, 0x07, 0x21, 0xe7, 0xbc, 0x83, 0x8b, 0xac, 0xe0,
];
/// The account a `.ferrumvault` backup and the phone both have.
const IN_THE_BACKUP: &str = "TJLDBYZZNRGYI7J6X3SJMSNPX3BPAPEO";
const IN_THE_BACKUP_BYTES: [u8; 20] = [
    0x9a, 0x56, 0x30, 0xe3, 0x39, 0x6c, 0x4d, 0x84, 0x7d, 0x3e, 0xbe, 0xe4, 0x96, 0x49, 0xaf, 0xbe, 0xc2, 0xf0, 0x3c, 0x8e,
];
/// An account added to the vault while an import is waiting.
const ADDED_WHILE_WAITING: &str = "VNEB7QQWAAVXDAY3ULBXCO6NO475CWC4";
const ADDED_WHILE_WAITING_BYTES: [u8; 20] = [
    0xab, 0x48, 0x1f, 0xc2, 0x16, 0x00, 0x2b, 0x71, 0x83, 0x1b, 0xa2, 0xc3, 0x71, 0x3b, 0xcd, 0x77, 0x3f, 0xd1, 0x58, 0x5c,
];
const VAULT_KEY: [u8; 32] = [
    0xb9, 0xbb, 0x43, 0xbd, 0xdf, 0x39, 0x9a, 0x64, 0x70, 0x34, 0x30, 0x92, 0x8d, 0xa2, 0x68, 0xdd, 0x89, 0xc2, 0x68, 0x9a,
    0x75, 0xcb, 0x61, 0x57, 0x39, 0xb4, 0x58, 0x33, 0x06, 0xcb, 0xa8, 0x85,
];

/// Everything a freed block is searched for.
static SECRETS: [&[u8]; 9] = [
    ON_THE_PHONE.as_bytes(),
    &ON_THE_PHONE_BYTES,
    IN_THE_FILE_ONLY.as_bytes(),
    &IN_THE_FILE_ONLY_BYTES,
    IN_THE_BACKUP.as_bytes(),
    &IN_THE_BACKUP_BYTES,
    ADDED_WHILE_WAITING.as_bytes(),
    &ADDED_WHILE_WAITING_BYTES,
    &VAULT_KEY,
];

const PASSPHRASE: &str = "a passphrase for the freed-block test";

// ---- What the test drives ----------------------------------------------------

fn draft(account: &str, secret_base32: &str, digits: u32) -> FfiEntryDraft {
    FfiEntryDraft {
        otp_type: FfiOtpType::Totp,
        issuer: Some("Example".to_string()),
        account: account.to_string(),
        secret_base32: secret_base32.to_string(),
        algorithm: FfiAlgorithm::Sha1,
        digits,
        period_secs: Some(30),
        counter: None,
    }
}

/// A plain list of two accounts: the phone's own, with eight digits where
/// the phone has six — so an import of it has to ask — and one the phone
/// has not got.
fn a_list_that_asks() -> String {
    format!(
        "otpauth://totp/Example:alice?secret={ON_THE_PHONE}&issuer=Example&digits=8\n\
         otpauth://totp/Example:bob?secret={IN_THE_FILE_ONLY}&issuer=Example\n"
    )
}

/// A new handle on `path`, with the phone's account in it if the file is
/// not there yet.
fn open(path: &Path) -> std::sync::Arc<VaultHandle> {
    let first_run = !path.exists();
    let handle = match VaultHandle::new(path.to_string_lossy().to_string(), VAULT_KEY.to_vec()) {
        Ok(handle) => handle,
        Err(error) => panic!("the vault opens: {error}"),
    };
    if first_run {
        handle.add_entry(draft("alice", ON_THE_PHONE, 6)).expect("the phone's account is added");
    }
    handle
}

/// Imports `list` into `handle`, which leaves it waiting, and returns the
/// import's number and its questions.
fn ask(handle: &VaultHandle, list: String) -> (u64, Vec<FfiImportConflict>) {
    match handle.import_plain_otpauth_list(list).expect("the list is read").outcome {
        FfiImportOutcome::NeedsChoices { import_id, conflicts, .. } => (import_id, conflicts),
        FfiImportOutcome::Imported { report } => panic!("the import was expected to ask, and was carried out: {report:?}"),
    }
}

fn unique_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("ferrum-ffi-freed-blocks-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn no_block_is_freed_holding_a_seed_or_the_key_however_an_import_that_asks_is_ended() {
    // ---- The control: the allocator does see a secret that is let go ------
    //
    // A seed dropped as it is — as text, and as bytes — is counted; the
    // same seed in the type the core holds seeds in is not, because that
    // type overwrites its buffer before giving it back; and a buffer that
    // is outgrown with a seed in it is counted too, though nothing "drops"
    // the seed at all.
    assert_eq!(uri::encode_base32_secret(&ON_THE_PHONE_BYTES).expose().as_str(), ON_THE_PHONE);
    assert_eq!(uri::encode_base32_secret(&IN_THE_FILE_ONLY_BYTES).expose().as_str(), IN_THE_FILE_ONLY);
    assert_eq!(uri::encode_base32_secret(&IN_THE_BACKUP_BYTES).expose().as_str(), IN_THE_BACKUP);
    assert_eq!(uri::encode_base32_secret(&ADDED_WHILE_WAITING_BYTES).expose().as_str(), ADDED_WHILE_WAITING);

    let ((), freed) = watched(|| drop(String::from(ON_THE_PHONE)));
    assert_eq!(freed, 1, "a seed's text, dropped as it is, is seen");
    let ((), freed) = watched(|| drop(IN_THE_BACKUP_BYTES.to_vec()));
    assert_eq!(freed, 1, "a seed's bytes, dropped as they are, are seen");
    let ((), freed) = watched(|| drop(VAULT_KEY.to_vec()));
    assert_eq!(freed, 1, "the key, dropped as it is, is seen");
    let ((), freed) = watched(|| {
        let mut growing = String::with_capacity(ON_THE_PHONE.len());
        growing.push_str(ON_THE_PHONE);
        growing.push_str(" and more than it had room for");
        // Wiped where it is now — which is not where it was.
        drop(crypto::SecretString::new(growing));
    });
    assert_eq!(freed, 1, "a buffer outgrown with a seed in it is seen");
    let ((), freed) = watched(|| {
        drop(crypto::SecretString::new(String::from(ON_THE_PHONE)));
        drop(crypto::SecretBytes::new(VAULT_KEY.to_vec()));
    });
    assert_eq!(freed, 0, "what is overwritten before it is given back is not");
    assert!(BLOCKS_SEARCHED.load(Ordering::SeqCst) >= 6, "this binary runs on the searching allocator");

    let dir = unique_dir();
    let path = dir.join("vault.ferrumvault");
    let use_the_files = || vec![FfiConflictChoice::UseFile];

    // ---- Opening, adding, and an import that asks ---------------------------
    let handle = nothing_freed_holding_a_secret("opening a vault and adding an account", || open(&path));
    let list = a_list_that_asks();
    let (import_id, conflicts) = nothing_freed_holding_a_secret("an import that asks", || ask(&handle, list));
    assert_eq!(conflicts.len(), 1);
    let file_before = std::fs::read(&path).unwrap();

    // ---- Ended by the user: cancelled ---------------------------------------
    nothing_freed_holding_a_secret("cancelling", || handle.cancel_import(import_id).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), file_before);
    assert_eq!(handle.resolve_import(import_id, use_the_files()), Err(FfiVaultError::NoImportWaiting));

    // ---- Ended by a change to the vault --------------------------------------
    let list = a_list_that_asks();
    let (import_id, _) = ask(&handle, list);
    let added = draft("erin", ADDED_WHILE_WAITING, 6);
    let erin = nothing_freed_holding_a_secret("a change to the vault while an import waits", || {
        handle.add_entry(added).unwrap()
    });
    assert_eq!(handle.resolve_import(import_id, use_the_files()), Err(FfiVaultError::NoImportWaiting));
    nothing_freed_holding_a_secret("deleting an account", || handle.delete_entry(erin.id).unwrap());

    // ---- Every kind of change, each made to a copy of the vault ------------
    //
    // Since 2026-12-13 no call changes the vault where it is: a change is
    // made to a copy of the whole vault — every seed in it — which is
    // saved and then takes the vault's place, so that a call broken off
    // half-way leaves the vault in memory as it was. One of the two is
    // dropped by every such call: the vault as it was, once the save has
    // gone through; or the changed copy, if it has not. An HOTP account
    // is added, starred, moved, renamed, asked for a code and deleted; and
    // a change whose save fails is refused.
    let counting = FfiEntryDraft {
        otp_type: FfiOtpType::Hotp,
        period_secs: None,
        counter: Some(0),
        ..draft("erin", ADDED_WHILE_WAITING, 6)
    };
    nothing_freed_holding_a_secret("a favourite mark, a new order, an edit, an HOTP code and a delete", || {
        let erin = handle.add_entry(counting).unwrap();
        handle.set_favorite(erin.id.clone(), true).unwrap();
        handle.reorder(vec![erin.id.clone()]).unwrap();
        handle.update_entry(erin.id.clone(), erin.issuer.clone(), "erin@example.com".to_string(), None).unwrap();
        assert_eq!(handle.generate_hotp_code(erin.id.clone()).unwrap().code.len(), 6);
        handle.delete_entry(erin.id).unwrap();
    });
    let file_before = std::fs::read(&path).unwrap();
    let in_the_way = PathBuf::from(format!("{}.tmp", path.to_string_lossy()));
    std::fs::create_dir(&in_the_way).unwrap();
    let again = draft("erin", ADDED_WHILE_WAITING, 6);
    let failed = nothing_freed_holding_a_secret("a change whose save fails", || handle.add_entry(again));
    assert!(matches!(failed, Err(FfiVaultError::Io(_))), "{failed:?}");
    std::fs::remove_dir(&in_the_way).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), file_before, "a failed save changed the file");
    assert_eq!(handle.list_entries().unwrap().len(), 1, "a failed save changed the vault in memory");

    // ---- Ended by another import: one that fails, and one that asks too -----
    let list = a_list_that_asks();
    let (first, _) = ask(&handle, list);
    nothing_freed_holding_a_secret("an import that cannot be read, while one waits", || {
        assert!(handle.import_aegis("not an Aegis file".to_string()).is_err());
    });
    assert_eq!(handle.resolve_import(first, use_the_files()), Err(FfiVaultError::NoImportWaiting));
    let (list, another) = (a_list_that_asks(), a_list_that_asks());
    let (first, _) = ask(&handle, list);
    let (second, _) = nothing_freed_holding_a_secret("another import that asks, while one waits", || ask(&handle, another));
    assert_ne!(first, second);

    // ---- Resolved, with a save that fails ------------------------------------
    //
    // A directory squatting on the temporary file's name: the save cannot
    // write, the import is used up all the same, and nothing of it is kept.
    let file_before = std::fs::read(&path).unwrap();
    let squatter = PathBuf::from(format!("{}.tmp", path.to_string_lossy()));
    std::fs::create_dir(&squatter).unwrap();
    let failed = nothing_freed_holding_a_secret("resolving, with a save that fails", || handle.resolve_import(second, use_the_files()));
    assert!(matches!(failed, Err(FfiVaultError::Io(_))), "{failed:?}");
    std::fs::remove_dir(&squatter).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), file_before, "a failed save changed the file");
    assert_eq!(handle.resolve_import(second, use_the_files()), Err(FfiVaultError::NoImportWaiting));

    // ---- Resolved ----------------------------------------------------------------
    //
    // "Use the file's" for the phone's account: the vault's entry is edited
    // — in a copy of the vault that takes the place of the old one, whose
    // seeds are dropped — and the file's other account is added.
    let list = a_list_that_asks();
    let (import_id, _) = ask(&handle, list);
    let report = nothing_freed_holding_a_secret("resolving", || handle.resolve_import(import_id, use_the_files()).unwrap());
    assert_eq!(report, FfiMergeReport { added: 1, updated: 1, skipped: 0 });
    let listed = handle.list_entries().unwrap();
    assert_eq!(listed.iter().map(|e| (e.account.as_str(), e.digits)).collect::<Vec<_>>(), [("alice", 8), ("bob", 6)]);
    // The codes still come out — the seeds that were kept are whole — and
    // generating one frees nothing with a seed in it either.
    nothing_freed_holding_a_secret("showing codes", || {
        for entry in &listed {
            assert_eq!(handle.current_code(entry.id.clone()).unwrap().code.len() as u32, entry.digits);
        }
    });

    // ---- Ended by a lock ---------------------------------------------------------
    //
    // The list now differs from the phone in the other direction: the phone
    // has eight digits, so a list with six asks.
    let asks_again = || format!("otpauth://totp/Example:alice?secret={ON_THE_PHONE}&issuer=Example&digits=6\n");
    let list = asks_again();
    let (import_id, _) = ask(&handle, list);
    let file_before = std::fs::read(&path).unwrap();
    nothing_freed_holding_a_secret("locking, with an import waiting", || handle.lock());
    assert_eq!(handle.resolve_import(import_id, use_the_files()), Err(FfiVaultError::Locked));
    assert_eq!(std::fs::read(&path).unwrap(), file_before);
    nothing_freed_holding_a_secret("dropping a locked handle", || drop(handle));

    // ---- Ended by the handle being dropped, never locked -----------------------
    let handle = nothing_freed_holding_a_secret("opening the vault again", || open(&path));
    let list = asks_again();
    ask(&handle, list);
    nothing_freed_holding_a_secret("dropping a handle with an import waiting", || drop(handle));
    assert_eq!(std::fs::read(&path).unwrap(), file_before);

    // ---- A `.ferrumvault` backup that asks by id and by account ------------------
    //
    // Another phone began as a copy of this one — so `alice` and `bob` have
    // the same ids on both — and has since given `alice` a note. It also
    // has `carol`, with six digits, where this phone has her with seven,
    // under another id. Its backup, imported here: the entries are
    // decrypted and held while two questions are open — about `alice`, a
    // copy of this phone's own entry with a note it has not got, and about
    // `carol`, the same account with other digits. Answered: both of
    // `alice` are kept — the file's comes in under a new id — and `carol`
    // is edited from the file's. `bob` is skipped.
    let other_path = dir.join("other-phone.ferrumvault");
    std::fs::copy(&path, &other_path).unwrap();
    let handle = open(&path);
    let alice = handle.list_entries().unwrap().into_iter().find(|e| e.account == "alice").unwrap();
    let backup = nothing_freed_holding_a_secret("changing an account, adding one and making a backup", || {
        let other = open(&other_path);
        other
            .update_entry(alice.id.clone(), alice.issuer.clone(), alice.account.clone(), Some("noted on the other phone".to_string()))
            .unwrap();
        other.add_entry(draft("carol", IN_THE_BACKUP, 6)).unwrap();
        other.export_to_passphrase(PASSPHRASE.to_string()).unwrap()
    });
    let seven = draft("carol", IN_THE_BACKUP, 7);
    nothing_freed_holding_a_secret("adding the account the backup also has", || handle.add_entry(seven).unwrap());
    let (import_id, conflicts, rest) = nothing_freed_holding_a_secret("importing a backup that asks", || {
        match handle.import_ferrumvault(backup, PASSPHRASE.to_string()).unwrap().outcome {
            FfiImportOutcome::NeedsChoices { import_id, conflicts, rest } => (import_id, conflicts, rest),
            FfiImportOutcome::Imported { report } => panic!("the backup was expected to ask: {report:?}"),
        }
    });
    assert_eq!(conflicts.iter().map(|c| c.account.as_str()).collect::<Vec<_>>(), ["alice", "carol"]);
    assert_eq!(conflicts[0].entry_id, alice.id, "alice is asked about as this phone's own entry");
    assert_eq!((rest.to_add, rest.to_skip), (0, 1), "bob is here as the backup has him");
    // Reading the vault while the import waits frees nothing of either.
    nothing_freed_holding_a_secret("reading while an import waits", || {
        handle.list_entries().unwrap();
        // The text returned holds every seed, and is the test's to wipe.
        drop(crypto::SecretString::new(handle.export_otpauth_list().unwrap()));
    });
    let report = nothing_freed_holding_a_secret("resolving a backup: both kept of one entry, another edited", || {
        handle.resolve_import(import_id, vec![FfiConflictChoice::KeepBoth, FfiConflictChoice::UseFile]).unwrap()
    });
    assert_eq!(report, FfiMergeReport { added: 1, updated: 1, skipped: 1 });
    let listed = handle.list_entries().unwrap();
    assert_eq!(listed.len(), 4);
    let alices: Vec<_> = listed.iter().filter(|e| e.account == "alice").collect();
    assert_eq!(alices.len(), 2, "this phone's, and the backup's under an id of its own");
    assert!(alices.iter().any(|e| e.id == alice.id && e.note.is_none()));
    assert!(alices.iter().any(|e| e.id != alice.id && e.note.as_deref() == Some("noted on the other phone")));
    assert_eq!(listed.iter().find(|e| e.account == "carol").unwrap().digits, 6);

    // ---- Answered wrongly, and then with "keep the phone's" ----------------------
    //
    // The phone has `alice` with eight digits by now — twice — so a list
    // with six asks. Too few choices, too many, and another import's number are
    // each refused with the import left where it is — nothing of it is
    // freed, wiped or not — and "keep the phone's" then ends it without
    // importing anything.
    let list = asks_again();
    let (import_id, _) = ask(&handle, list);
    nothing_freed_holding_a_secret("answers that are refused", || {
        assert_eq!(handle.resolve_import(import_id, Vec::new()), Err(FfiVaultError::WrongNumberOfChoices { expected: 1, got: 0 }));
        assert_eq!(
            handle.resolve_import(import_id, vec![FfiConflictChoice::UseFile; 2]),
            Err(FfiVaultError::WrongNumberOfChoices { expected: 1, got: 2 })
        );
        assert_eq!(handle.resolve_import(import_id.wrapping_add(1_000), use_the_files()), Err(FfiVaultError::NoImportWaiting));
    });
    let report = nothing_freed_holding_a_secret("resolving by keeping the phone's", || {
        handle.resolve_import(import_id, vec![FfiConflictChoice::KeepPhone]).unwrap()
    });
    assert_eq!(report, FfiMergeReport { added: 0, updated: 0, skipped: 1 });

    // ---- And the last of it: the lock, and the end of the session ---------------
    nothing_freed_holding_a_secret("the last lock", || {
        handle.lock();
        drop(handle);
    });

    let _ = std::fs::remove_dir_all(&dir);
}
