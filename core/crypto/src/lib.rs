//! Key derivation (Argon2id), authenticated encryption (XChaCha20-Poly1305),
//! passphrase-based key wrapping, and secret wiping.
//!
//! This crate is synchronous and side-effect free, like the rest of the
//! core: it never touches disk, the clock, or a platform key store. It
//! knows nothing about the vault's JSON file layout — that is `vault`'s
//! job. `crypto` only answers two questions: "derive me a key from this
//! passphrase" and "seal/open these bytes under this key", plus the one
//! composite operation built on both: wrapping/unwrapping the vault key
//! under a passphrase for the `passphrase` slot described in `FORMAT.md`.
//!
//! # Primitives (invariant I4: only reviewed primitives, fixed parameters)
//!
//! - Argon2id at 64 MiB / 3 passes / 4 lanes — RFC 9106's memory-constrained
//!   profile — via the RustCrypto `argon2` crate. No other KDF, no tunable
//!   parameter exposed to callers beyond what's already fixed here. Those
//!   are the parameters this crate *writes*; when it *reads* a passphrase
//!   slot it uses the parameters the file recorded, and refuses any above
//!   256 MiB, 10 passes or 16 lanes before allocating anything
//!   ([`Argon2Params::check_limits`]).
//! - XChaCha20-Poly1305 via the RustCrypto `chacha20poly1305` crate. No
//!   other AEAD, no custom cipher construction.
//! - Randomness (salts, nonces, the vault key itself) comes from the `rand`
//!   crate's OS-backed `OsRng` — not a crypto primitive itself, just the
//!   standard wrapper around the platform's CSPRNG.
//! - A passphrase is normalized to Unicode NFC before it is hashed
//!   ([`normalize_passphrase`], `icu_normalizer`) — text preparation, not a
//!   primitive, and the one thing that happens to a passphrase between the
//!   caller and Argon2id.
//!
//! # Wiping (secrets never outlive their scope)
//!
//! Everything in the core that is a secret is held in a type that
//! overwrites it when it is dropped (`zeroize`, not hand-rolled clearing):
//!
//! - [`VaultKey`] and [`DerivedKey`] for keys;
//! - [`Secret`] for everything else — a seed as Base32 text
//!   ([`SecretString`]) or as bytes ([`SecretBytes`]), a passphrase and its
//!   normalized form, a decrypted payload, a link that carries a seed. The
//!   other crates of the core use this one type for every such value, so
//!   "is it wiped?" is a question about a field's type, not about whether
//!   some code path remembered to clear it.
//!
//! None of these types shows its contents through `Debug` or `Display`, so
//! a secret cannot be logged by accident (invariant I2) — the only way to
//! see one is [`Secret::expose`]/[`VaultKey::as_bytes`]/
//! [`DerivedKey::as_bytes`], called explicitly by code that knows what it
//! is handling.
//!
//! Inside this crate, what the primitives themselves keep is wiped too:
//! the Argon2id memory is allocated and overwritten here ([`derive_key`]),
//! and the `zeroize` features of `argon2`, `blake2`, `chacha20poly1305` and
//! `poly1305` are on, so their password- and key-derived state is
//! overwritten when it goes out of use.
//!
//! # A secret has one address
//!
//! Overwriting a value on drop wipes the place the value is in *when it is
//! dropped*. If the value was moved before that — returned from a function,
//! stored in a struct, taken out of an `Option` — the place it was moved
//! *from* still holds its bytes, and nothing wipes them. For a key held
//! inline (a `[u8; 32]` inside a struct) every such move is a copy the wipe
//! never reaches; that is how a locked handle came to keep its vault key
//! (found by review, 2026-12-11).
//!
//! So no secret in this crate is stored inline. Key bytes live in one heap
//! allocation ([`KeyBytes`]) from the moment they exist until they are
//! overwritten; [`VaultKey`] and [`DerivedKey`] own a pointer to it, and
//! moving either moves the pointer. [`Secret`] is used with `String` and
//! `Vec<u8>`, which are pointers to their bytes in the same way. Keys are
//! written into their allocation in place — by the random generator, by
//! Argon2id, by a copy from a slice — never built somewhere else first.
//!
//! What this does **not** cover is stated where it applies: a wrapper wipes
//! the allocation it owns, not copies made on the way to it — a buffer that
//! was reallocated while it grew, a copy inside a parser, and what the
//! cipher and hash implementations do with a key once it is handed to them
//! (the AEAD keeps its own copy of the key inside the cipher object, which
//! it overwrites when that object is dropped, but the object is returned to
//! this crate by value). The core avoids the first by sizing secret buffers
//! once; the others are outside what this crate's code can promise.

use aead::Payload;
use argon2::{Algorithm as Argon2Algorithm, Argon2, Params as Argon2RawParams, Version as Argon2Version};
use chacha20poly1305::{aead, Key as AeadKey, KeyInit, XChaCha20Poly1305, XNonce};
use icu_normalizer::ComposingNormalizerBorrowed;
use rand_core::{OsRng, TryRngCore};
use zeroize::ZeroizeOnDrop;

/// `zeroize`'s trait, re-exported so that the rest of the core wipes
/// through this crate and nowhere declares a wiping dependency of its own.
pub use zeroize::Zeroize;

/// Fills `dest` with OS-sourced random bytes. `OsRng` is fallible in
/// `rand_core` 0.9 (it can block or, extremely rarely, fail on a
/// misconfigured system) — `expect` is appropriate here because there is
/// no sane fallback for "the platform's CSPRNG is unavailable" in a crate
/// that must never substitute weaker randomness.
fn fill_os_random(dest: &mut [u8]) {
    OsRng
        .try_fill_bytes(dest)
        .expect("OS random number generator unavailable");
}

/// Argon2id memory cost in kibibytes: 64 MiB, RFC 9106's memory-constrained
/// profile. Stored alongside every passphrase slot so it can rise later
/// without breaking old files (`FORMAT.md`).
pub const ARGON2ID_M_KIB: u32 = 64 * 1024;
/// Argon2id iteration count ("time cost").
pub const ARGON2ID_T_COST: u32 = 3;
/// Argon2id degree of parallelism ("lanes").
pub const ARGON2ID_P_COST: u32 = 4;

/// The most Argon2id memory, in kibibytes, this build will ever spend on a
/// derivation: 256 MiB. See [`Argon2Params::check_limits`].
pub const ARGON2ID_MAX_M_KIB: u32 = 256 * 1024;
/// The most Argon2id passes this build will ever run.
pub const ARGON2ID_MAX_T_COST: u32 = 10;
/// The most Argon2id lanes this build will ever use.
pub const ARGON2ID_MAX_P_COST: u32 = 16;

/// The one message for Argon2id parameters outside
/// [`Argon2Params::check_limits`]. Fixed text: it names no value from the
/// file being read.
/// Argon2id's own minimum: 8 KiB of memory for each lane (RFC 9106 §3.1).
/// Parameters with `m_kib` below `8 × p_cost` are not Argon2id parameters
/// at all, and [`Argon2Params::check_limits`] refuses them.
pub const ARGON2ID_MIN_M_KIB_PER_LANE: u32 = 8;

pub const KDF_PARAMS_REFUSED: &str =
    "the Argon2id parameters are outside the limits this app accepts (at most 256 MiB, 10 passes, 16 lanes; none zero; at least 8 KiB of memory per lane)";

/// Recommended salt length for [`derive_key`] and passphrase wrapping.
pub const SALT_LEN: usize = 16;
/// XChaCha20-Poly1305's extended nonce length.
pub const NONCE_LEN: usize = 24;
/// The vault key's length, and [`derive_key`]'s output length.
pub const KEY_LEN: usize = 32;
/// Poly1305's authentication tag length, appended to every ciphertext this
/// crate produces.
pub const TAG_LEN: usize = 16;

/// Everything that can go wrong in this crate. Deliberately coarse on the
/// AEAD side — `CryptoError::Open` never distinguishes *why* a decryption
/// failed (wrong key, wrong nonce, tampered ciphertext, tampered AAD) since
/// doing so would be an oracle for an attacker; the only observable outcome
/// of a tamper attempt is "this does not open".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("encryption failed")]
    Seal,
    #[error("decryption failed: ciphertext, nonce, key, or associated data did not authenticate")]
    Open,
    #[error("wrapped key has an unexpected length (expected at least {NONCE_LEN} + {KEY_LEN} + {TAG_LEN} bytes)")]
    InvalidWrappedKeyLength,
}

/// A value that is a secret — a seed, a passphrase, a decrypted payload —
/// and is therefore **overwritten when it is dropped** and **never
/// printed**.
///
/// This is the one wrapper the whole core routes such values through. What
/// it guarantees is narrow and exact:
///
/// - Dropping a `Secret<T>` calls `T`'s [`Zeroize`] first. For a `String`
///   or a `Vec<u8>` that overwrites the whole allocation — what is in use
///   and the spare capacity — with zeros, by writes the compiler may not
///   remove.
/// - `{:?}` prints `Secret(..)`, whatever is inside; there is no `Display`.
/// - A clone is another `Secret` and is wiped the same way.
///
/// What it cannot guarantee: that the value was never *anywhere else*. If a
/// `String` grew by reallocation before it was wrapped, the allocations it
/// outgrew were freed as they were. Code that builds a secret should
/// therefore size the buffer first and then fill it. [`Secret::release`]
/// hands the value back out, unwiped, for the few places where a secret
/// legitimately leaves the core (it is being returned to the shell).
pub struct Secret<T: Zeroize>(T);

/// Secret text: a seed in Base32, a passphrase, an `otpauth://` link.
pub type SecretString = Secret<String>;

/// Secret bytes: a decoded seed, a decrypted payload.
pub type SecretBytes = Secret<Vec<u8>>;

impl<T: Zeroize> Secret<T> {
    /// Takes `value` into this wrapper's care: from here on it is wiped
    /// when it is dropped.
    pub fn new(value: T) -> Self {
        Secret(value)
    }

    /// The secret itself. Named so that every use is visible in the code
    /// that makes it.
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// The secret itself, to be filled or changed in place. Growing a
    /// buffer through this can reallocate it and leave the old allocation
    /// behind unwiped — reserve the room first.
    pub fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }

    /// Hands the value out of this wrapper's care: **it will not be wiped
    /// by the core any more.** Only for a secret that is leaving the core
    /// by design — a value returned to the shell.
    pub fn release(mut self) -> T
    where
        T: Default,
    {
        let value = std::mem::take(&mut self.0);
        // (Test builds only: the wrapper is still dropped as this returns,
        // emptied, and nothing is overwritten — so it is not counted as a
        // secret let go of. See [`drops`].)
        #[cfg(any(test, feature = "test-drop-counter"))]
        drops::note_released::<T>();
        value
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
        // (Test builds only — see [`drops`].)
        #[cfg(any(test, feature = "test-drop-counter"))]
        drops::note_dropped::<T>();
    }
}

/// **Test builds only:** how many secret texts have been dropped, and so
/// overwritten, on the calling thread. A secret text is a [`SecretString`],
/// whatever it holds: a seed, and also a passphrase, an `otpauth://` link,
/// the text of a file being imported, a Base32 seed normalized on the way
/// to its bytes, a parameter of a link as it is parsed. One whose value was
/// handed out by [`Secret::release`] is not counted: nothing of it was
/// overwritten.
///
/// Compiled in for this crate's own tests, and wherever the
/// `test-drop-counter` feature is switched on, which only `ffi`'s
/// dev-dependencies do. **That is not only in tests:** Cargo applies a
/// dev-dependency's features to every unit of a build that also builds the
/// tests of the crate declaring it, so `cargo test` and `cargo build
/// --all-targets` build `ffi`'s library with this in it — and write that
/// library where a plain `cargo build` writes it. A build that builds no
/// tests has none of it: `cargo build -p ferrum-ffi` (with or without
/// `--release` and `--target`), `cargo ndk … build -p ferrum-ffi
/// --release`, and the library `core/generate-bindings.sh` builds — the
/// only commands the apps' libraries are built with (`core/README.md`).
/// Where it is compiled in it is a count and nothing more: it keeps no
/// secret and reads none.
///
/// What it is for is the one thing a test of the wipe cannot see: a secret
/// that is **never let go of**. That dropping a `Secret` overwrites it is
/// tested here, and `ffi/tests/freed_blocks.rs` looks at every block the
/// core gives back; neither notices a whole vault kept alive by mistake —
/// say, one `std::mem::forget` where a drop was meant — with every seed in
/// it readable for as long as the process runs. A count of the secret
/// texts each kind of call lets go of does.
///
/// Per thread, so that tests running side by side do not count each
/// other's drops; a test that reads it makes its calls on its own thread.
#[cfg(any(test, feature = "test-drop-counter"))]
pub mod drops {
    use std::cell::Cell;

    thread_local! {
        static TEXTS_DROPPED: Cell<usize> = const { Cell::new(0) };
        static TEXTS_RELEASED: Cell<usize> = const { Cell::new(0) };
    }

    /// `type_name` and not `TypeId`: the latter needs `T: 'static`, which
    /// `Secret`'s `Drop` cannot ask for.
    fn is_text<T>() -> bool {
        std::any::type_name::<T>() == std::any::type_name::<String>()
    }

    /// (`try_with`: a secret dropped while the thread itself is ending is
    /// not counted, and is no reason to fail.)
    fn add_one(count: &'static std::thread::LocalKey<Cell<usize>>) {
        let _ = count.try_with(|count| count.set(count.get() + 1));
    }

    /// Called by every `Secret<T>` as it is dropped, after its wipe; counts
    /// the ones that hold text.
    pub(crate) fn note_dropped<T>() {
        if is_text::<T>() {
            add_one(&TEXTS_DROPPED);
        }
    }

    /// Called by [`crate::Secret::release`], whose emptied wrapper is then
    /// dropped — and counted by [`note_dropped`] — as it returns. This takes
    /// it off again.
    pub(crate) fn note_released<T>() {
        if is_text::<T>() {
            add_one(&TEXTS_RELEASED);
        }
    }

    /// How many [`crate::SecretString`]s have been dropped on this thread
    /// since it started, not counting those whose value was handed out by
    /// [`crate::Secret::release`]. Read it before and after a call: the
    /// difference is what that call let go of.
    pub fn secret_texts_dropped() -> usize {
        TEXTS_DROPPED.with(Cell::get) - TEXTS_RELEASED.with(Cell::get)
    }
}

impl<T: Zeroize> Zeroize for Secret<T> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Secret(self.0.clone())
    }
}

impl<T: Zeroize + Default> Default for Secret<T> {
    fn default() -> Self {
        Secret(T::default())
    }
}

impl<T: Zeroize> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Secret(value)
    }
}

impl From<&str> for SecretString {
    fn from(text: &str) -> Self {
        Secret(text.to_string())
    }
}

/// Equality of the contents. Not constant-time: it is used to recognise an
/// account the vault already holds, not to check a guess.
impl<T: Zeroize + PartialEq> PartialEq for Secret<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<T: Zeroize + Eq> Eq for Secret<T> {}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl<T: Zeroize> std::fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Argon2id parameters, stored in the file alongside each passphrase slot
/// (`FORMAT.md`) so parameters can rise in a later release without
/// invalidating files written under the current ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Params {
    /// The one set of parameters this version of Ferrum Authenticator
    /// writes: 64 MiB, 3 passes, 4 lanes (RFC 9106 memory-constrained
    /// profile). Reading code accepts whatever parameters a file recorded,
    /// up to the ceiling in [`Self::check_limits`] — this constant is for
    /// writing only.
    pub const STANDARD: Argon2Params = Argon2Params {
        m_kib: ARGON2ID_M_KIB,
        t_cost: ARGON2ID_T_COST,
        p_cost: ARGON2ID_P_COST,
    };

    /// Refuses parameters this build will not derive a key with: memory
    /// above [`ARGON2ID_MAX_M_KIB`] (256 MiB), more than
    /// [`ARGON2ID_MAX_T_COST`] (10) passes, more than
    /// [`ARGON2ID_MAX_P_COST`] (16) lanes, or a zero anywhere (`FORMAT.md`
    /// §10, 2026-12-11).
    ///
    /// A passphrase slot's parameters come out of the file being imported,
    /// and nothing authenticates them before they are used — the key they
    /// derive is what authenticates everything else. Without a ceiling a
    /// 419-byte file asking for `m_kib = 1048576` made this crate fill a
    /// gigabyte of memory, and one asking for `t = 300` kept it busy for
    /// twelve seconds, before the passphrase was even found to be wrong.
    ///
    /// [`derive_key`] calls this before it allocates anything, so no caller
    /// can skip it. The ceiling is well above what this version writes
    /// ([`Self::STANDARD`]), leaving room for a later version to raise its
    /// own parameters and still be readable here.
    ///
    /// There is deliberately no *floor* of this crate's own beyond "not
    /// zero": parameters weaker than the standard ones are a weakness of
    /// whoever wrote the file, not a way to exhaust the device reading it.
    /// The one floor there is, is Argon2id's: the algorithm is not defined
    /// for less than 8 KiB of memory per lane (RFC 9106 §3.1: `m ≥ 8p`), so
    /// `m_kib < 8 × p_cost` is refused here too — with the same error as
    /// every other refusal, rather than with whatever the implementation
    /// says when it is handed such parameters.
    pub fn check_limits(&self) -> Result<(), CryptoError> {
        let within = (1..=ARGON2ID_MAX_M_KIB).contains(&self.m_kib)
            && (1..=ARGON2ID_MAX_T_COST).contains(&self.t_cost)
            && (1..=ARGON2ID_MAX_P_COST).contains(&self.p_cost)
            && self.m_kib >= ARGON2ID_MIN_M_KIB_PER_LANE * self.p_cost;
        if within {
            Ok(())
        } else {
            Err(CryptoError::Kdf(KDF_PARAMS_REFUSED.to_string()))
        }
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::STANDARD
    }
}

/// Thirty-two secret bytes in one heap allocation, which is where they are
/// from the moment they exist until they are overwritten.
///
/// Whatever owns a `KeyBytes` can be moved — returned, stored, put in an
/// `Option`, taken out of one — and the bytes stay where they are: a move
/// copies the pointer. They are overwritten when this is dropped, and can
/// be overwritten earlier, in place, with [`Zeroize::zeroize`]. See "A
/// secret has one address" in this module's documentation.
struct KeyBytes(Box<[u8; KEY_LEN]>);

impl KeyBytes {
    /// Thirty-two zero bytes, to be filled in place. (The array that is
    /// moved into the allocation here is all zeros; no key is ever built
    /// outside it.)
    fn zeroed() -> Self {
        KeyBytes(Box::new([0u8; KEY_LEN]))
    }
}

impl Zeroize for KeyBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for KeyBytes {
    fn drop(&mut self) {
        self.zeroize();
        #[cfg(test)]
        tests::note_key_bytes_dropped(&self.0);
    }
}

impl ZeroizeOnDrop for KeyBytes {}

/// The random 256-bit vault key that encrypts the vault payload. Never
/// derived from anything predictable — see [`VaultKey::generate`]. Wiped on
/// drop; never `Debug`/`Display` so it can't be logged by accident (I2).
///
/// The key's bytes are in one heap allocation of their own and are never
/// anywhere else (see "A secret has one address"): moving a `VaultKey`
/// moves a pointer. [`Zeroize::zeroize`] overwrites them where they are
/// without waiting for the key to be dropped — which is what a lock does.
pub struct VaultKey(KeyBytes);

impl VaultKey {
    /// Generates a fresh, random vault key from the OS CSPRNG. This is the
    /// only way a new on-device vault's key should ever be created.
    pub fn generate() -> Self {
        // Filled where it will stay.
        let mut key = Self(KeyBytes::zeroed());
        fill_os_random(&mut key.0 .0[..]);
        key
    }

    /// Wraps existing key bytes (e.g. recovered from a platform key store,
    /// or unwrapped from a passphrase slot). Does not validate the bytes
    /// are "good" randomness — the caller is responsible for that.
    ///
    /// The array is passed by value, which makes a copy of the key that is
    /// not this type's: this function overwrites its own copy before it
    /// returns, and the caller's is the caller's to wipe. Code that has the
    /// key in a buffer it will wipe should use [`Self::from_slice`], which
    /// copies straight out of it; nothing but tests uses this one.
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let mut key = Self(KeyBytes::zeroed());
        key.0 .0.copy_from_slice(&bytes);
        bytes.zeroize();
        key
    }

    /// The key whose bytes are `bytes`, or `None` unless there are exactly
    /// [`KEY_LEN`] of them. Copies directly from the slice into the key's
    /// own allocation — no array in between — so wiping the slice's owner
    /// afterwards leaves this as the only copy.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != KEY_LEN {
            return None;
        }
        let mut key = Self(KeyBytes::zeroed());
        key.0 .0.copy_from_slice(bytes);
        Some(key)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}

/// A second key with the same bytes, in an allocation of its own, written
/// there directly.
impl Clone for VaultKey {
    fn clone(&self) -> Self {
        let mut copy = Self(KeyBytes::zeroed());
        copy.0 .0.copy_from_slice(&self.0 .0[..]);
        copy
    }
}

/// Overwrites the key where it is. The key is all zeros afterwards and is
/// no key; this is for the moment a vault is locked, when waiting for the
/// drop is not good enough.
impl Zeroize for VaultKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for VaultKey {}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey(..)")
    }
}

impl PartialEq for VaultKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 .0 == other.0 .0
    }
}
impl Eq for VaultKey {}

/// A key derived from a passphrase (via [`derive_key`]). Wiped on drop;
/// never `Debug`/`Display` with its bytes visible (I2). Like [`VaultKey`],
/// its bytes are in one heap allocation and nowhere else: Argon2id writes
/// its output straight into it.
pub struct DerivedKey(KeyBytes);

impl DerivedKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}

impl ZeroizeOnDrop for DerivedKey {}

impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerivedKey(..)")
    }
}

/// Generates a fresh, random 16-byte salt from the OS CSPRNG. Every export
/// must use a fresh salt (`FORMAT.md`) — never reuse one across exports.
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    fill_os_random(&mut salt);
    salt
}

/// Generates a fresh, random 24-byte XChaCha20-Poly1305 nonce from the OS
/// CSPRNG. Every write must use a fresh nonce (`FORMAT.md`) — nonce reuse
/// under the same key breaks XChaCha20-Poly1305's confidentiality and
/// integrity guarantees.
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    fill_os_random(&mut nonce);
    nonce
}

/// A passphrase exactly as the key derivation consumes it: in Unicode
/// Normalization Form C (NFC, UAX #15). The bytes hashed by [`derive_key`]
/// are the UTF-8 encoding of what this returns (`FORMAT.md` §4a; decided
/// 2026-12-11).
///
/// The same visible passphrase can reach the app as different code points:
/// `é` is one code point (U+00E9) from most keyboards and two (`e` followed
/// by U+0301) from some input methods and from text that has passed through
/// a decomposing system. Hashed as typed, the two are different
/// passphrases, and a backup made on one phone fails on the other as a
/// "wrong passphrase". NFC maps both to the same code points.
///
/// NFC only — not NFKC. Characters that merely *look* alike or are
/// "compatibility" forms of one another (`ﬁ` and `fi`, full-width and
/// ordinary letters) stay distinct, as do upper and lower case and every
/// kind of space: nothing the user can see as different is folded
/// together.
///
/// Anything that counts a passphrase's characters (the export minimum, the
/// strength estimate) counts the characters of *this* form, so that the
/// count, too, is the same however the passphrase was typed.
///
/// Returns the normalized text as a [`SecretString`]: it is the passphrase,
/// and is wiped when the caller drops it. It is written into a buffer
/// reserved once, large enough for any result (NFC never makes text more
/// than three times longer in UTF-8), so the passphrase is not left behind
/// in a buffer that was outgrown.
pub fn normalize_passphrase(passphrase: &str) -> SecretString {
    let mut normalized = SecretString::new(String::with_capacity(room_for_normalized(passphrase)));
    normalize_into(passphrase, normalized.expose_mut());
    normalized
}

/// How many bytes are reserved for the NFC form of `passphrase`: three
/// times its own length — the most NFC can lengthen UTF-8 text — and a
/// little.
fn room_for_normalized(passphrase: &str) -> usize {
    passphrase.len().saturating_mul(3).saturating_add(4)
}

/// Appends the NFC form of `passphrase` to `buffer`. The whole of
/// [`normalize_passphrase`] but the reservation, so that a test can hand it
/// a buffer and see that the buffer was not replaced by a larger one.
fn normalize_into(passphrase: &str, buffer: &mut String) {
    const NFC: ComposingNormalizerBorrowed<'static> = ComposingNormalizerBorrowed::new_nfc();
    // Writing into a `String` cannot fail.
    let _ = NFC.normalize_to(passphrase, buffer);
}

/// Derives a 256-bit key from `passphrase` and `salt` using Argon2id at
/// `params`. This is the only KDF this crate exposes — no "fast" or
/// "custom parameter" escape hatch (invariant I4).
///
/// The passphrase is normalized to NFC first ([`normalize_passphrase`]), and
/// what is hashed is the UTF-8 encoding of that. There is no fallback to the
/// bytes as typed: this function is the only way a key is derived from a
/// passphrase, when wrapping and when unwrapping alike, so both always
/// agree.
///
/// Parameters outside [`Argon2Params::check_limits`] are refused with
/// [`CryptoError::Kdf`] carrying [`KDF_PARAMS_REFUSED`] **before any memory
/// is allocated or any pass is run** — this is the single place every
/// derivation in the core goes through, so it is where the ceiling lives.
///
/// # What is wiped when this returns
///
/// - The normalized copy of the passphrase.
/// - **The Argon2id memory** — 64 MiB at the standard parameters. The
///   derived key is a hash of the last block of each lane, so that memory
///   is as good as the key. `argon2` would allocate it itself and free it
///   as it is; this function allocates it instead, lends it to `argon2`,
///   and overwrites all of it before freeing it, on success and on error
///   alike.
/// - What `argon2` and `blake2` keep of the passphrase on their own stack
///   (the initial hash, the final block hash, the BLAKE2b state and its
///   buffered input), through those crates' `zeroize` features.
///
/// Not wiped, because nothing here can reach it: a 1 KiB temporary on
/// `argon2`'s stack through which it fills the first two blocks of each
/// lane (hashes of the initial hash, not the passphrase or the key), and
/// whatever the compiler kept in registers or spilled.
///
/// The passphrase itself belongs to the caller.
pub fn derive_key(
    passphrase: &str,
    salt: &[u8],
    params: Argon2Params,
) -> Result<DerivedKey, CryptoError> {
    params.check_limits()?;

    let argon2_params = Argon2RawParams::new(params.m_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;

    // The working memory, owned here so that it can be wiped: every block
    // is overwritten when `memory` goes out of scope, however the function
    // is left.
    let mut memory = WorkingMemory::new(argon2_params.block_count())?;

    let argon2 = Argon2::new(Argon2Algorithm::Argon2id, Argon2Version::V0x13, argon2_params);
    let normalized = normalize_passphrase(passphrase);

    // The key's own allocation, which Argon2id writes into directly: the
    // derived key is never anywhere else.
    let mut out = DerivedKey(KeyBytes::zeroed());
    argon2
        .hash_password_into_with_memory(
            normalized.expose().as_bytes(),
            salt,
            &mut out.0 .0[..],
            memory.0.as_mut_slice(),
        )
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

/// The memory one Argon2id derivation works in, overwritten before it is
/// freed. See [`derive_key`] for why it matters.
struct WorkingMemory(Vec<argon2::Block>);

impl WorkingMemory {
    /// `block_count` blocks of 1 KiB, all zero. Reserved fallibly: the
    /// amount comes from a file (within [`Argon2Params::check_limits`]),
    /// and running out of memory should be an error, not an abort.
    fn new(block_count: usize) -> Result<Self, CryptoError> {
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(block_count)
            .map_err(|_| CryptoError::Kdf("not enough memory for the key derivation".to_string()))?;
        blocks.resize(block_count, argon2::Block::new());
        Ok(Self(blocks))
    }
}

impl Drop for WorkingMemory {
    fn drop(&mut self) {
        #[cfg(test)]
        let was_written_to = tests::any_byte_is_set(&self.0);

        // Block by block, each as one slice of words: `zeroize` fills a
        // slice in bulk, which matters for 64 MiB.
        for block in self.0.iter_mut() {
            block.as_mut().zeroize();
        }

        #[cfg(test)]
        tests::note_working_memory_dropped(&self.0, was_written_to);
    }
}

/// The cipher for one seal or one open under `key`.
///
/// The cipher object holds a copy of the key — the only copy this crate
/// causes to be made — and overwrites it when it is dropped (the `zeroize`
/// features of `chacha20poly1305` and `chacha20`). It is made from a
/// *reference* to the key, viewed as the cipher's key type without being
/// copied, and bound where it is returned: this crate does not move it
/// through a `Result`, an `Option` or anything else afterwards. Whether the
/// constructor's own return leaves a copy behind is the compiler's doing
/// and cannot be ruled out from here.
#[inline]
fn cipher_for(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    let key: &AeadKey = key.into();
    XChaCha20Poly1305::new(key)
}

/// Seals `plaintext` under `key` with `nonce`, authenticating `aad` (the
/// vault file's header fields, per `FORMAT.md`) alongside it. Returns
/// ciphertext with the 16-byte Poly1305 tag appended — the standard
/// postfix-tag layout this crate's chosen AEAD implementation uses.
pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use aead::Aead;
    let cipher = cipher_for(key);
    let nonce = XNonce::from(*nonce);
    cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Seal)
}

/// Opens `ciphertext` (with its trailing tag) under `key` and `nonce`,
/// requiring `aad` to match exactly what was passed to [`seal`]. Fails
/// closed: any difference in key, nonce, aad, or ciphertext bytes — even a
/// single flipped bit — returns [`CryptoError::Open`], never a silently
/// wrong plaintext.
///
/// The plaintext comes back as [`SecretBytes`]: whatever was sealed — a
/// vault's whole payload, a wrapped key — is wiped when the caller is done
/// with it. (The buffer is the one the cipher decrypted in place; no other
/// copy of the plaintext is made here.)
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretBytes, CryptoError> {
    use aead::Aead;
    let cipher = cipher_for(key);
    let nonce = XNonce::from(*nonce);
    cipher
        .decrypt(&nonce, Payload { msg: ciphertext, aad })
        .map(SecretBytes::new)
        .map_err(|_| CryptoError::Open)
}

/// The output of wrapping a [`VaultKey`] under a passphrase — the raw
/// material a `passphrase` slot in the vault file needs (`FORMAT.md`).
/// `wrapped_key` is self-contained: it is `nonce (24 bytes) || ciphertext
/// (32-byte key + 16-byte tag)`, so the slot's on-disk shape needs no
/// separate nonce field — only `salt` and `wrapped_key`, matching the
/// spec's slot object exactly. `vault` is responsible for base64-encoding
/// these fields into JSON; this crate only deals in raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseSlot {
    pub params: Argon2Params,
    pub salt: [u8; SALT_LEN],
    pub wrapped_key: Vec<u8>,
}

/// Wraps `vault_key` under `passphrase`, generating a fresh salt and nonce.
/// Every export must call this fresh (`FORMAT.md`: "every export a fresh
/// salt") — never persist or reuse the salt/nonce from a previous export.
pub fn wrap_key_with_passphrase(
    vault_key: &VaultKey,
    passphrase: &str,
) -> Result<PassphraseSlot, CryptoError> {
    wrap_key_with_passphrase_params(vault_key, passphrase, Argon2Params::STANDARD)
}

/// Same as [`wrap_key_with_passphrase`], but with explicit Argon2id
/// parameters — mainly for tests that want fast (non-production) KDF
/// parameters; production callers should use [`wrap_key_with_passphrase`].
pub fn wrap_key_with_passphrase_params(
    vault_key: &VaultKey,
    passphrase: &str,
    params: Argon2Params,
) -> Result<PassphraseSlot, CryptoError> {
    wrap_key_keeping_the_derived_key(vault_key, passphrase, params).map(|(slot, _derived)| slot)
}

/// [`wrap_key_with_passphrase_params`], also handing back the key that was
/// derived from the passphrase to do the wrapping.
///
/// For a caller that is about to write the slot into a file and wants to
/// check, before the file is let go, that the slot *in the file* unwraps to
/// the right key ([`unwrap_key_with_derived_key`]) — the whole of what a
/// reader will do with the passphrase, except the derivation itself, which
/// would take as long again. The derived key is as good as the passphrase
/// for this one slot: it is wiped when it is dropped, and must not be kept
/// longer than that check needs.
pub fn wrap_key_keeping_the_derived_key(
    vault_key: &VaultKey,
    passphrase: &str,
    params: Argon2Params,
) -> Result<(PassphraseSlot, DerivedKey), CryptoError> {
    let salt = random_salt();
    let derived = derive_key(passphrase, &salt, params)?;
    let nonce = random_nonce();
    let ciphertext = seal(derived.as_bytes(), &nonce, b"", vault_key.as_bytes())?;

    let mut wrapped_key = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    wrapped_key.extend_from_slice(&nonce);
    wrapped_key.extend_from_slice(&ciphertext);

    Ok((PassphraseSlot { params, salt, wrapped_key }, derived))
}

/// Unwraps a [`PassphraseSlot`] back into a [`VaultKey`] using `passphrase`.
/// Fails closed on a wrong passphrase, a tampered slot, or a malformed
/// `wrapped_key` — never returns a wrong-but-plausible key.
///
/// `slot.params` is whatever the file being read recorded. Parameters
/// outside [`Argon2Params::check_limits`] are refused first, before
/// anything else about the slot is looked at, with [`CryptoError::Kdf`] — a
/// different error from the [`CryptoError::Open`] a wrong passphrase gets —
/// and nothing is derived.
pub fn unwrap_key_from_passphrase(
    slot: &PassphraseSlot,
    passphrase: &str,
) -> Result<VaultKey, CryptoError> {
    // `derive_key` below makes this same check and is what guarantees no
    // derivation runs past the ceiling; doing it here as well only makes
    // the answer for such a slot the same whatever else is wrong with it.
    slot.params.check_limits()?;

    // Before the derivation, as it always was: a slot too short to hold a
    // wrapped key is refused without spending a second on it.
    if slot.wrapped_key.len() < NONCE_LEN + KEY_LEN + TAG_LEN {
        return Err(CryptoError::InvalidWrappedKeyLength);
    }

    let derived = derive_key(passphrase, &slot.salt, slot.params)?;
    unwrap_key_with_derived_key(slot, &derived)
}

/// The second half of [`unwrap_key_from_passphrase`]: opens `slot`'s wrapped
/// key under a key that has already been derived. `derived` must have been
/// derived for this slot — from its salt and parameters — or this fails the
/// same way a wrong passphrase does.
pub fn unwrap_key_with_derived_key(slot: &PassphraseSlot, derived: &DerivedKey) -> Result<VaultKey, CryptoError> {
    if slot.wrapped_key.len() < NONCE_LEN + KEY_LEN + TAG_LEN {
        return Err(CryptoError::InvalidWrappedKeyLength);
    }
    let (nonce_bytes, ciphertext) = slot.wrapped_key.split_at(NONCE_LEN);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);

    // The recovered key, in a buffer that is wiped when this returns; it is
    // copied from there straight into the `VaultKey`'s own allocation.
    let plaintext = open(derived.as_bytes(), &nonce, b"", ciphertext)?;
    VaultKey::from_slice(plaintext.expose()).ok_or(CryptoError::InvalidWrappedKeyLength)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // ---- `Secret`: the one wrapper every secret in the core is held in ----
    //
    // Two facts are pinned here, once, so that everywhere else "is it
    // wiped?" can be answered by a field's type:
    //
    //   1. dropping a `Secret<T>` runs `T`'s `Zeroize` — observed with a
    //      `T` that counts the calls;
    //   2. `Zeroize` for the two `T`s the core uses, `String` and
    //      `Vec<u8>`, overwrites the whole allocation — observed on an
    //      allocation that is still alive.
    //
    // Neither reads memory that has been freed. What they do not show is
    // listed at the end of the group.

    /// Counts how many times it has been asked to zeroize itself.
    #[derive(Clone, Default)]
    struct Probe(Arc<AtomicUsize>);

    impl Zeroize for Probe {
        fn zeroize(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn dropping_a_secret_zeroizes_what_it_holds() {
        let wipes = Arc::new(AtomicUsize::new(0));

        let secret = Secret::new(Probe(Arc::clone(&wipes)));
        assert_eq!(wipes.load(Ordering::SeqCst), 0, "nothing is wiped while the secret is in use");
        drop(secret);
        assert_eq!(wipes.load(Ordering::SeqCst), 1, "dropping it wipes it, exactly once");

        // Leaving a scope early (`?`, a panic that unwinds) is a drop too.
        fn leaves_early(wipes: &Arc<AtomicUsize>) -> Result<(), ()> {
            let _held = Secret::new(Probe(Arc::clone(wipes)));
            Err(())?;
            Ok(())
        }
        assert!(leaves_early(&wipes).is_err());
        assert_eq!(wipes.load(Ordering::SeqCst), 2);

        // A value replaced by assignment is dropped, and so wiped.
        let other = Arc::new(AtomicUsize::new(0));
        let mut slot = Secret::new(Probe(Arc::clone(&wipes)));
        assert_eq!(slot.expose().0.load(Ordering::SeqCst), 2, "not wiped yet");
        slot = Secret::new(Probe(Arc::clone(&other)));
        assert_eq!(wipes.load(Ordering::SeqCst), 3, "the value that was replaced");
        drop(slot);
        assert_eq!(other.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_clone_of_a_secret_is_a_secret_and_is_wiped_too() {
        let wipes = Arc::new(AtomicUsize::new(0));
        let original = Secret::new(Probe(Arc::clone(&wipes)));
        let copy = original.clone();
        drop(original);
        assert_eq!(wipes.load(Ordering::SeqCst), 1);
        drop(copy);
        assert_eq!(wipes.load(Ordering::SeqCst), 2);

        // In a collection, each element is wiped when the collection goes.
        let many: Vec<Secret<Probe>> = (0..5).map(|_| Secret::new(Probe(Arc::clone(&wipes)))).collect();
        drop(many);
        assert_eq!(wipes.load(Ordering::SeqCst), 7);
    }

    #[test]
    fn the_drop_counter_counts_each_secret_text_dropped_on_this_thread_and_nothing_else() {
        let count = drops::secret_texts_dropped;
        let start = count();

        drop(SecretString::from("JBSWY3DPEHPK3PXP"));
        assert_eq!(count(), start + 1, "a text that is dropped");

        // Bytes are not texts; a key is not a `Secret` at all.
        drop(SecretBytes::new(b"12345678901234567890".to_vec()));
        drop(VaultKey::generate());
        assert_eq!(count(), start + 1);

        // A clone is a second text, dropped on its own.
        let held = SecretString::from("KRSXG5CTMVRXEZLU");
        let copy = held.clone();
        drop(held);
        drop(copy);
        assert_eq!(count(), start + 3);

        // Each one in a collection, and one left by an unwinding panic.
        drop((0..4).map(|_| SecretString::from("MZXW6YTBOI")).collect::<Vec<_>>());
        let unwound = std::panic::catch_unwind(|| {
            let _held = SecretString::from("ONSWG4TFOQ");
            std::panic::resume_unwind(Box::new("unwinding"));
        });
        assert!(unwound.is_err());
        assert_eq!(count(), start + 8);

        // What the counter is for: a secret that is never let go of is not
        // counted. (A test leaks this one on purpose.)
        std::mem::forget(SecretString::from("never let go of"));
        assert_eq!(count(), start + 8);

        // Nor is one handed out by `release`: its wrapper is dropped, but
        // emptied, and nothing was overwritten. What is handed out counts
        // when it is wrapped again and dropped.
        let handed_out = SecretString::from("KRSXG5CTMVRXEZLU").release();
        assert_eq!(count(), start + 8, "a released text is not a text let go of");
        drop(SecretString::new(handed_out));
        assert_eq!(count(), start + 9);
        // (Bytes released are not texts either way.)
        drop(SecretBytes::new(b"12345678901234567890".to_vec()).release());
        assert_eq!(count(), start + 9);

        // Another thread's drops are that thread's.
        std::thread::spawn(|| drop(SecretString::from("elsewhere"))).join().unwrap();
        assert_eq!(count(), start + 9);
    }

    #[test]
    fn releasing_a_secret_hands_the_value_out_and_leaves_nothing_in_the_wrapper() {
        // `release` is for a value that leaves the core by design. The
        // caller gets the very allocation the secret was in — no copy is
        // left behind for the wrapper to forget to wipe.
        let mut text = String::with_capacity(64);
        text.push_str("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP");
        let allocation = text.as_ptr();

        let released = Secret::new(text).release();
        assert_eq!(released, "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP");
        assert_eq!(released.as_ptr(), allocation, "the same buffer, handed over");
    }

    /// Every byte of `allocation`'s capacity, read while the allocation is
    /// alive and after every one of those bytes has been written.
    ///
    /// SAFETY (for both callers below): `pointer` and `capacity` are those
    /// of a `Vec<u8>` (or a `String`'s) that is still owned by the caller
    /// and has not been reallocated since; `zeroize` has just written a
    /// zero to each of the `capacity` bytes (the used part and the spare
    /// capacity alike), so all of them are initialized.
    unsafe fn bytes_of_live_allocation(pointer: *const u8, capacity: usize) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(pointer, capacity) }.to_vec()
    }

    #[test]
    fn zeroizing_secret_text_overwrites_its_whole_allocation_not_just_what_is_in_use() {
        let mut text = String::with_capacity(64);
        text.push_str("JBSWY3DPEHPK3PXP");
        let mut secret = SecretString::new(text);
        let (pointer, capacity) = (secret.expose().as_ptr(), secret.expose().capacity());
        assert!(capacity >= 64);

        // What `Drop` does, done while the allocation can still be looked
        // at.
        secret.zeroize();

        assert!(secret.expose().is_empty());
        assert_eq!(secret.expose().as_ptr(), pointer, "the same allocation, not a new empty one");
        let bytes = unsafe { bytes_of_live_allocation(pointer, capacity) };
        assert!(bytes.iter().all(|byte| *byte == 0), "every byte of the buffer is zero: {bytes:?}");
    }

    #[test]
    fn zeroizing_secret_bytes_overwrites_its_whole_allocation_not_just_what_is_in_use() {
        let mut seed = Vec::with_capacity(48);
        seed.extend_from_slice(b"12345678901234567890");
        let mut secret = SecretBytes::new(seed);
        let (pointer, capacity) = (secret.expose().as_ptr(), secret.expose().capacity());

        secret.zeroize();

        assert!(secret.expose().is_empty());
        let bytes = unsafe { bytes_of_live_allocation(pointer, capacity) };
        assert_eq!(bytes, vec![0u8; capacity]);
    }

    #[test]
    fn a_secret_never_prints_what_it_holds() {
        let seed = SecretString::from("JBSWY3DPEHPK3PXP");
        let bytes = SecretBytes::new(b"12345678901234567890".to_vec());
        for printed in [format!("{seed:?}"), format!("{seed:#?}"), format!("{bytes:?}"), format!("{:?}", Some(&seed))] {
            assert!(printed.contains("Secret(..)"), "{printed}");
            assert!(!printed.contains("JBSWY") && !printed.contains("49") && !printed.contains("1234"), "{printed}");
        }
    }

    #[test]
    fn secrets_compare_by_what_they_hold() {
        assert_eq!(SecretString::from("abc"), SecretString::from("abc"));
        assert_ne!(SecretString::from("abc"), SecretString::from("abd"));
        let abc = SecretString::from("abc");
        assert_eq!(abc, "abc");
        assert_ne!(abc, "ABC");
    }

    /// Compiles only while the values named here are held in the wiping
    /// types. Changing one of them to a plain `String`, `Vec<u8>` or array
    /// is a compile error in this test, not a silent loss of the wipe.
    #[test]
    fn this_crates_secrets_are_held_in_the_wiping_types() {
        fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}

        let key = VaultKey::generate();
        wiped_on_drop(&key);
        wiped_on_drop(&key.clone());

        let normalized: SecretString = normalize_passphrase("a passphrase");
        wiped_on_drop(&normalized);

        let nonce = random_nonce();
        let sealed = seal(key.as_bytes(), &nonce, b"", b"a payload").unwrap();
        let plaintext: SecretBytes = open(key.as_bytes(), &nonce, b"", &sealed).unwrap();
        wiped_on_drop(&plaintext);

        let fast = Argon2Params { m_kib: 8, t_cost: 1, p_cost: 1 };
        let derived: DerivedKey = derive_key("a passphrase", &[0u8; SALT_LEN], fast).unwrap();
        wiped_on_drop(&derived);

        let slot = wrap_key_with_passphrase_params(&key, "a passphrase", fast).unwrap();
        let unwrapped: VaultKey = unwrap_key_from_passphrase(&slot, "a passphrase").unwrap();
        wiped_on_drop(&unwrapped);
    }

    #[test]
    fn a_vault_key_is_made_from_exactly_32_bytes_copied_straight_out_of_the_slice() {
        let bytes: Vec<u8> = (0u8..32).collect();
        let key = VaultKey::from_slice(&bytes).expect("32 bytes are a key");
        assert_eq!(key.as_bytes().as_slice(), bytes.as_slice());
        assert_eq!(key, VaultKey::from_bytes(bytes.clone().try_into().unwrap()));

        for wrong in [0usize, 1, 16, 31, 33, 64] {
            assert!(VaultKey::from_slice(&vec![7u8; wrong]).is_none(), "{wrong} bytes are not a key");
        }

        // A generated key is not left all zero by being filled in place.
        assert_ne!(VaultKey::generate().as_bytes(), &[0u8; KEY_LEN]);
        assert_ne!(VaultKey::generate(), VaultKey::generate());
    }

    // ---- A key's bytes are in one place, and are wiped there ----------------

    thread_local! {
        /// Where the last `KeyBytes` dropped on this thread had its bytes,
        /// and whether they were all zero at that moment — after the wipe,
        /// before the allocation is freed.
        static LAST_KEY_DROPPED: Cell<Option<(*const u8, bool)>> = const { Cell::new(None) };
    }

    pub(super) fn note_key_bytes_dropped(bytes: &[u8; KEY_LEN]) {
        LAST_KEY_DROPPED.with(|last| last.set(Some((bytes.as_ptr(), bytes.iter().all(|byte| *byte == 0)))));
    }

    fn last_key_dropped() -> Option<(*const u8, bool)> {
        LAST_KEY_DROPPED.with(|last| last.take())
    }

    /// Something a key is stored in, with enough else in it that moving it
    /// is a real copy.
    struct Holder {
        _before: [u8; 48],
        key: VaultKey,
        _after: [u8; 48],
    }

    #[inline(never)]
    fn hold(key: VaultKey) -> Holder {
        Holder { _before: [1; 48], key, _after: [2; 48] }
    }

    #[inline(never)]
    fn through_a_result(holder: Holder) -> Result<Option<Holder>, ()> {
        Ok(Some(holder))
    }

    #[test]
    fn a_keys_bytes_stay_at_one_address_however_its_owner_is_moved_and_are_wiped_at_that_address() {
        // This is the test for the defect found on 2026-12-11: a locked
        // handle still held its vault key, because the key was stored
        // inline, taking it out of an `Option` copied it, and the wipe on
        // drop overwrote the copy. A key whose bytes are behind a pointer
        // cannot be copied by moving it.
        let bytes: Vec<u8> = (0..32u8).map(|i| 0xA0 ^ i.wrapping_mul(7)).collect();
        let key = VaultKey::from_slice(&bytes).unwrap();
        let address = key.as_bytes().as_ptr();
        let _ = last_key_dropped();

        // Into a struct; through a function's return, a `Result` and an
        // `Option`; onto the heap and back; into a mutex and out of it with
        // `take` — the very move that left the key behind.
        let holder = through_a_result(hold(key)).unwrap().unwrap();
        let boxed = Box::new(holder);
        let shared = std::sync::Mutex::new(Some(*boxed));
        let mut slot = shared.lock().unwrap();
        let taken = slot.take().expect("the key was put there");
        assert!(slot.is_none());

        assert_eq!(taken.key.as_bytes().as_ptr(), address, "the key's bytes have not moved");
        assert_eq!(taken.key.as_bytes().as_slice(), bytes.as_slice());
        assert_eq!(last_key_dropped(), None, "nothing has been dropped yet");

        // Dropped at the end of all that, it is wiped *where it has been
        // all along* — the one place its bytes ever were.
        drop(taken);
        assert_eq!(last_key_dropped(), Some((address, true)));

        // A key is a pointer to its bytes, and nothing more: there is no
        // room in one for the bytes themselves.
        assert_eq!(std::mem::size_of::<VaultKey>(), std::mem::size_of::<usize>());
        assert_eq!(std::mem::size_of::<Option<VaultKey>>(), std::mem::size_of::<usize>());
        assert_eq!(std::mem::size_of::<DerivedKey>(), std::mem::size_of::<usize>());
        assert_eq!(std::mem::size_of::<Result<DerivedKey, CryptoError>>(), std::mem::size_of::<CryptoError>());
    }

    #[test]
    fn every_way_of_making_a_key_puts_its_bytes_in_one_place_that_is_wiped_when_it_is_dropped() {
        let fast = Argon2Params { m_kib: 8, t_cost: 1, p_cost: 1 };
        let wiped_where_it_was = |address: *const u8| {
            assert_eq!(last_key_dropped(), Some((address, true)));
        };

        let generated = VaultKey::generate();
        let address = generated.as_bytes().as_ptr();
        assert_ne!(generated.as_bytes(), &[0u8; KEY_LEN]);
        drop(generated);
        wiped_where_it_was(address);

        let from_an_array = VaultKey::from_bytes([0x42; KEY_LEN]);
        let address = from_an_array.as_bytes().as_ptr();
        drop(from_an_array);
        wiped_where_it_was(address);

        // A clone is another key, in a place of its own.
        let original = VaultKey::from_slice(&[7u8; KEY_LEN]).unwrap();
        let copy = original.clone();
        let (first, second) = (original.as_bytes().as_ptr(), copy.as_bytes().as_ptr());
        assert_ne!(first, second);
        assert_eq!(original, copy);
        drop(original);
        wiped_where_it_was(first);
        assert_eq!(copy.as_bytes(), &[7u8; KEY_LEN], "wiping one does not touch the other");
        drop(copy);
        wiped_where_it_was(second);

        // The key Argon2id derives: written by the derivation into the
        // place it is returned in (through a `Result`), and wiped there.
        let derived = derive_key("a passphrase", &[3u8; SALT_LEN], fast).unwrap();
        let address = derived.as_bytes().as_ptr();
        assert_ne!(derived.as_bytes(), &[0u8; KEY_LEN]);
        let moved = Some(derived);
        assert_eq!(moved.as_ref().unwrap().as_bytes().as_ptr(), address);
        drop(moved);
        wiped_where_it_was(address);

        // The key recovered from a passphrase slot.
        let key = VaultKey::generate();
        let (slot, wrapping_key) = wrap_key_keeping_the_derived_key(&key, "a passphrase", fast).unwrap();
        let _ = last_key_dropped();
        let unwrapped = unwrap_key_from_passphrase(&slot, "a passphrase").unwrap();
        // (Unwrapping derived a key of its own and dropped it.)
        assert!(matches!(last_key_dropped(), Some((_, true))));
        let address = unwrapped.as_bytes().as_ptr();
        assert_eq!(unwrapped, key);
        drop(unwrapped);
        wiped_where_it_was(address);

        // The same without deriving again, from the key that did the
        // wrapping — and not from any other.
        assert_eq!(unwrap_key_with_derived_key(&slot, &wrapping_key).unwrap(), key);
        let another = derive_key("a passphrase", &[9u8; SALT_LEN], fast).unwrap();
        assert_eq!(unwrap_key_with_derived_key(&slot, &another), Err(CryptoError::Open));
        let mut cut_short = slot.clone();
        cut_short.wrapped_key.truncate(NONCE_LEN + KEY_LEN);
        assert_eq!(unwrap_key_with_derived_key(&cut_short, &wrapping_key), Err(CryptoError::InvalidWrappedKeyLength));
    }

    #[test]
    fn a_key_can_be_overwritten_where_it_is_without_waiting_for_it_to_be_dropped() {
        // What a lock does. The key is still there to be looked at
        // afterwards — this reads live memory — and it is all zeros, at the
        // address it has always had.
        let mut key = VaultKey::from_slice(&[0xC3u8; KEY_LEN]).unwrap();
        let address = key.as_bytes().as_ptr();

        key.zeroize();

        assert_eq!(key.as_bytes(), &[0u8; KEY_LEN]);
        assert_eq!(key.as_bytes().as_ptr(), address);
        // Wiping it again, and dropping it, are harmless.
        key.zeroize();
        drop(key);
        assert_eq!(last_key_dropped(), Some((address, true)));
    }

    #[test]
    fn the_crates_named_only_for_their_zeroize_feature_are_the_ones_the_ciphers_use() {
        // `blake2` and `poly1305` are in this crate's manifest for one
        // reason: to switch on the `zeroize` feature of the copy `argon2`
        // and `chacha20poly1305` use. That works only while there is one
        // copy. If a later bump of either cipher crate moved it to a new
        // major version of its dependency, the feature would be switched on
        // for a second copy nobody uses, and nothing would say so — except
        // this.
        let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
        for (named_here, used_by) in [("blake2", "argon2"), ("poly1305", "chacha20poly1305")] {
            let versions: Vec<&str> = lock
                .split("[[package]]")
                .filter(|package| package.contains(&format!("\nname = \"{named_here}\"\n")))
                .collect();
            assert_eq!(versions.len(), 1, "there must be exactly one `{named_here}` in Cargo.lock");

            let user = lock
                .split("[[package]]")
                .find(|package| package.contains(&format!("\nname = \"{used_by}\"\n")))
                .unwrap_or_else(|| panic!("`{used_by}` is in Cargo.lock"));
            assert!(
                user.contains(&format!("\n \"{named_here}\",\n")),
                "`{used_by}` must depend on the one `{named_here}` there is: {user}"
            );
        }
    }

    // What the tests above do not show, and no test here can:
    //
    //   - that a value was never copied before it was wrapped — a buffer
    //     that grew by reallocation, an array moved on the stack;
    //   - that the freed memory still reads as zero later (looking would be
    //     undefined behaviour, and the allocator may reuse it at once);
    //   - that the compiler has not kept a copy in a register or a spilled
    //     stack slot.

    // ---- The Argon2id working memory is overwritten before it is freed ----

    /// What a `WorkingMemory` looked like when it was dropped.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct DroppedMemory {
        /// How many 1 KiB blocks it had room for.
        blocks: usize,
        /// Whether anything had been written into it — that is, whether
        /// Argon2id really did its work *in this memory* and not in some
        /// other that nobody wipes.
        was_written_to: bool,
        /// Whether every byte of it was zero after the wipe, just before
        /// it was freed.
        all_zero_when_freed: bool,
    }

    thread_local! {
        /// The last `WorkingMemory` dropped on this thread.
        static LAST_WORKING_MEMORY: Cell<Option<DroppedMemory>> = const { Cell::new(None) };
    }

    /// Whether any byte of the memory `blocks` owns is not zero.
    pub(super) fn any_byte_is_set(blocks: &Vec<argon2::Block>) -> bool {
        let capacity = blocks.capacity();
        // SAFETY: the vector owns its allocation of `capacity` blocks, and
        // it is alive: this is called from `WorkingMemory`'s `Drop`, before
        // the vector is freed. Every one of those blocks was initialized
        // when the memory was made (`resize`), and `Block` is plain 64-bit
        // words, so reading them — here as bytes — is reading initialized
        // memory, whatever the vector's length is now.
        let bytes = unsafe {
            std::slice::from_raw_parts(blocks.as_ptr().cast::<u8>(), capacity * std::mem::size_of::<argon2::Block>())
        };
        bytes.iter().any(|byte| *byte != 0)
    }

    /// Called from `WorkingMemory`'s `Drop` in test builds, after the wipe
    /// and before the memory is freed — the one moment at which the result
    /// of the wipe can be looked at without touching freed memory.
    pub(super) fn note_working_memory_dropped(blocks: &Vec<argon2::Block>, was_written_to: bool) {
        let dropped = DroppedMemory {
            blocks: blocks.capacity(),
            was_written_to,
            all_zero_when_freed: !any_byte_is_set(blocks),
        };
        LAST_WORKING_MEMORY.with(|last| last.set(Some(dropped)));
    }

    fn last_working_memory() -> Option<DroppedMemory> {
        LAST_WORKING_MEMORY.with(|last| last.take())
    }

    #[test]
    fn the_argon2id_memory_is_the_one_this_crate_owns_and_is_all_zero_when_it_is_freed() {
        let salt = [9u8; SALT_LEN];
        let used_and_wiped =
            |blocks| Some(DroppedMemory { blocks, was_written_to: true, all_zero_when_freed: true });

        // A derivation that succeeds, at the standard parameters: 64 MiB of
        // working memory. Argon2id worked in it — it had been written to —
        // and all of it was zero by the time it was given back.
        assert_eq!(last_working_memory(), None);
        derive_key("correct horse battery staple", &salt, Argon2Params::STANDARD).unwrap();
        assert_eq!(last_working_memory(), used_and_wiped(64 * 1024));

        // What that memory holds if it is not wiped: the same kind of
        // derivation, in a plain vector, looked at while it is alive.
        // Every block has something in it.
        let params = Argon2RawParams::new(64, 1, 1, Some(KEY_LEN)).unwrap();
        let mut unwiped = vec![argon2::Block::new(); params.block_count()];
        let mut out = [0u8; KEY_LEN];
        Argon2::new(Argon2Algorithm::Argon2id, Argon2Version::V0x13, params)
            .hash_password_into_with_memory(b"a passphrase", &salt, &mut out, unwiped.as_mut_slice())
            .unwrap();
        let blocks_in_use = unwiped.iter().filter(|block| block.as_ref().iter().any(|word| *word != 0)).count();
        assert_eq!(blocks_in_use, unwiped.len(), "Argon2id fills every block it is given");
        assert_eq!(last_working_memory(), None, "(no `WorkingMemory` was involved in that)");

        // A derivation that fails after the memory was allocated (Argon2
        // refuses a salt this short, before it starts) gives its memory
        // back through the same wipe.
        assert!(matches!(
            derive_key("a passphrase", b"short", Argon2Params { m_kib: 64, t_cost: 1, p_cost: 1 }),
            Err(CryptoError::Kdf(_))
        ));
        assert_eq!(
            last_working_memory(),
            Some(DroppedMemory { blocks: 64, was_written_to: false, all_zero_when_freed: true })
        );

        // One refused before any memory was allocated has none to wipe.
        assert!(derive_key("a passphrase", &salt, Argon2Params { m_kib: 0, t_cost: 1, p_cost: 1 }).is_err());
        assert_eq!(last_working_memory(), None);

        // Wrapping and unwrapping a key go through the same derivation —
        // with a wrong passphrase too.
        let fast = Argon2Params { m_kib: 16, t_cost: 1, p_cost: 1 };
        let slot = wrap_key_with_passphrase_params(&VaultKey::generate(), "a passphrase", fast).unwrap();
        assert_eq!(last_working_memory(), used_and_wiped(16));
        unwrap_key_from_passphrase(&slot, "not the passphrase").unwrap_err();
        assert_eq!(last_working_memory(), used_and_wiped(16));
    }

    // ---- Known-answer tests -------------------------------------------
    //
    // Argon2id: a fixed passphrase/salt/parameter triple, cross-checked
    // against an independent implementation — the reference `argon2` CLI
    // from the phc-winner-argon2 repository (RFC 9106's authors' own tool),
    // installed at /usr/local/bin/argon2 on the machine this was verified
    // on:
    //
    //   echo -n "correct horse battery staple" \
    //       | argon2 "0123456789abcdef" -id -t 3 -k 65536 -p 4 -l 32 -r
    //   => efb51f9a76584f6dd6a4f7942a1a2f6ae5a6e4ec5142ff674dfd5d27eb45e446
    //
    // where the CLI's `salt` positional argument is the literal ASCII
    // string "0123456789abcdef" (16 bytes), matching the `salt` below
    // byte-for-byte, and the CLI's default Argon2 version (13 / 0x13)
    // matches this crate's `derive_key`.

    #[test]
    fn argon2id_known_answer() {
        let passphrase = "correct horse battery staple";
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let derived = derive_key(passphrase, &salt, Argon2Params::STANDARD).unwrap();
        // Cross-checked against the independent `argon2` CLI above; any
        // change to the parameters, the salt, or the underlying `argon2`
        // crate's behavior must change this constant deliberately, never
        // silently.
        let expected =
            hex::decode("efb51f9a76584f6dd6a4f7942a1a2f6ae5a6e4ec5142ff674dfd5d27eb45e446")
                .unwrap();
        assert_eq!(derived.as_bytes().as_slice(), expected.as_slice());

        // Determinism: same inputs, same output, every time.
        let again = derive_key(passphrase, &salt, Argon2Params::STANDARD).unwrap();
        assert_eq!(derived.as_bytes(), again.as_bytes());
    }

    #[test]
    fn argon2id_parameters_are_the_rfc9106_memory_constrained_profile() {
        assert_eq!(Argon2Params::STANDARD.m_kib, 64 * 1024);
        assert_eq!(Argon2Params::STANDARD.t_cost, 3);
        assert_eq!(Argon2Params::STANDARD.p_cost, 4);
    }

    #[test]
    fn different_salt_gives_different_key() {
        let a = derive_key("same passphrase", &[0u8; SALT_LEN], Argon2Params::STANDARD).unwrap();
        let b = derive_key("same passphrase", &[1u8; SALT_LEN], Argon2Params::STANDARD).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn xchacha20poly1305_known_answer() {
        // A fixed key/nonce/plaintext/AAD triple (key and nonce are each
        // the incrementing-byte sequence 0, 1, 2, ...), cross-checked
        // against an independent implementation — libsodium 1.0.20's
        // `crypto_aead_xchacha20poly1305_ietf_encrypt`, called from a small
        // C program linked against /usr/local/Cellar/libsodium/1.0.20:
        //
        //   key[i] = i for i in 0..32; nonce[i] = i for i in 0..24
        //   aad = "ferrum-vault-header"; plaintext = "the quick brown fox"
        //   => eaaa6a5fe1a7e4cd586444bca425c6c82d285032a17fb482c5b365e690c17e8eb7ffa9
        //
        // libsodium's XChaCha20-Poly1305 "ietf" variant is the same
        // construction (draft-irtf-cfrg-xchacha, 24-byte extended nonce)
        // the `chacha20poly1305` crate implements, so this is a genuine
        // cross-implementation check, not just a self-consistency check.
        let key: [u8; KEY_LEN] = {
            let mut k = [0u8; KEY_LEN];
            for (i, b) in k.iter_mut().enumerate() {
                *b = i as u8;
            }
            k
        };
        let nonce: [u8; NONCE_LEN] = {
            let mut n = [0u8; NONCE_LEN];
            for (i, b) in n.iter_mut().enumerate() {
                *b = i as u8;
            }
            n
        };
        let aad = b"ferrum-vault-header";
        let plaintext = b"the quick brown fox";

        let ciphertext = seal(&key, &nonce, aad, plaintext).unwrap();
        let expected = hex::decode(
            "eaaa6a5fe1a7e4cd586444bca425c6c82d285032a17fb482c5b365e690c17e8eb7ffa9",
        )
        .unwrap();
        assert_eq!(ciphertext, expected);

        let decrypted = open(&key, &nonce, aad, &ciphertext).unwrap();
        assert_eq!(decrypted.expose().as_slice(), plaintext);
    }

    // ---- Tamper tests: flip any byte, decryption must fail -------------

    #[test]
    fn tamper_ciphertext_byte_fails_to_open() {
        let key: [u8; KEY_LEN] = [7u8; KEY_LEN];
        let nonce = random_nonce();
        let aad = b"header";
        let mut ciphertext = seal(&key, &nonce, aad, b"secret payload").unwrap();

        for i in 0..ciphertext.len() {
            let mut tampered = ciphertext.clone();
            tampered[i] ^= 0x01;
            assert_eq!(
                open(&key, &nonce, aad, &tampered),
                Err(CryptoError::Open),
                "byte {i} of ciphertext should fail to authenticate"
            );
        }

        // Sanity: the untampered ciphertext still opens.
        assert!(open(&key, &nonce, aad, &ciphertext).is_ok());
        ciphertext.zeroize();
    }

    #[test]
    fn tamper_nonce_byte_fails_to_open() {
        let key: [u8; KEY_LEN] = [9u8; KEY_LEN];
        let nonce = random_nonce();
        let aad = b"header";
        let ciphertext = seal(&key, &nonce, aad, b"secret payload").unwrap();

        for i in 0..nonce.len() {
            let mut tampered_nonce = nonce;
            tampered_nonce[i] ^= 0x01;
            assert_eq!(
                open(&key, &tampered_nonce, aad, &ciphertext),
                Err(CryptoError::Open),
                "byte {i} of nonce should fail to authenticate"
            );
        }
    }

    #[test]
    fn tamper_aad_byte_fails_to_open() {
        let key: [u8; KEY_LEN] = [3u8; KEY_LEN];
        let nonce = random_nonce();
        let aad = b"header-fields-json".to_vec();
        let ciphertext = seal(&key, &nonce, &aad, b"secret payload").unwrap();

        for i in 0..aad.len() {
            let mut tampered_aad = aad.clone();
            tampered_aad[i] ^= 0x01;
            assert_eq!(
                open(&key, &nonce, &tampered_aad, &ciphertext),
                Err(CryptoError::Open),
                "byte {i} of aad should fail to authenticate"
            );
        }
    }

    #[test]
    fn tamper_key_fails_to_open() {
        let key: [u8; KEY_LEN] = [5u8; KEY_LEN];
        let nonce = random_nonce();
        let aad = b"header";
        let ciphertext = seal(&key, &nonce, aad, b"secret payload").unwrap();

        for i in 0..key.len() {
            let mut tampered_key = key;
            tampered_key[i] ^= 0x01;
            assert_eq!(
                open(&tampered_key, &nonce, aad, &ciphertext),
                Err(CryptoError::Open),
                "byte {i} of key should fail to authenticate"
            );
        }
    }

    // ---- Vault key / wiping --------------------------------------------

    #[test]
    fn vault_key_generate_is_random_and_right_length() {
        let a = VaultKey::generate();
        let b = VaultKey::generate();
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_eq!(a.as_bytes().len(), KEY_LEN);
    }

    #[test]
    fn vault_key_debug_never_shows_bytes() {
        let key = VaultKey::from_bytes([0x42; KEY_LEN]);
        let debug_output = format!("{key:?}");
        assert!(!debug_output.contains("42"));
        assert_eq!(debug_output, "VaultKey(..)");
    }

    #[test]
    fn derived_key_debug_never_shows_bytes() {
        let derived = derive_key("hunter2", &[0u8; SALT_LEN], Argon2Params::STANDARD).unwrap();
        let debug_output = format!("{derived:?}");
        assert_eq!(debug_output, "DerivedKey(..)");
    }

    // ---- Passphrase wrap/unwrap round trip and failure modes -----------

    #[test]
    fn wrap_and_unwrap_passphrase_round_trips() {
        let vault_key = VaultKey::generate();
        let slot = wrap_key_with_passphrase_params(
            &vault_key,
            "a reasonably long passphrase",
            // Fast parameters for test speed — production path is
            // `wrap_key_with_passphrase`, exercised separately below.
            Argon2Params { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 },
        )
        .unwrap();

        let unwrapped = unwrap_key_from_passphrase(&slot, "a reasonably long passphrase").unwrap();
        assert_eq!(vault_key.as_bytes(), unwrapped.as_bytes());
    }

    #[test]
    fn wrap_and_unwrap_passphrase_round_trips_with_standard_params() {
        let vault_key = VaultKey::generate();
        let slot = wrap_key_with_passphrase(&vault_key, "correct horse battery staple").unwrap();
        assert_eq!(slot.params, Argon2Params::STANDARD);

        let unwrapped =
            unwrap_key_from_passphrase(&slot, "correct horse battery staple").unwrap();
        assert_eq!(vault_key.as_bytes(), unwrapped.as_bytes());
    }

    #[test]
    fn unwrap_with_wrong_passphrase_fails() {
        let vault_key = VaultKey::generate();
        let slot = wrap_key_with_passphrase_params(
            &vault_key,
            "right passphrase",
            Argon2Params { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 },
        )
        .unwrap();

        let result = unwrap_key_from_passphrase(&slot, "wrong passphrase");
        assert_eq!(result.err(), Some(CryptoError::Open));
    }

    #[test]
    fn unwrap_with_tampered_wrapped_key_fails() {
        let vault_key = VaultKey::generate();
        let mut slot = wrap_key_with_passphrase_params(
            &vault_key,
            "a passphrase",
            Argon2Params { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 },
        )
        .unwrap();

        let last = slot.wrapped_key.len() - 1;
        slot.wrapped_key[last] ^= 0x01;

        let result = unwrap_key_from_passphrase(&slot, "a passphrase");
        assert_eq!(result.err(), Some(CryptoError::Open));
    }

    #[test]
    fn unwrap_with_tampered_salt_fails() {
        let vault_key = VaultKey::generate();
        let mut slot = wrap_key_with_passphrase_params(
            &vault_key,
            "a passphrase",
            Argon2Params { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 },
        )
        .unwrap();

        slot.salt[0] ^= 0x01;

        let result = unwrap_key_from_passphrase(&slot, "a passphrase");
        assert_eq!(result.err(), Some(CryptoError::Open));
    }

    #[test]
    fn unwrap_rejects_too_short_wrapped_key() {
        let slot = PassphraseSlot {
            params: Argon2Params::STANDARD,
            salt: [0u8; SALT_LEN],
            wrapped_key: vec![0u8; 4],
        };
        assert_eq!(
            unwrap_key_from_passphrase(&slot, "anything"),
            Err(CryptoError::InvalidWrappedKeyLength)
        );
    }

    // ---- Passphrases are normalized to NFC before they are hashed --------
    // (FORMAT.md §4a and §10, 2026-12-11)

    /// "Crème brûlée à Ångström 12", with every accented letter as one code
    /// point (NFC: 26 characters, 32 bytes of UTF-8)…
    const VISIBLE_PASSPHRASE_NFC: &str = "Cr\u{e8}me br\u{fb}l\u{e9}e \u{e0} \u{c5}ngstr\u{f6}m 12";
    /// …and with every one of them as a base letter followed by a combining
    /// mark (NFD: 32 characters, 38 bytes). On screen the two are the same.
    const VISIBLE_PASSPHRASE_NFD: &str =
        "Cre\u{300}me bru\u{302}le\u{301}e a\u{300} A\u{30a}ngstro\u{308}m 12";

    #[test]
    fn normalization_known_answers() {
        // Each expected value is the UTF-8 of the NFC form as computed by an
        // independent implementation — CPython 3.9's `unicodedata.normalize
        // ("NFC", …)` (its own tables, Unicode 13.0), not ICU4X:
        //
        //   python3 -c 'import unicodedata as u; print(u.normalize("NFC", "e\u0301").encode().hex())'
        //
        // These are fixed by Unicode's normalization stability policy; a
        // change in any of them means the normalizer changed under the
        // format, and every passphrase containing such a character would
        // stop opening its backups.
        let cases: &[(&str, &str, &str)] = &[
            ("e + combining acute composes", "e\u{301}", "c3a9"),
            ("A + combining ring composes", "A\u{30a}", "c385"),
            ("the angstrom sign is the same letter", "\u{212b}", "c385"),
            ("the ohm sign is capital omega", "\u{2126}", "cea9"),
            ("hangul jamo compose to a syllable", "\u{1100}\u{1161}\u{11a8}", "eab081"),
            ("two marks compose onto their base", "a\u{323}\u{302}", "e1baad"),
            ("marks are put in canonical order even with nothing to compose", "q\u{307}\u{323}", "71cca3cc87"),
            ("UAX #15's own example", "\u{1e9b}\u{323}", "e1ba9bcca3"),
            ("a composition exclusion stays decomposed", "\u{958}", "e0a495e0a4bc"),
            ("text already in NFC is unchanged", "caf\u{e9}", "636166c3a9"),
            // NFC, not NFKC: compatibility characters are left alone.
            ("a ligature is not split", "\u{fb01}", "efac81"),
            ("a circled digit is not a digit", "\u{2460}", "e291a0"),
        ];
        for (what, input, expected_hex) in cases {
            let normalized = normalize_passphrase(input);
            assert_eq!(hex::encode(normalized.expose().as_bytes()), *expected_hex, "{what}");
        }
        // Nothing else is touched: case, surrounding spaces, ASCII.
        assert_eq!(normalize_passphrase(" Tr0ub4dor &3 "), " Tr0ub4dor &3 ");

        assert_eq!(normalize_passphrase(VISIBLE_PASSPHRASE_NFD), VISIBLE_PASSPHRASE_NFC);
        assert_eq!(normalize_passphrase(VISIBLE_PASSPHRASE_NFC), VISIBLE_PASSPHRASE_NFC);
        assert_eq!(
            hex::encode(normalize_passphrase(VISIBLE_PASSPHRASE_NFD).expose().as_bytes()),
            "4372c3a86d65206272c3bb6cc3a96520c3a020c3856e67737472c3b66d203132"
        );
        assert_eq!(VISIBLE_PASSPHRASE_NFC.chars().count(), 26);
        assert_eq!(VISIBLE_PASSPHRASE_NFD.chars().count(), 32);
    }

    #[test]
    fn the_normalized_passphrase_is_built_in_one_buffer_that_is_never_outgrown() {
        // A buffer that is outgrown is replaced by a larger one, and the
        // one it replaces — with the first part of the passphrase in it —
        // is freed as it is. Whether that happened shows in the buffer
        // itself: a replaced buffer is at another address and has another
        // capacity. (An earlier version of this test asserted only that the
        // capacity was *at least* three times the input, which a buffer
        // that had been replaced satisfies just as well.)
        for (what, passphrase, normalized_len) in [
            ("nothing", String::new(), 0),
            ("ASCII, which NFC leaves alone", "correct horse battery staple".to_string(), 28),
            // U+0958: three bytes, six in NFC.
            ("a character NFC doubles", "\u{958}".repeat(200), 1_200),
            // U+1D160: four bytes, twelve in NFC — the most NFC lengthens
            // anything, and exactly what is reserved for.
            ("a character NFC triples", "\u{1d160}".repeat(500), 6_000),
            ("a mixture", format!("caf\u{65}\u{301} \u{1d160}\u{958} {}", "x".repeat(300)), 5 + 1 + 12 + 6 + 1 + 300),
        ] {
            let room = room_for_normalized(&passphrase);
            let mut buffer = String::with_capacity(room);
            let (address, capacity) = (buffer.as_ptr(), buffer.capacity());

            normalize_into(&passphrase, &mut buffer);

            assert_eq!(buffer.len(), normalized_len, "{what}");
            assert_eq!(buffer.as_ptr(), address, "{what}: the buffer was replaced");
            assert_eq!(buffer.capacity(), capacity, "{what}: the buffer was replaced");
            assert!(buffer.len() <= room, "{what}");

            // And the public function reserves exactly that, once.
            let normalized = normalize_passphrase(&passphrase);
            assert_eq!(normalized.expose(), &buffer, "{what}");
            assert_eq!(normalized.expose().capacity(), room, "{what}");
        }

        // The reservation is what the worst case needs, and no smaller
        // reservation would do: tripled text fills three quarters of it
        // (plus the little that is added), and overflows the input's own
        // length three times over.
        let tripled = "\u{1d160}".repeat(500);
        assert_eq!(room_for_normalized(&tripled), 6_004);
        let mut too_small = String::with_capacity(tripled.len());
        let address = too_small.as_ptr();
        normalize_into(&tripled, &mut too_small);
        assert!(too_small.as_ptr() != address || too_small.capacity() > tripled.len(), "this is what being outgrown looks like");
    }

    #[test]
    fn the_same_passphrase_typed_composed_or_decomposed_derives_the_same_key_known_answer() {
        // The expected key is Argon2id over the *NFC* bytes, by the
        // reference `argon2` CLI (see the note above `argon2id_known_answer`
        // for the tool), fed those bytes from Python:
        //
        //   python3 -c 'import sys,unicodedata as u; sys.stdout.buffer.write(
        //       u.normalize("NFC","Crème brûlée à Ångström 12").encode())' \
        //     | argon2 "0123456789abcdef" -id -t 3 -k 65536 -p 4 -l 32 -r
        //   => cdc494ba8b73135d0edb85ecf2db5d2c2cfc1d5d14a64b3eb0a6bad8bc7ef1a7
        //
        // The same command over the NFD bytes gives cb09c30a…fe30 — what
        // this crate derived for the decomposed spelling before 2026-12-11,
        // and must never derive again.
        let salt: [u8; SALT_LEN] = *b"0123456789abcdef";
        let expected = hex::decode("cdc494ba8b73135d0edb85ecf2db5d2c2cfc1d5d14a64b3eb0a6bad8bc7ef1a7").unwrap();
        let as_typed_nfd =
            hex::decode("cb09c30a81918e9359b45f07fbc1724d105285f5af642bc25e700acc7618fe30").unwrap();

        let from_nfc = derive_key(VISIBLE_PASSPHRASE_NFC, &salt, Argon2Params::STANDARD).unwrap();
        let from_nfd = derive_key(VISIBLE_PASSPHRASE_NFD, &salt, Argon2Params::STANDARD).unwrap();

        assert_eq!(from_nfc.as_bytes().as_slice(), expected.as_slice());
        assert_eq!(from_nfd.as_bytes().as_slice(), expected.as_slice());
        assert_ne!(from_nfd.as_bytes().as_slice(), as_typed_nfd.as_slice());
    }

    #[test]
    fn a_key_wrapped_under_either_spelling_unwraps_under_the_other() {
        let fast = Argon2Params { m_kib: 8, t_cost: 1, p_cost: 1 };
        let vault_key = VaultKey::generate();

        for (wrapped_with, opened_with) in [
            (VISIBLE_PASSPHRASE_NFD, VISIBLE_PASSPHRASE_NFC),
            (VISIBLE_PASSPHRASE_NFC, VISIBLE_PASSPHRASE_NFD),
        ] {
            let slot = wrap_key_with_passphrase_params(&vault_key, wrapped_with, fast).unwrap();
            let unwrapped = unwrap_key_from_passphrase(&slot, opened_with).unwrap();
            assert_eq!(vault_key.as_bytes(), unwrapped.as_bytes());
        }

        // What NFC does not fold together is still a different passphrase:
        // another letter, another case, a compatibility look-alike.
        let slot = wrap_key_with_passphrase_params(&vault_key, "\u{fb01}ve words in a row", fast).unwrap();
        for different in ["five words in a row", "\u{fb01}ve Words in a row", "\u{fb01}ve words in a row "] {
            assert_eq!(unwrap_key_from_passphrase(&slot, different).err(), Some(CryptoError::Open), "{different:?}");
        }
    }

    // ---- The ceiling on Argon2id parameters read from a file -------------
    // (FORMAT.md §10, 2026-12-11: at most 256 MiB, 10 passes, 16 lanes)

    fn params(m_kib: u32, t_cost: u32, p_cost: u32) -> Argon2Params {
        Argon2Params { m_kib, t_cost, p_cost }
    }

    fn refused() -> CryptoError {
        CryptoError::Kdf(KDF_PARAMS_REFUSED.to_string())
    }

    #[test]
    fn the_limits_are_the_ones_that_were_decided() {
        assert_eq!(ARGON2ID_MAX_M_KIB, 262_144, "256 MiB");
        assert_eq!(ARGON2ID_MAX_T_COST, 10);
        assert_eq!(ARGON2ID_MAX_P_COST, 16);
    }

    #[test]
    fn parameters_argon2id_is_not_defined_for_are_refused_like_any_others_and_nothing_else_is() {
        // Less than 8 KiB of memory for each lane (RFC 9106 §3.1). These
        // used to pass `check_limits` and then be refused by the
        // implementation, in its own words; `FORMAT.md` said only "above
        // the ceiling, or zero".
        for (m_kib, p_cost) in [(1, 1), (7, 1), (15, 2), (64, 16), (127, 16)] {
            assert_eq!(params(m_kib, 1, p_cost).check_limits(), Err(refused()), "{m_kib} KiB, {p_cost} lanes");
            assert_eq!(
                derive_key("a passphrase", &[1u8; SALT_LEN], params(m_kib, 1, p_cost)).unwrap_err(),
                refused(),
                "{m_kib} KiB, {p_cost} lanes"
            );
        }

        // What `check_limits` accepts, the derivation accepts: there is no
        // third answer. Every boundary of the rule, at the cheapest cost.
        for (m_kib, t_cost, p_cost) in [(8, 1, 1), (9, 1, 1), (16, 1, 2), (128, 1, 16), (129, 2, 16), (8, 10, 1)] {
            let accepted = params(m_kib, t_cost, p_cost);
            assert_eq!(accepted.check_limits(), Ok(()), "{m_kib} KiB, {t_cost} passes, {p_cost} lanes");
            assert!(
                derive_key("a passphrase", &[1u8; SALT_LEN], accepted).is_ok(),
                "{m_kib} KiB, {t_cost} passes, {p_cost} lanes"
            );
        }
    }

    #[test]
    fn check_limits_accepts_everything_up_to_the_ceiling_and_nothing_past_it() {
        // What this version writes, and the ceiling itself, on every axis
        // at once.
        assert_eq!(Argon2Params::STANDARD.check_limits(), Ok(()));
        assert_eq!(params(262_144, 10, 16).check_limits(), Ok(()));
        // There is no floor of this app's own. The weakest parameters
        // Argon2id is defined for — 8 KiB a lane, one pass — are read.
        assert_eq!(params(8, 1, 1).check_limits(), Ok(()));
        assert_eq!(params(128, 1, 16).check_limits(), Ok(()));

        // One past the ceiling on each axis, the others at the standard
        // values.
        assert_eq!(params(262_145, 3, 4).check_limits(), Err(refused()));
        assert_eq!(params(65_536, 11, 4).check_limits(), Err(refused()));
        assert_eq!(params(65_536, 3, 17).check_limits(), Err(refused()));

        // Zero on each axis.
        assert_eq!(params(0, 3, 4).check_limits(), Err(refused()));
        assert_eq!(params(65_536, 0, 4).check_limits(), Err(refused()));
        assert_eq!(params(65_536, 3, 0).check_limits(), Err(refused()));

        // The values the review reproduced with, and the largest a slot can
        // name at all.
        assert_eq!(params(1_048_576, 3, 4).check_limits(), Err(refused()));
        assert_eq!(params(2_097_152, 3, 4).check_limits(), Err(refused()));
        assert_eq!(params(65_536, 300, 4).check_limits(), Err(refused()));
        assert_eq!(params(u32::MAX, u32::MAX, u32::MAX).check_limits(), Err(refused()));
    }

    #[test]
    fn the_refusal_text_is_fixed_and_names_no_value_from_the_file() {
        let text = params(1_048_576, 300, 77).check_limits().unwrap_err().to_string();
        assert_eq!(text, format!("key derivation failed: {KDF_PARAMS_REFUSED}"));
        for from_the_file in ["1048576", "300", "77"] {
            assert!(!text.contains(from_the_file), "{text}");
        }
    }

    #[test]
    fn derive_key_derives_at_each_ceiling_and_refuses_one_past_it() {
        let salt = [7u8; SALT_LEN];

        // Exactly at the ceiling on one axis at a time (the other two as
        // small as Argon2 allows, to keep the test quick): a key comes back.
        // Memory must be at least 8 KiB per lane, hence 128 KiB for 16.
        for at_the_limit in [params(262_144, 1, 1), params(8, 10, 1), params(128, 1, 16)] {
            assert!(
                derive_key("correct horse battery staple", &salt, at_the_limit).is_ok(),
                "{at_the_limit:?} is within the limits and must derive"
            );
        }

        // One past it: refused, with the fixed message.
        for past_the_limit in [params(262_145, 1, 1), params(8, 11, 1), params(136, 1, 17)] {
            assert_eq!(
                derive_key("correct horse battery staple", &salt, past_the_limit).err(),
                Some(refused()),
                "{past_the_limit:?} is past the limits"
            );
        }

        // And zeros, which used to surface as whatever text `argon2` chose.
        for zero in [params(0, 1, 1), params(8, 0, 1), params(8, 1, 0)] {
            assert_eq!(derive_key("x", &salt, zero).err(), Some(refused()), "{zero:?}");
        }
    }

    #[test]
    fn unwrap_refuses_a_slot_with_oversized_parameters_without_deriving_anything() {
        use std::time::{Duration, Instant};

        // The file the review reproduced with: a well-formed slot, garbage
        // salt and wrapped key (no secret is needed to build it), asking
        // for a gigabyte. Before the ceiling this allocated the gigabyte
        // and ran Argon2id over it before failing as a wrong passphrase.
        let slot = PassphraseSlot {
            params: params(1_048_576, 3, 4),
            salt: [0u8; SALT_LEN],
            wrapped_key: vec![0u8; NONCE_LEN + KEY_LEN + TAG_LEN],
        };

        let started = Instant::now();
        let result = unwrap_key_from_passphrase(&slot, "whatever the user types");
        let took = started.elapsed();

        // The code path: `Kdf` with the fixed text can only come from the
        // parameter check. Had the key been derived, the garbage wrapped
        // key would have failed to authenticate — `CryptoError::Open`.
        assert_eq!(result, Err(refused()));
        // And the time: a refusal is a comparison of three integers; three
        // passes over a gigabyte take seconds even in an optimized build.
        assert!(took < Duration::from_secs(1), "refusing took {took:?} — was the key derived?");

        // Refused parameters are the answer whatever else is wrong with the
        // slot — here a wrapped key that is also too short.
        let also_too_short = PassphraseSlot { wrapped_key: vec![0u8; 4], ..slot.clone() };
        assert_eq!(unwrap_key_from_passphrase(&also_too_short, "whatever the user types"), Err(refused()));

        // The same slot at the ceiling is derived (and then fails as a
        // wrong passphrase, since the wrapped key is garbage).
        let at_the_limit = PassphraseSlot { params: params(262_144, 1, 1), ..slot };
        assert_eq!(unwrap_key_from_passphrase(&at_the_limit, "whatever the user types"), Err(CryptoError::Open));
    }

    #[test]
    fn a_key_wrapped_at_the_ceiling_unwraps_and_one_wrapped_past_it_cannot_be_made() {
        // The reader limit is a ceiling, not "only the standard values": a
        // later version may write stronger parameters, and this one must
        // still open the result.
        let vault_key = VaultKey::generate();
        let slot = wrap_key_with_passphrase_params(&vault_key, "a passphrase", params(128, 10, 16)).unwrap();
        let unwrapped = unwrap_key_from_passphrase(&slot, "a passphrase").unwrap();
        assert_eq!(vault_key.as_bytes(), unwrapped.as_bytes());

        assert_eq!(
            wrap_key_with_passphrase_params(&vault_key, "a passphrase", params(128, 11, 16)).err(),
            Some(refused())
        );
    }
}
