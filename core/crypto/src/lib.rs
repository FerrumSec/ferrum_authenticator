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
//! [`VaultKey`] and [`DerivedKey`] zeroize their backing bytes on drop
//! (`zeroize`'s `ZeroizeOnDrop`, not hand-rolled clearing). Neither type
//! implements `Debug` or `Display` with its bytes visible, so it cannot be
//! logged by accident (invariant I2) — the only way to see the bytes is
//! [`VaultKey::as_bytes`]/[`DerivedKey::as_bytes`], called explicitly by a
//! caller that already knows it's handling a secret.

use std::borrow::Cow;

use aead::Payload;
use argon2::{Algorithm as Argon2Algorithm, Argon2, Params as Argon2RawParams, Version as Argon2Version};
use chacha20poly1305::{aead, Key as AeadKey, KeyInit, XChaCha20Poly1305, XNonce};
use icu_normalizer::ComposingNormalizerBorrowed;
use rand_core::{OsRng, TryRngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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
pub const KDF_PARAMS_REFUSED: &str =
    "the Argon2id parameters are outside the limits this app accepts (at most 256 MiB, 10 passes, 16 lanes; none zero)";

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
    /// There is deliberately no *floor* beyond "not zero": parameters weaker
    /// than the standard ones are a weakness of whoever wrote the file, not
    /// a way to exhaust the device reading it.
    pub fn check_limits(&self) -> Result<(), CryptoError> {
        let within = (1..=ARGON2ID_MAX_M_KIB).contains(&self.m_kib)
            && (1..=ARGON2ID_MAX_T_COST).contains(&self.t_cost)
            && (1..=ARGON2ID_MAX_P_COST).contains(&self.p_cost);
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

/// The random 256-bit vault key that encrypts the vault payload. Never
/// derived from anything predictable — see [`VaultKey::generate`]. Wiped on
/// drop; never `Debug`/`Display` so it can't be logged by accident (I2).
#[derive(Clone, ZeroizeOnDrop)]
pub struct VaultKey([u8; KEY_LEN]);

impl VaultKey {
    /// Generates a fresh, random vault key from the OS CSPRNG. This is the
    /// only way a new on-device vault's key should ever be created.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        fill_os_random(&mut bytes);
        Self(bytes)
    }

    /// Wraps existing key bytes (e.g. recovered from a platform key store,
    /// or unwrapped from a passphrase slot). Does not validate the bytes
    /// are "good" randomness — the caller is responsible for that.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey(..)")
    }
}

impl PartialEq for VaultKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for VaultKey {}

/// A key derived from a passphrase (via [`derive_key`]). Wiped on drop;
/// never `Debug`/`Display` so it can't be logged by accident (I2).
pub struct DerivedKey(Zeroizing<[u8; KEY_LEN]>);

impl DerivedKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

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
/// Returns the input itself when it is already NFC — every ASCII passphrase
/// is — and an owned copy otherwise. That copy is the passphrase: a caller
/// that keeps it must treat it as one.
pub fn normalize_passphrase(passphrase: &str) -> Cow<'_, str> {
    const NFC: ComposingNormalizerBorrowed<'static> = ComposingNormalizerBorrowed::new_nfc();
    NFC.normalize(passphrase)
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
pub fn derive_key(
    passphrase: &str,
    salt: &[u8],
    params: Argon2Params,
) -> Result<DerivedKey, CryptoError> {
    params.check_limits()?;

    let argon2_params = Argon2RawParams::new(params.m_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Argon2Algorithm::Argon2id, Argon2Version::V0x13, argon2_params);

    // When normalizing changed anything, the normalized text is a second
    // copy of the passphrase that this function owns: wiped when it goes
    // out of scope.
    let normalized = match normalize_passphrase(passphrase) {
        Cow::Borrowed(_) => None,
        Cow::Owned(text) => Some(Zeroizing::new(text)),
    };
    let passphrase_bytes = match &normalized {
        Some(text) => text.as_bytes(),
        None => passphrase.as_bytes(),
    };

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase_bytes, salt, out.as_mut_slice())
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(DerivedKey(out))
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
    let cipher = XChaCha20Poly1305::new(&AeadKey::from(*key));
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
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use aead::Aead;
    let cipher = XChaCha20Poly1305::new(&AeadKey::from(*key));
    let nonce = XNonce::from(*nonce);
    cipher
        .decrypt(&nonce, Payload { msg: ciphertext, aad })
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
    let salt = random_salt();
    let derived = derive_key(passphrase, &salt, params)?;
    let nonce = random_nonce();
    let ciphertext = seal(derived.as_bytes(), &nonce, b"", vault_key.as_bytes())?;

    let mut wrapped_key = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    wrapped_key.extend_from_slice(&nonce);
    wrapped_key.extend_from_slice(&ciphertext);

    Ok(PassphraseSlot {
        params,
        salt,
        wrapped_key,
    })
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

    if slot.wrapped_key.len() < NONCE_LEN + KEY_LEN + TAG_LEN {
        return Err(CryptoError::InvalidWrappedKeyLength);
    }
    let (nonce_bytes, ciphertext) = slot.wrapped_key.split_at(NONCE_LEN);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);

    let derived = derive_key(passphrase, &slot.salt, slot.params)?;
    let plaintext = open(derived.as_bytes(), &nonce, b"", ciphertext)?;

    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::InvalidWrappedKeyLength);
    }
    let mut key_bytes = [0u8; KEY_LEN];
    key_bytes.copy_from_slice(&plaintext);
    // `plaintext` (a `Vec<u8>` from the AEAD crate) holds the recovered
    // vault key; wipe it now that it's copied into the fixed-size array
    // that `VaultKey` will own and wipe on its own drop.
    let mut plaintext = plaintext;
    plaintext.zeroize();

    Ok(VaultKey::from_bytes(key_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(decrypted, plaintext);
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
            assert_eq!(hex::encode(normalized.as_bytes()), *expected_hex, "{what}");
        }
        // Nothing else is touched: case, surrounding spaces, ASCII.
        assert_eq!(normalize_passphrase(" Tr0ub4dor &3 "), " Tr0ub4dor &3 ");

        assert_eq!(normalize_passphrase(VISIBLE_PASSPHRASE_NFD), VISIBLE_PASSPHRASE_NFC);
        assert_eq!(normalize_passphrase(VISIBLE_PASSPHRASE_NFC), VISIBLE_PASSPHRASE_NFC);
        assert_eq!(
            hex::encode(normalize_passphrase(VISIBLE_PASSPHRASE_NFD).as_bytes()),
            "4372c3a86d65206272c3bb6cc3a96520c3a020c3856e67737472c3b66d203132"
        );
        assert_eq!(VISIBLE_PASSPHRASE_NFC.chars().count(), 26);
        assert_eq!(VISIBLE_PASSPHRASE_NFD.chars().count(), 32);
    }

    #[test]
    fn normalizing_text_that_is_already_nfc_does_not_copy_it() {
        // An ASCII passphrase — and any other that is already NFC — is used
        // in place: no second copy of it is made to be wiped.
        assert!(matches!(normalize_passphrase("correct horse battery staple"), Cow::Borrowed(_)));
        assert!(matches!(normalize_passphrase(VISIBLE_PASSPHRASE_NFC), Cow::Borrowed(_)));
        assert!(matches!(normalize_passphrase(VISIBLE_PASSPHRASE_NFD), Cow::Owned(_)));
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
    fn check_limits_accepts_everything_up_to_the_ceiling_and_nothing_past_it() {
        // What this version writes, and the ceiling itself, on every axis
        // at once.
        assert_eq!(Argon2Params::STANDARD.check_limits(), Ok(()));
        assert_eq!(params(262_144, 10, 16).check_limits(), Ok(()));
        assert_eq!(params(1, 1, 1).check_limits(), Ok(()), "there is no floor other than zero");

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
