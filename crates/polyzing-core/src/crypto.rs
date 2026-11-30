//! Cryptographic helpers. Pure: no file or network I/O; key files are read and written by U25a.
//! Randomness comes from the operating system through ring's `SystemRandom`.
//!
//! - [`PasswordHash`]: argon2id (m = 19,456 KiB, t = 2, p = 1) in PHC string form (A §9).
//! - [`MasterKey`]: the instance's 32-byte root secret. HKDF-SHA256 derives from it the
//!   [`SecretCipher`] key and the [`ApiKeyPepper`] (A §13), either as ready types or as 32-byte
//!   subkeys that [`SecretCipher::from_bytes`] and [`ApiKeyPepper::from_bytes`] turn into the
//!   same types later.
//! - [`SecretCipher`]: ChaCha20-Poly1305 with a random nonce, sealing destination secrets into
//!   a versioned [`SealedSecret`] bound to its row by a [`SealContext`].
//! - [`ApiKey`]: `pzk_<key id>_<secret>` connector keys, stored as an [`ApiKeyMac`] (A §8.3).
//! - [`SessionToken`] and [`SetupToken`]: 256-bit random tokens; a session is stored only as its
//!   [`SessionTokenHash`] (A §9).
//! - [`standard_webhooks`]: Standard Webhooks v1 signatures (A §7.5).
//!
//! Stored formats, fixed once data exists: the HKDF labels, the sealed blob layout and its
//! associated data, the API key MAC and the session hash, each pinned by a test against an
//! independent implementation.
//!
//! No secret appears in any `Debug` output: every type that holds or is derived from a secret
//! prints `[REDACTED]`, there is no `Display` for secrets, and errors never carry the input
//! they refused. Secrets are read through methods named `expose_secret`, so every use is easy to
//! find. Secret bytes live in `secrecy` boxes or `zeroize` buffers and are wiped on drop; that
//! is best effort, since copies made by the compiler, the allocator or ring's key schedules are
//! out of reach.
//!
//! Comparisons an attacker could time run in constant time through ring's `hmac::verify`.

use std::fmt;

use argon2::password_hash::phc::PasswordHash as Phc;
use argon2::password_hash::{self, PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::{aead, digest, hkdf, hmac};
use secrecy::{ExposeSecret as _, ExposeSecretMut as _, SecretBox, SecretSlice, SecretString};
use zeroize::Zeroizing;

use crate::ids::{ApiKeyId, DestinationId, TenantId};

/// What `Debug` prints in place of a secret.
const REDACTED: &str = "[REDACTED]";

/// Whether a presented credential matched the stored one.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The credential matched.
    Match,
    /// The credential did not match.
    Mismatch,
}

impl Verdict {
    const fn of(matched: bool) -> Self {
        if matched { Self::Match } else { Self::Mismatch }
    }
}

/// A cryptographic operation that could not run. A wrong credential is never one of these: it
/// is a [`Verdict::Mismatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The operating system's random number generator failed.
    #[error("the system random number generator failed")]
    Random,
    /// argon2 could not run, typically because it could not allocate its memory.
    #[error("password hashing failed")]
    PasswordHashing,
    /// HKDF could not derive a subkey, or ring refused a subkey's bytes as a key.
    #[error("key derivation failed")]
    KeyDerivation,
    /// ChaCha20-Poly1305 refused the plaintext as too long.
    #[error("sealing failed")]
    Seal,
}

/// Why the text or bytes of a key, token or secret were refused. Carries nothing of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyFormatError {
    /// The text does not start with the format's prefix (`pzk_`, `whsec_`).
    #[error("wrong prefix")]
    WrongPrefix,
    /// The text or the bytes it encodes have the wrong length.
    #[error("wrong length")]
    WrongLength,
    /// A character outside the format's alphabet, a separator out of place, or base64 that is
    /// not in its one canonical form.
    #[error("bad encoding")]
    BadEncoding,
}

/// Why a stored password hash was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordHashError {
    /// Not a PHC string with parameters, salt and hash, or parameters argon2 refuses.
    #[error("malformed password hash")]
    Malformed,
    /// A PHC string for another algorithm or another argon2 version than argon2id v19.
    #[error("unsupported password hash algorithm")]
    Unsupported,
    /// Parameters above the verification budget: verifying would cost more memory or time than
    /// [`PasswordHash::MAX_MEMORY_KIB`], [`PasswordHash::MAX_ITERATIONS`] and
    /// [`PasswordHash::MAX_PARALLELISM`] allow.
    #[error("password hash parameters exceed the verification budget")]
    OverBudget,
}

/// Why a [`SealedSecret`] did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// Shorter than a version byte, a nonce and a tag.
    #[error("sealed secret is truncated")]
    Truncated,
    /// A version byte this build cannot open.
    #[error("unknown sealed secret version {0}")]
    UnknownVersion(u8),
    /// Authentication failed: another key sealed it, or it was changed since.
    #[error("sealed secret failed authentication")]
    Forged,
}

/// Bytes in a SHA-256 or HMAC-SHA256 output, a token and a key.
const KEY_LEN: usize = 32;

/// `N` fresh bytes from the operating system.
fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    SystemRandom::new()
        .fill(bytes.as_mut_slice())
        .map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}

/// A secret array on the heap, written there directly rather than through a stack temporary.
fn boxed_secret(bytes: &[u8; KEY_LEN]) -> SecretBox<[u8; KEY_LEN]> {
    SecretBox::init_with_mut(|slot: &mut [u8; KEY_LEN]| *slot = *bytes)
}

/// The first 32 bytes of a digest or tag; SHA-256 and HMAC-SHA256 output exactly that.
fn first_32(output: &[u8]) -> [u8; KEY_LEN] {
    let mut bytes = [0u8; KEY_LEN];
    for (byte, out) in bytes.iter_mut().zip(output) {
        *byte = *out;
    }
    bytes
}

/// Compares two byte strings in constant time. ring's `hmac::verify` is ring's only public
/// constant-time comparison (`ring::constant_time` is deprecated, with no side-channel promise),
/// so one side is HMAC'd under a fixed key and `hmac::verify` recomputes and compares the other.
/// The time taken depends on the lengths, never on the contents.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"polyzing constant-time comparison");
    hmac::verify(&key, a, hmac::sign(&key, b).as_ref()).is_ok()
}

/// Characters of unpadded base64 for `len` bytes.
const fn unpadded_base64_len(len: usize) -> usize {
    (len * 4).div_ceil(3)
}

/// Characters of padded base64 for `len` bytes.
const fn padded_base64_len(len: usize) -> usize {
    len.div_ceil(3) * 4
}

/// Decodes exactly `N` bytes from unpadded, canonical base64url.
fn decode_base64url<const N: usize>(text: &str) -> Result<Zeroizing<[u8; N]>, KeyFormatError> {
    if text.len() != unpadded_base64_len(N) {
        return Err(KeyFormatError::WrongLength);
    }
    let mut bytes = Zeroizing::new([0u8; N]);
    match URL_SAFE_NO_PAD.decode_slice(text, bytes.as_mut_slice()) {
        Ok(written) if written == N => Ok(bytes),
        _ => Err(KeyFormatError::BadEncoding),
    }
}

/// Unpadded base64url of `bytes`, written into a string of exactly that capacity so no
/// reallocation leaves a copy behind.
fn encode_base64url(prefix: &str, bytes: &[u8]) -> SecretString {
    let mut text = String::with_capacity(prefix.len() + unpadded_base64_len(bytes.len()));
    text.push_str(prefix);
    URL_SAFE_NO_PAD.encode_string(bytes, &mut text);
    SecretString::from(text)
}

// --- Password hashes -----------------------------------------------------------------------------

/// An argon2id password hash in PHC string form (A §9). Stored by the users store; never
/// logged.
///
/// New hashes use [`MEMORY_KIB`](Self::MEMORY_KIB), [`ITERATIONS`](Self::ITERATIONS) and
/// [`PARALLELISM`](Self::PARALLELISM) with a 16-byte random salt and a 32-byte output.
/// Verification takes the parameters from the stored string, so raising them later leaves
/// existing hashes valid.
///
/// [`hash`](Self::hash) and [`verify`](Self::verify) each fill 19 MiB and take tens of
/// milliseconds, so async callers run them on a blocking thread.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash {
    phc: String,
}

impl PasswordHash {
    /// argon2 memory cost in KiB (OWASP's argon2id minimum, A §9).
    pub const MEMORY_KIB: u32 = 19_456;
    /// argon2 time cost: passes over the memory.
    pub const ITERATIONS: u32 = 2;
    /// argon2 lanes.
    pub const PARALLELISM: u32 = 1;
    /// The most memory, in KiB, a stored hash may ask verification to fill.
    pub const MAX_MEMORY_KIB: u32 = 65_536;
    /// The most passes a stored hash may ask verification to make.
    pub const MAX_ITERATIONS: u32 = 4;
    /// The most lanes a stored hash may ask verification to use.
    pub const MAX_PARALLELISM: u32 = 4;
    /// Salt bytes; the PHC string format's recommendation.
    const SALT_LEN: usize = 16;

    /// Hashes a password under a fresh random salt.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] when the system random number generator fails, and
    /// [`CryptoError::PasswordHashing`] when argon2 cannot run.
    pub fn hash(password: &SecretString) -> Result<Self, CryptoError> {
        let salt = random_bytes::<{ Self::SALT_LEN }>()?;
        let params = Params::new(Self::MEMORY_KIB, Self::ITERATIONS, Self::PARALLELISM, None)
            .map_err(|_| CryptoError::PasswordHashing)?;
        let phc = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_with_salt(password.expose_secret().as_bytes(), salt.as_slice())
            .map_err(|_| CryptoError::PasswordHashing)?;
        Ok(Self {
            phc: phc.to_string(),
        })
    }

    /// Checks a password against this hash. argon2 compares the outputs in constant time.
    ///
    /// # Errors
    ///
    /// [`CryptoError::PasswordHashing`] when argon2 cannot run. A wrong password is
    /// `Ok(Verdict::Mismatch)`.
    pub fn verify(&self, password: &SecretString) -> Result<Verdict, CryptoError> {
        let phc = Phc::new(&self.phc).map_err(|_| CryptoError::PasswordHashing)?;
        match Argon2::default().verify_password(password.expose_secret().as_bytes(), &phc) {
            Ok(()) => Ok(Verdict::Match),
            Err(password_hash::Error::PasswordInvalid) => Ok(Verdict::Mismatch),
            Err(_) => Err(CryptoError::PasswordHashing),
        }
    }

    /// Parses a stored PHC string: argon2id version 19, the parameters `m`, `t` and `p` each
    /// exactly once and nothing else, a salt and a hash. The parameters may differ from the ones
    /// new hashes use, but never exceed the verification budget, so a tampered or foreign row
    /// cannot make a login fill gigabytes or run for minutes.
    ///
    /// # Errors
    ///
    /// [`PasswordHashError::Unsupported`] for another algorithm or version,
    /// [`PasswordHashError::OverBudget`] for parameters above [`MAX_MEMORY_KIB`](Self::MAX_MEMORY_KIB),
    /// [`MAX_ITERATIONS`](Self::MAX_ITERATIONS) or [`MAX_PARALLELISM`](Self::MAX_PARALLELISM),
    /// otherwise [`PasswordHashError::Malformed`].
    pub fn parse(phc: &str) -> Result<Self, PasswordHashError> {
        let parsed = Phc::new(phc).map_err(|_| PasswordHashError::Malformed)?;
        if parsed.salt.is_none() || parsed.hash.is_none() {
            return Err(PasswordHashError::Malformed);
        }
        if parsed.algorithm != Algorithm::Argon2id.ident()
            || parsed.version != Some(u32::from(Version::V0x13))
        {
            return Err(PasswordHashError::Unsupported);
        }
        let (memory_kib, iterations, parallelism) = Self::costs(&parsed)?;
        if memory_kib > Self::MAX_MEMORY_KIB
            || iterations > Self::MAX_ITERATIONS
            || parallelism > Self::MAX_PARALLELISM
        {
            return Err(PasswordHashError::OverBudget);
        }
        Params::try_from(&parsed).map_err(|_| PasswordHashError::Malformed)?;
        Ok(Self {
            phc: phc.to_owned(),
        })
    }

    /// The PHC string, for storage.
    #[must_use]
    pub fn as_phc(&self) -> &str {
        &self.phc
    }

    /// `m`, `t` and `p`, each required exactly once. argon2 would default an omitted one and
    /// let a repeated one override the first, and would accept `keyid` and `data`, which
    /// PolyZing never writes.
    fn costs(parsed: &Phc) -> Result<(u32, u32, u32), PasswordHashError> {
        let (mut memory_kib, mut iterations, mut parallelism) = (None, None, None);
        for (name, value) in parsed.params.iter() {
            let slot = match name.as_str() {
                "m" => &mut memory_kib,
                "t" => &mut iterations,
                "p" => &mut parallelism,
                _ => return Err(PasswordHashError::Malformed),
            };
            let cost = value.decimal().map_err(|_| PasswordHashError::Malformed)?;
            if slot.replace(cost).is_some() {
                return Err(PasswordHashError::Malformed);
            }
        }
        match (memory_kib, iterations, parallelism) {
            (Some(m), Some(t), Some(p)) => Ok((m, t, p)),
            _ => Err(PasswordHashError::Malformed),
        }
    }
}

// New hashes must fit the budget `parse` enforces, or none would verify after a restart.
const _: () = assert!(
    PasswordHash::MEMORY_KIB <= PasswordHash::MAX_MEMORY_KIB
        && PasswordHash::ITERATIONS <= PasswordHash::MAX_ITERATIONS
        && PasswordHash::PARALLELISM <= PasswordHash::MAX_PARALLELISM
);

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PasswordHash({REDACTED})")
    }
}

// --- Master key, sealing and the API key pepper ---------------------------------------------------

/// HKDF-SHA256 label of the [`SecretCipher`] key. Part of the stored format.
const SECRET_CIPHER_LABEL: &[u8] = b"polyzing/v1/secret-cipher";
/// HKDF-SHA256 label of the [`ApiKeyPepper`]. Part of the stored format.
const API_KEY_PEPPER_LABEL: &[u8] = b"polyzing/v1/api-key-pepper";

/// The instance's root secret, `data_dir/keys/master.key` (A §13). It never encrypts anything
/// itself: HKDF-SHA256 (no salt, one label per purpose) derives the [`SecretCipher`] key and
/// the [`ApiKeyPepper`]. Losing it makes every sealed destination secret and every API key
/// unusable, so it is backed up apart from the database (A §10.5).
pub struct MasterKey(SecretBox<[u8; KEY_LEN]>);

impl MasterKey {
    /// Bytes in a master key.
    pub const LEN: usize = KEY_LEN;

    /// A fresh random master key, for first boot.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] when the system random number generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(boxed_secret(&*random_bytes::<KEY_LEN>()?)))
    }

    /// The master key in `bytes`, as read from the key file.
    ///
    /// # Errors
    ///
    /// [`KeyFormatError::WrongLength`] unless `bytes` holds exactly [`LEN`](Self::LEN) bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyFormatError> {
        let array: &[u8; KEY_LEN] = bytes.try_into().map_err(|_| KeyFormatError::WrongLength)?;
        Ok(Self(boxed_secret(array)))
    }

    /// The key bytes, to write the key file.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; KEY_LEN] {
        self.0.expose_secret()
    }

    /// The cipher for destination secrets: [`SecretCipher::from_bytes`] of
    /// [`secret_cipher_subkey`](Self::secret_cipher_subkey).
    ///
    /// # Errors
    ///
    /// [`CryptoError::KeyDerivation`] when HKDF fails, which it cannot for this key length.
    pub fn secret_cipher(&self) -> Result<SecretCipher, CryptoError> {
        SecretCipher::from_bytes(&self.secret_cipher_subkey()?)
    }

    /// The pepper API key secrets are MAC'd with: [`ApiKeyPepper::from_bytes`] of
    /// [`api_key_pepper_subkey`](Self::api_key_pepper_subkey).
    ///
    /// # Errors
    ///
    /// [`CryptoError::KeyDerivation`] when HKDF fails, which it cannot for this key length.
    pub fn api_key_pepper(&self) -> Result<ApiKeyPepper, CryptoError> {
        Ok(ApiKeyPepper::from_bytes(&self.api_key_pepper_subkey()?))
    }

    /// The 32 bytes of the [`SecretCipher`] key: HKDF-SHA256 of this key, no salt, label
    /// `polyzing/v1/secret-cipher`. For a process that holds subkeys rather than the master key;
    /// [`SecretCipher::from_bytes`] turns them into the cipher [`secret_cipher`](Self::secret_cipher)
    /// returns.
    ///
    /// # Errors
    ///
    /// [`CryptoError::KeyDerivation`] when HKDF fails, which it cannot for this key length.
    pub fn secret_cipher_subkey(&self) -> Result<SecretBox<[u8; KEY_LEN]>, CryptoError> {
        self.subkey(SECRET_CIPHER_LABEL)
    }

    /// The 32 bytes of the [`ApiKeyPepper`]: HKDF-SHA256 of this key, no salt, label
    /// `polyzing/v1/api-key-pepper`. For a process that holds subkeys rather than the master
    /// key; [`ApiKeyPepper::from_bytes`] turns them into the pepper
    /// [`api_key_pepper`](Self::api_key_pepper) returns.
    ///
    /// # Errors
    ///
    /// [`CryptoError::KeyDerivation`] when HKDF fails, which it cannot for this key length.
    pub fn api_key_pepper_subkey(&self) -> Result<SecretBox<[u8; KEY_LEN]>, CryptoError> {
        self.subkey(API_KEY_PEPPER_LABEL)
    }

    /// HKDF-SHA256 expansion of this key under `label`, written straight into a secret box.
    fn subkey(&self, label: &'static [u8]) -> Result<SecretBox<[u8; KEY_LEN]>, CryptoError> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(self.0.expose_secret());
        let info = [label];
        let okm = prk
            .expand(&info, SubkeyLen)
            .map_err(|_| CryptoError::KeyDerivation)?;
        let mut subkey = SecretBox::new(Box::new([0u8; KEY_LEN]));
        okm.fill(subkey.expose_secret_mut())
            .map_err(|_| CryptoError::KeyDerivation)?;
        Ok(subkey)
    }
}

/// The HKDF output length of every subkey. HKDF's output does not depend on the length asked
/// for beyond truncation, so 32 bytes here equal what ring derives for a ChaCha20-Poly1305 key
/// or an HMAC-SHA256 key directly.
struct SubkeyLen;

impl hkdf::KeyType for SubkeyLen {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MasterKey({REDACTED})")
    }
}

/// The version byte of blobs this build seals.
const SEALED_V1: u8 = 1;
/// Version byte and nonce: the bytes before the ciphertext.
const SEALED_HEADER_LEN: usize = 1 + aead::NONCE_LEN;
/// Associated data: the version byte, then the tenant's and the destination's 16 UUID bytes.
/// Every part has a fixed length, so the encoding is unambiguous.
const SEALED_AAD_LEN: usize = 1 + 16 + 16;

/// The row a sealed secret belongs to (`destinations.config_enc`, A §10.2). Its bytes are
/// authenticated with the blob, so a blob copied to another destination or tenant does not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealContext {
    /// The tenant that owns the destination.
    pub tenant: TenantId,
    /// The destination whose configuration is sealed.
    pub destination: DestinationId,
}

impl SealContext {
    fn associated_data(self, version: u8) -> [u8; SEALED_AAD_LEN] {
        let (tenant, destination) = (self.tenant.as_uuid(), self.destination.as_uuid());
        let parts = [version]
            .into_iter()
            .chain(*tenant.as_bytes())
            .chain(*destination.as_bytes());
        let mut aad = [0u8; SEALED_AAD_LEN];
        for (byte, part) in aad.iter_mut().zip(parts) {
            *byte = part;
        }
        aad
    }
}

/// Seals and opens destination secrets with ChaCha20-Poly1305 under a key derived from the
/// [`MasterKey`] (A §13).
///
/// Every seal draws a random 96-bit nonce. Random nonces stay safe for about 2^32 seals under
/// one key, far beyond the destination secrets an instance stores.
pub struct SecretCipher {
    key: aead::LessSafeKey,
}

impl SecretCipher {
    /// The cipher keyed by `subkey`, the bytes [`MasterKey::secret_cipher_subkey`] derives.
    /// The result seals and opens exactly as [`MasterKey::secret_cipher`] does.
    ///
    /// # Errors
    ///
    /// [`CryptoError::KeyDerivation`] when ring refuses the key, which it cannot for 32 bytes.
    pub fn from_bytes(subkey: &SecretBox<[u8; KEY_LEN]>) -> Result<Self, CryptoError> {
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, subkey.expose_secret())
            .map_err(|_| CryptoError::KeyDerivation)?;
        Ok(Self {
            key: aead::LessSafeKey::new(key),
        })
    }

    /// Seals `plaintext` for the row `context` into `01 || nonce || ciphertext || tag`,
    /// authenticating the version byte and the context as associated data.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] when the system random number generator fails, and
    /// [`CryptoError::Seal`] for a plaintext longer than ChaCha20-Poly1305 allows.
    pub fn seal(
        &self,
        context: SealContext,
        plaintext: &[u8],
    ) -> Result<SealedSecret, CryptoError> {
        let nonce = random_bytes::<{ aead::NONCE_LEN }>()?;
        let tag_len = aead::CHACHA20_POLY1305.tag_len();
        // Exact capacity, so no reallocation leaves a plaintext copy behind; wiped on drop, so
        // the plaintext copied in is gone on every error path too.
        let mut blob = Zeroizing::new(Vec::with_capacity(
            SEALED_HEADER_LEN + plaintext.len() + tag_len,
        ));
        blob.push(SEALED_V1);
        blob.extend_from_slice(nonce.as_slice());
        blob.extend_from_slice(plaintext);
        let in_out = &mut blob[SEALED_HEADER_LEN..];
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(*nonce),
                aead::Aad::from(context.associated_data(SEALED_V1)),
                in_out,
            )
            .map_err(|_| CryptoError::Seal)?;
        blob.extend_from_slice(tag.as_ref());
        // Only ciphertext is left; the emptied buffer has nothing to wipe.
        Ok(SealedSecret(std::mem::take(&mut *blob)))
    }

    /// Opens a blob [`seal`](Self::seal) made for the same `context`.
    ///
    /// # Errors
    ///
    /// [`OpenError::UnknownVersion`] before any decryption, [`OpenError::Truncated`] for a blob
    /// too short to hold a nonce and a tag, and [`OpenError::Forged`] when authentication fails,
    /// including for a blob sealed for another row.
    pub fn open(
        &self,
        context: SealContext,
        sealed: &SealedSecret,
    ) -> Result<SecretSlice<u8>, OpenError> {
        let blob = sealed.as_bytes();
        let version = *blob.first().ok_or(OpenError::Truncated)?;
        if version != SEALED_V1 {
            return Err(OpenError::UnknownVersion(version));
        }
        if blob.len() < SEALED_HEADER_LEN + aead::CHACHA20_POLY1305.tag_len() {
            return Err(OpenError::Truncated);
        }
        let (header, ciphertext) = blob.split_at(SEALED_HEADER_LEN);
        let nonce = aead::Nonce::try_assume_unique_for_key(&header[1..])
            .map_err(|_| OpenError::Truncated)?;
        // Wiped on drop: on success it holds the plaintext, on failure unspecified bytes.
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let plaintext = self
            .key
            .open_in_place(
                nonce,
                aead::Aad::from(context.associated_data(version)),
                buffer.as_mut_slice(),
            )
            .map_err(|_| OpenError::Forged)?;
        Ok(SecretSlice::from(plaintext.to_vec()))
    }
}

impl fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretCipher({REDACTED})")
    }
}

/// A secret sealed by [`SecretCipher::seal`]: `version || nonce || ciphertext || tag`, version 1
/// being ChaCha20-Poly1305 under the HKDF label `polyzing/v1/secret-cipher` with
/// `version || tenant uuid || destination uuid` as associated data. Stored as a blob
/// (`destinations.config_enc`, A §10.2); only [`SecretCipher::open`] checks it.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret(Vec<u8>);

impl SealedSecret {
    /// A blob as read from storage.
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The blob, for storage.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedSecret({} bytes)", self.0.len())
    }
}

/// The HMAC-SHA256 key API key secrets are MAC'd with, derived from the [`MasterKey`]. A
/// database leak alone does not let anyone test guesses against stored MACs.
pub struct ApiKeyPepper(hmac::Key);

impl ApiKeyPepper {
    /// The pepper keyed by `subkey`, the bytes [`MasterKey::api_key_pepper_subkey`] derives.
    /// The result MACs exactly as [`MasterKey::api_key_pepper`] does.
    #[must_use]
    pub fn from_bytes(subkey: &SecretBox<[u8; KEY_LEN]>) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, subkey.expose_secret()))
    }
}

impl fmt::Debug for ApiKeyPepper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ApiKeyPepper({REDACTED})")
    }
}

// --- API keys --------------------------------------------------------------------------------------

/// Bytes in an [`ApiKeyId`].
const API_KEY_ID_LEN: usize = 10;
/// Bytes in an API key's secret part.
const API_KEY_SECRET_LEN: usize = 32;
/// Characters in an [`ApiKeyId`]'s text form.
const API_KEY_ID_TEXT_LEN: usize = 16;

/// A connector API key: `pzk_<key id>_<secret>`, the key id being an [`ApiKeyId`] (16 lowercase
/// base32 characters) and the secret 32 random bytes in unpadded base64url, 64 characters in all
/// (A §8.3). Shown to its owner once; stored only as its id and [`ApiKeyMac`].
pub struct ApiKey {
    id: ApiKeyId,
    secret: SecretBox<[u8; API_KEY_SECRET_LEN]>,
    text: SecretString,
}

impl ApiKey {
    /// The prefix of every API key.
    pub const PREFIX: &'static str = "pzk_";

    /// A new key with a random id and secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] when the system random number generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let id = ApiKeyId::from_bytes(*random_bytes::<API_KEY_ID_LEN>()?);
        let secret = random_bytes::<API_KEY_SECRET_LEN>()?;
        Ok(Self::from_parts(id, &secret))
    }

    /// Parses a presented key. Only the canonical form is accepted: lowercase key id, unpadded
    /// canonical base64url secret, no surrounding whitespace.
    ///
    /// # Errors
    ///
    /// [`KeyFormatError`] for anything but a well-formed key.
    pub fn parse(text: &str) -> Result<Self, KeyFormatError> {
        let rest = text
            .strip_prefix(Self::PREFIX)
            .ok_or(KeyFormatError::WrongPrefix)?;
        if rest.len() != API_KEY_ID_TEXT_LEN + 1 + unpadded_base64_len(API_KEY_SECRET_LEN) {
            return Err(KeyFormatError::WrongLength);
        }
        // The id's alphabet has no '_', so the first one ends it.
        let (id_text, secret_text) = rest.split_once('_').ok_or(KeyFormatError::BadEncoding)?;
        let lowercase_base32 = |b: u8| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b);
        if id_text.len() != API_KEY_ID_TEXT_LEN || !id_text.bytes().all(lowercase_base32) {
            return Err(KeyFormatError::BadEncoding);
        }
        let id = id_text
            .parse::<ApiKeyId>()
            .map_err(|_| KeyFormatError::BadEncoding)?;
        let secret = decode_base64url::<API_KEY_SECRET_LEN>(secret_text)?;
        Ok(Self::from_parts(id, &secret))
    }

    fn from_parts(id: ApiKeyId, secret: &[u8; API_KEY_SECRET_LEN]) -> Self {
        let text = encode_base64url(&format!("{}{id}_", Self::PREFIX), secret);
        Self {
            id,
            secret: boxed_secret(secret),
            text,
        }
    }

    /// The key id, which looks the stored key up.
    #[must_use]
    pub const fn id(&self) -> ApiKeyId {
        self.id
    }

    /// The MAC to store for this key.
    #[must_use]
    pub fn mac(&self, pepper: &ApiKeyPepper) -> ApiKeyMac {
        ApiKeyMac(first_32(
            hmac::sign(&pepper.0, self.secret.expose_secret()).as_ref(),
        ))
    }

    /// Whether this key's secret is the one `stored` was made from, in constant time.
    pub fn verify(&self, pepper: &ApiKeyPepper, stored: &ApiKeyMac) -> Verdict {
        Verdict::of(hmac::verify(&pepper.0, self.secret.expose_secret(), &stored.0).is_ok())
    }

    /// The full key text, to show its owner once.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.text.expose_secret()
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKey")
            .field("id", &self.id)
            .field("secret", &REDACTED)
            .finish()
    }
}

/// `HMAC-SHA256(pepper, secret)` of an API key: what the store keeps in place of the secret
/// (A §8.3). Equality is constant time.
#[derive(Clone, Copy, Eq)]
pub struct ApiKeyMac([u8; KEY_LEN]);

impl ApiKeyMac {
    /// A MAC as read from storage.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The MAC, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl PartialEq for ApiKeyMac {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for ApiKeyMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ApiKeyMac({REDACTED})")
    }
}

// --- Session and setup tokens ----------------------------------------------------------------------

/// 32 random bytes and their 43-character unpadded base64url text: the shape of session and
/// setup tokens.
struct Token {
    bytes: SecretBox<[u8; KEY_LEN]>,
    text: SecretString,
}

impl Token {
    fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_bytes(&*random_bytes::<KEY_LEN>()?))
    }

    fn parse(text: &str) -> Result<Self, KeyFormatError> {
        Ok(Self::from_bytes(&*decode_base64url::<KEY_LEN>(text)?))
    }

    fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self {
            bytes: boxed_secret(bytes),
            text: encode_base64url("", bytes),
        }
    }
}

/// A session cookie's value: 256 random bits as 43 unpadded base64url characters (A §9). Only
/// its [`SessionTokenHash`] is stored.
pub struct SessionToken(Token);

impl SessionToken {
    /// A new random token, for login and password change.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] when the system random number generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Token::generate().map(Self)
    }

    /// Parses a presented cookie value.
    ///
    /// # Errors
    ///
    /// [`KeyFormatError`] for anything but 43 canonical unpadded base64url characters.
    pub fn parse(text: &str) -> Result<Self, KeyFormatError> {
        Token::parse(text).map(Self)
    }

    /// The SHA-256 of the token's 32 bytes, which the sessions table stores and looks it up by.
    #[must_use]
    pub fn hash(&self) -> SessionTokenHash {
        let digest = digest::digest(&digest::SHA256, self.0.bytes.expose_secret());
        SessionTokenHash(first_32(digest.as_ref()))
    }

    /// The cookie value.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.text.expose_secret()
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionToken({REDACTED})")
    }
}

/// The SHA-256 of a session token: what the sessions table stores and looks a session up by
/// (A §9).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionTokenHash([u8; KEY_LEN]);

impl SessionTokenHash {
    /// A hash as read from storage.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The hash, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SessionTokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionTokenHash({REDACTED})")
    }
}

/// The one-time first-boot token (A §9): 256 random bits as 43 unpadded base64url characters,
/// written to `data/setup-token` (0600) by U25a and required by `/setup`. Never logged.
pub struct SetupToken(Token);

impl SetupToken {
    /// A new random token, for first boot.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] when the system random number generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Token::generate().map(Self)
    }

    /// Parses the token file's contents.
    ///
    /// # Errors
    ///
    /// [`KeyFormatError`] for anything but 43 canonical unpadded base64url characters.
    pub fn parse(text: &str) -> Result<Self, KeyFormatError> {
        Token::parse(text).map(Self)
    }

    /// Whether `presented` (from the setup link) is this token, in constant time. Text that is
    /// not a token at all is a mismatch.
    pub fn verify(&self, presented: &str) -> Verdict {
        Verdict::of(constant_time_eq(
            self.0.text.expose_secret().as_bytes(),
            presented.as_bytes(),
        ))
    }

    /// The token text, for the token file and the setup link.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.text.expose_secret()
    }
}

impl fmt::Debug for SetupToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SetupToken({REDACTED})")
    }
}

// --- Standard Webhooks -----------------------------------------------------------------------------

pub mod standard_webhooks {
    //! Standard Webhooks v1 symmetric signatures (A §7.5), per `spec/standard-webhooks.md` in
    //! github.com/standard-webhooks/standard-webhooks.
    //!
    //! The `webhook-signature` header is a space-separated list of entries
    //! `v1,<base64 HMAC-SHA256(secret, "<webhook-id>.<webhook-timestamp>.<body>")>`. While a
    //! secret rotates, [`sign`] signs with the current and the previous secret (A §7.5: 24 h), and
    //! [`verify`] accepts a header when any entry matches. A [`WebhookId`] never contains a `.`,
    //! and the timestamp is a canonical decimal, so the signed text splits one way only.

    use std::fmt;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ring::hmac;
    use secrecy::{ExposeSecret as _, SecretString};
    use zeroize::Zeroizing;

    use super::{
        CryptoError, KEY_LEN, KeyFormatError, REDACTED, constant_time_eq, padded_base64_len,
        random_bytes,
    };
    use crate::clock::UtcMillis;
    use crate::ids::DeliveryId;

    /// The prefix of a webhook secret's text form.
    pub const SECRET_PREFIX: &str = "whsec_";
    /// How far a `webhook-timestamp` may be from the receiver's clock, in seconds, either way:
    /// five minutes, as in the reference libraries.
    pub const TOLERANCE_SECS: i64 = 5 * 60;

    /// The version prefix of a symmetric signature entry.
    const ENTRY_PREFIX: &str = "v1,";
    /// Characters in a `v1` entry: the prefix and the padded base64 of an HMAC-SHA256.
    const ENTRY_LEN: usize = ENTRY_PREFIX.len() + padded_base64_len(KEY_LEN);

    /// A `webhook-id`: 1 to [`MAX_LEN`](Self::MAX_LEN) visible ASCII characters (`!` to `~`, so
    /// no space or control character) other than `.`, so the signed text `id.timestamp.body`
    /// splits one way only. PolyZing signs with delivery ids.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct WebhookId(String);

    impl WebhookId {
        /// The most characters an id may have.
        pub const MAX_LEN: usize = 256;

        /// Validates a `webhook-id`.
        ///
        /// # Errors
        ///
        /// [`InvalidWebhookId`] for an empty or too long id, a `.`, or a character outside
        /// visible ASCII.
        pub fn parse(text: &str) -> Result<Self, InvalidWebhookId> {
            let valid = (1..=Self::MAX_LEN).contains(&text.len())
                && text.bytes().all(|b| b.is_ascii_graphic() && b != b'.');
            if valid {
                Ok(Self(text.to_owned()))
            } else {
                Err(InvalidWebhookId)
            }
        }

        /// The id, as the `webhook-id` header carries it.
        #[must_use]
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl From<DeliveryId> for WebhookId {
        /// A delivery id's text form, `dlv_` and 32 hex digits, is always a valid id.
        fn from(id: DeliveryId) -> Self {
            Self(id.to_string())
        }
    }

    /// Why a `webhook-id` was refused.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
    #[error("a webhook id is 1 to 256 visible ASCII characters other than '.'")]
    pub struct InvalidWebhookId;

    /// A webhook signing secret: `whsec_` and the standard, padded base64 of the key bytes.
    /// Sealed at rest (A §7.5); never logged.
    pub struct WebhookSecret {
        key: hmac::Key,
        text: SecretString,
    }

    impl WebhookSecret {
        /// Key bytes in a generated secret.
        pub const GENERATED_LEN: usize = 32;
        /// The fewest key bytes a parsed secret may have (the spec's 192-bit minimum).
        pub const MIN_LEN: usize = 24;
        /// The most key bytes a parsed secret may have (the spec's 512-bit maximum).
        pub const MAX_LEN: usize = 64;

        /// A new random 32-byte secret.
        ///
        /// # Errors
        ///
        /// [`CryptoError::Random`] when the system random number generator fails.
        pub fn generate() -> Result<Self, CryptoError> {
            let bytes = random_bytes::<{ Self::GENERATED_LEN }>()?;
            let mut text =
                String::with_capacity(SECRET_PREFIX.len() + padded_base64_len(Self::GENERATED_LEN));
            text.push_str(SECRET_PREFIX);
            STANDARD.encode_string(bytes.as_slice(), &mut text);
            Ok(Self {
                key: hmac::Key::new(hmac::HMAC_SHA256, bytes.as_slice()),
                text: SecretString::from(text),
            })
        }

        /// Parses `whsec_<base64>` with 24 to 64 key bytes. The prefix is required and the
        /// base64 must be canonical and padded.
        ///
        /// # Errors
        ///
        /// [`KeyFormatError`] for anything but a well-formed secret.
        pub fn parse(text: &str) -> Result<Self, KeyFormatError> {
            let encoded = text
                .strip_prefix(SECRET_PREFIX)
                .ok_or(KeyFormatError::WrongPrefix)?;
            if encoded.len() > padded_base64_len(Self::MAX_LEN) {
                return Err(KeyFormatError::WrongLength);
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(Self::MAX_LEN + 3));
            STANDARD
                .decode_vec(encoded, &mut bytes)
                .map_err(|_| KeyFormatError::BadEncoding)?;
            if !(Self::MIN_LEN..=Self::MAX_LEN).contains(&bytes.len()) {
                return Err(KeyFormatError::WrongLength);
            }
            Ok(Self {
                key: hmac::Key::new(hmac::HMAC_SHA256, &bytes),
                text: SecretString::from(text),
            })
        }

        /// The `whsec_` text, to show its owner and to seal for storage.
        #[must_use]
        pub fn expose_secret(&self) -> &str {
            self.text.expose_secret()
        }
    }

    impl fmt::Debug for WebhookSecret {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "WebhookSecret({REDACTED})")
        }
    }

    /// A `webhook-timestamp`: whole seconds since the Unix epoch. `Display` gives the header
    /// value.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct WebhookTimestamp(i64);

    impl WebhookTimestamp {
        /// The timestamp of an attempt made at `at`, rounded down to the second.
        #[must_use]
        pub const fn at(at: UtcMillis) -> Self {
            Self(at.as_millis().div_euclid(1000))
        }

        /// The timestamp `secs` seconds after the epoch.
        #[must_use]
        pub const fn from_secs(secs: i64) -> Self {
            Self(secs)
        }

        /// Seconds since the epoch.
        #[must_use]
        pub const fn as_secs(self) -> i64 {
            self.0
        }
    }

    impl fmt::Display for WebhookTimestamp {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}", self.0)
        }
    }

    /// The three Standard Webhooks headers of a received message, as they arrived. `Debug`
    /// redacts the signature.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct SignedHeaders<'a> {
        /// `webhook-id`.
        pub id: &'a str,
        /// `webhook-timestamp`.
        pub timestamp: &'a str,
        /// `webhook-signature`.
        pub signature: &'a str,
    }

    impl fmt::Debug for SignedHeaders<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SignedHeaders")
                .field("id", &self.id)
                .field("timestamp", &self.timestamp)
                .field("signature", &REDACTED)
                .finish()
        }
    }

    /// Why a received message failed verification.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
    pub enum VerifyError {
        /// `webhook-id` is not a valid [`WebhookId`].
        #[error("webhook-id is not a valid id")]
        BadId,
        /// `webhook-timestamp` is not a canonical unsigned decimal: ASCII digits, no sign, no
        /// leading zero except in `0` itself.
        #[error("webhook-timestamp is not a canonical unsigned decimal")]
        BadTimestamp,
        /// `webhook-timestamp` is more than [`TOLERANCE_SECS`] in the past.
        #[error("webhook-timestamp is too old")]
        TooOld,
        /// `webhook-timestamp` is more than [`TOLERANCE_SECS`] in the future.
        #[error("webhook-timestamp is too far in the future")]
        TooNew,
        /// No `v1` entry of `webhook-signature` matches.
        #[error("no matching signature")]
        NoMatch,
    }

    /// The `webhook-signature` header for a message: one `v1` entry for `current`, then one
    /// for `previous` while a rotation is in progress.
    #[must_use]
    pub fn sign(
        current: &WebhookSecret,
        previous: Option<&WebhookSecret>,
        id: &WebhookId,
        timestamp: WebhookTimestamp,
        body: &[u8],
    ) -> String {
        let mut header = entry(current, id, timestamp, body);
        if let Some(previous) = previous {
            header.push(' ');
            header.push_str(&entry(previous, id, timestamp, body));
        }
        header
    }

    /// Verifies a received message: a valid id, a canonical timestamp within [`TOLERANCE_SECS`]
    /// of `now`, then any entry of the signature header equal, in constant time, to the expected
    /// `v1` entry. Only entries with the `v1,` prefix and the exact encoded length are compared;
    /// empty entries, other versions and malformed entries are skipped.
    ///
    /// # Errors
    ///
    /// [`VerifyError`] says which check failed.
    pub fn verify(
        secret: &WebhookSecret,
        headers: &SignedHeaders<'_>,
        body: &[u8],
        now: UtcMillis,
    ) -> Result<(), VerifyError> {
        let id = WebhookId::parse(headers.id).map_err(|_| VerifyError::BadId)?;
        let secs = parse_timestamp(headers.timestamp)?;
        let now_secs = WebhookTimestamp::at(now).as_secs();
        if now_secs.saturating_sub(secs) > TOLERANCE_SECS {
            return Err(VerifyError::TooOld);
        }
        if secs.saturating_sub(now_secs) > TOLERANCE_SECS {
            return Err(VerifyError::TooNew);
        }
        let expected = entry(secret, &id, WebhookTimestamp(secs), body);
        let matched = headers
            .signature
            .split(' ')
            .filter(|candidate| candidate.len() == ENTRY_LEN && candidate.starts_with(ENTRY_PREFIX))
            .any(|candidate| constant_time_eq(candidate.as_bytes(), expected.as_bytes()));
        if matched {
            Ok(())
        } else {
            Err(VerifyError::NoMatch)
        }
    }

    /// Parses a `webhook-timestamp` strictly, so one header value names one signed text.
    fn parse_timestamp(text: &str) -> Result<i64, VerifyError> {
        let canonical = !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text == "0" || !text.starts_with('0'));
        if !canonical {
            return Err(VerifyError::BadTimestamp);
        }
        text.parse().map_err(|_| VerifyError::BadTimestamp)
    }

    /// One `v1,<base64 HMAC-SHA256>` entry.
    fn entry(
        secret: &WebhookSecret,
        id: &WebhookId,
        timestamp: WebhookTimestamp,
        body: &[u8],
    ) -> String {
        let mut context = hmac::Context::with_key(&secret.key);
        context.update(id.as_str().as_bytes());
        context.update(b".");
        context.update(timestamp.to_string().as_bytes());
        context.update(b".");
        context.update(body);
        let mut entry = String::with_capacity(ENTRY_LEN);
        entry.push_str(ENTRY_PREFIX);
        STANDARD.encode_string(context.sign(), &mut entry);
        entry
    }
}
