//! Cryptographic helpers. Pure: key files are read and written by U25a.
//!
//! Stub: U03 fills this module: `PasswordHash::{hash, verify}` (argon2id, PHC strings),
//! `SecretCipher::{seal, open}`, API key generation and constant-time verification,
//! `SessionToken`, `SetupToken` and Standard Webhooks signing. The names below are frozen by
//! U00b2 because store signatures use them. No secret may appear in any `Debug` output.

/// An argon2id password hash in PHC string form (A §9). Stored by the users store; never
/// logged.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash {}

/// The SHA-256 of a session token: what the sessions table stores and looks a session up by
/// (A §9).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionTokenHash {}
