//! U03: password hashes, sealing, API keys, session tokens and Standard Webhooks vectors.
//!
//! Independent vectors: the HKDF, HMAC-SHA256, ChaCha20-Poly1305 and SHA-256 expectations marked
//! "independent" were computed with Python's `cryptography` 41.0.7, `hmac` and `hashlib`, not
//! with this crate, so they pin the stored formats (HKDF labels, blob layout, API key MAC and
//! session hash) against a second implementation. Fixture bytes are counting sequences, never
//! real keys.
//!
//! Standard Webhooks vectors: github.com/standard-webhooks/standard-webhooks at commit
//! 4a8ee40c5bcb6157f856905cc8871040d41a78ce, `libraries/go/webhook_test.go` (`TestWebhookSign`,
//! the `TestWebhook` table, the empty-secret tests) and `libraries/rust/src/lib.rs` (`test_sign`).

use polyzing_core::clock::UtcMillis;
use polyzing_core::crypto::standard_webhooks::{
    self, InvalidWebhookId, SignedHeaders, VerifyError, WebhookId, WebhookSecret, WebhookTimestamp,
};
use polyzing_core::crypto::{
    ApiKey, ApiKeyMac, ApiKeyPepper, KeyFormatError, MasterKey, OpenError, PasswordHash,
    PasswordHashError, SealContext, SealedSecret, SecretCipher, SessionToken, SessionTokenHash,
    SetupToken, Verdict,
};
use polyzing_core::ids::{ApiKeyId, DeliveryId, DestinationId, TenantId};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use uuid::Uuid;

/// The fixture master key: bytes 0 to 31.
fn fixture_master() -> Result<MasterKey, KeyFormatError> {
    let bytes: Vec<u8> = (0..32).collect();
    MasterKey::from_bytes(&bytes)
}

fn unhex(text: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn password(text: &str) -> SecretString {
    SecretString::from(text)
}

// --- Password hashes -------------------------------------------------------------------------

/// A hash of "password" from the argon2 reference implementation's test suite
/// (P-H-C/phc-winner-argon2 `src/test.c`, as carried by the argon2 crate's `phc_strings` test).
const REFERENCE_PHC: &str =
    "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

#[test]
fn password_hashes_are_argon2id_phc_strings_with_the_owner_parameters() {
    let hash = PasswordHash::hash(&password("correct horse battery staple")).unwrap();
    let phc = hash.as_phc();
    let fields: Vec<&str> = phc.split('$').collect();
    assert_eq!(fields.len(), 6, "{fields:?}");
    assert_eq!(fields[..4], ["", "argon2id", "v=19", "m=19456,t=2,p=1"]);
    assert_eq!(fields[4].len(), 22, "16-byte salt in unpadded B64");
    assert_eq!(fields[5].len(), 43, "32-byte output in unpadded B64");
    assert_eq!(
        (
            PasswordHash::MEMORY_KIB,
            PasswordHash::ITERATIONS,
            PasswordHash::PARALLELISM
        ),
        (19_456, 2, 1)
    );
    assert_eq!(
        hash.verify(&password("correct horse battery staple")),
        Ok(Verdict::Match)
    );
    assert_eq!(PasswordHash::parse(phc), Ok(hash));
}

#[test]
fn a_wrong_password_is_a_mismatch_not_an_error() {
    let hash = PasswordHash::hash(&password("hunter2")).unwrap();
    for wrong in ["hunter3", "Hunter2", "hunter2 ", " hunter2", "hunter", ""] {
        assert_eq!(
            hash.verify(&password(wrong)),
            Ok(Verdict::Mismatch),
            "{wrong:?}"
        );
    }
}

#[test]
fn equal_passwords_get_different_salts() {
    let first = PasswordHash::hash(&password("same")).unwrap();
    let second = PasswordHash::hash(&password("same")).unwrap();
    assert_ne!(first, second);
    assert_eq!(second.verify(&password("same")), Ok(Verdict::Match));
}

#[test]
fn empty_and_long_passwords_hash_and_verify() {
    let empty = PasswordHash::hash(&password("")).unwrap();
    assert_eq!(empty.verify(&password("")), Ok(Verdict::Match));
    assert_eq!(empty.verify(&password(" ")), Ok(Verdict::Mismatch));
    let long_text = "p\u{e9}".repeat(32 * 1024);
    let long = PasswordHash::hash(&password(&long_text)).unwrap();
    assert_eq!(long.verify(&password(&long_text)), Ok(Verdict::Match));
    assert_eq!(
        long.verify(&password(&long_text[..long_text.len() - 2])),
        Ok(Verdict::Mismatch)
    );
}

#[test]
fn hashes_from_the_reference_implementation_verify() {
    let hash = PasswordHash::parse(REFERENCE_PHC).unwrap();
    assert_eq!(hash.as_phc(), REFERENCE_PHC);
    assert_eq!(hash.verify(&password("password")), Ok(Verdict::Match));
    assert_eq!(hash.verify(&password("sassword")), Ok(Verdict::Mismatch));
}

#[test]
fn malformed_password_hashes_are_refused() {
    let salt_and_hash = "c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
    let malformed = [
        String::new(),
        "argon2id".to_owned(),
        "$argon2id".to_owned(),
        "$argon2id$v=19$m=65536,t=2,p=1".to_owned(),
        "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ".to_owned(),
        format!("$argon2id$v=19$m=65536,t=2,p=1${salt_and_hash}$extra"),
        format!("$argon2id$v=19$m=0,t=2,p=1${salt_and_hash}"),
        format!("$argon2id$v=19$m=65536,t=0,p=1${salt_and_hash}"),
        format!("$argon2id$v=19$m=65536,t=2,p=0${salt_and_hash}"),
        format!("$argon2id$v=19$m=dummy,t=2,p=1${salt_and_hash}"),
        format!("$argon2id$v=19$m=65536,t=2,p=1,x=1${salt_and_hash}"),
        "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$not*base64".to_owned(),
        "$argon2id$v=19$m=65536,t=2,p=1$c2$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc".to_owned(),
        format!(" $argon2id$v=19$m=65536,t=2,p=1${salt_and_hash}"),
    ];
    for text in &malformed {
        assert_eq!(
            PasswordHash::parse(text),
            Err(PasswordHashError::Malformed),
            "{text:?}"
        );
    }
    let unsupported = [
        format!("$argon2i$v=19$m=65536,t=2,p=1${salt_and_hash}"),
        format!("$argon2d$v=19$m=65536,t=2,p=1${salt_and_hash}"),
        format!("$argon2id$v=16$m=65536,t=2,p=1${salt_and_hash}"),
        format!("$argon2id$m=65536,t=2,p=1${salt_and_hash}"),
        format!("$scrypt$ln=16,r=8,p=1${salt_and_hash}"),
    ];
    for text in &unsupported {
        assert_eq!(
            PasswordHash::parse(text),
            Err(PasswordHashError::Unsupported),
            "{text:?}"
        );
    }
}

/// The salt and hash fields of `REFERENCE_PHC`, for strings that vary only the parameters.
const REFERENCE_SALT_AND_HASH: &str = "c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

fn argon2id_with(params: &str) -> String {
    format!("$argon2id$v=19${params}${REFERENCE_SALT_AND_HASH}")
}

#[test]
fn the_owner_profile_fits_the_verification_budget() {
    assert_eq!(
        (
            PasswordHash::MAX_MEMORY_KIB,
            PasswordHash::MAX_ITERATIONS,
            PasswordHash::MAX_PARALLELISM
        ),
        (65_536, 4, 4)
    );
    assert!(PasswordHash::parse(&argon2id_with("m=65536,t=4,p=4")).is_ok());
    assert!(PasswordHash::parse(&argon2id_with("m=19456,t=2,p=1")).is_ok());
}

#[test]
fn over_budget_password_hashes_are_refused_before_hashing() {
    // Each of these would take gigabytes or minutes if it reached argon2; parse refuses them
    // first, so this test finishes in microseconds.
    for params in [
        "m=65537,t=2,p=1",
        "m=4194304,t=2,p=1",
        "m=4294967295,t=1,p=1",
        "m=19456,t=5,p=1",
        "m=19456,t=4294967295,p=1",
        "m=65536,t=2,p=5",
        "m=4294967295,t=4294967295,p=16777215",
    ] {
        let text = argon2id_with(params);
        assert_eq!(
            PasswordHash::parse(&text),
            Err(PasswordHashError::OverBudget),
            "{text}"
        );
    }
}

#[test]
fn password_hashes_must_name_each_parameter_once() {
    for omitted in ["t=2,p=1", "m=65536,p=1", "m=65536,t=2", "m=65536", ""] {
        let text = if omitted.is_empty() {
            format!("$argon2id$v=19${REFERENCE_SALT_AND_HASH}")
        } else {
            argon2id_with(omitted)
        };
        assert_eq!(
            PasswordHash::parse(&text),
            Err(PasswordHashError::Malformed),
            "omitted: {text}"
        );
    }
    for duplicated in [
        "m=65536,m=65536,t=2,p=1",
        "m=65536,t=2,t=2,p=1",
        "m=65536,t=2,p=1,p=1",
        "m=65536,t=2,p=1,m=4194304",
    ] {
        let text = argon2id_with(duplicated);
        assert_eq!(
            PasswordHash::parse(&text),
            Err(PasswordHashError::Malformed),
            "duplicated: {text}"
        );
    }
    for extra in [
        "m=65536,t=2,p=1,keyid=8PDw8A",
        "m=65536,t=2,p=1,data=Dw8PDw8P",
    ] {
        let text = argon2id_with(extra);
        assert_eq!(
            PasswordHash::parse(&text),
            Err(PasswordHashError::Malformed),
            "extra: {text}"
        );
    }
    assert!(PasswordHash::parse(&argon2id_with("p=1,t=2,m=65536")).is_ok());
}

// --- Master key and sealing ------------------------------------------------------------------

/// Independent: `01 || nonce 100..=111 || ChaCha20-Poly1305(HKDF-SHA256(master 0..=31, no salt,
/// "polyzing/v1/secret-cipher"), aad 01 || tenant uuid || destination uuid)` of `PLAINTEXT`,
/// sealed for [`fixture_context`].
const SEALED_FIXTURE: &str = "016465666768696a6b6c6d6e6ff7b4474954f66200cac8abe96b29f87607a8ac26efceb8f7c6e16b6d98a6ae16b89dc2c63e4ea43efde81aa4ac51ff65299a";
/// The tenant and destination UUIDs of the sealed fixture.
const FIXTURE_TENANT: u128 = 0x0190_f0e4_b9a8_7c3d_8e2f_0000_0000_0001;
const FIXTURE_DESTINATION: u128 = 0x0190_f0e4_b9a8_7c3d_8e2f_0000_0000_0002;

fn seal_context(tenant: u128, destination: u128) -> SealContext {
    SealContext {
        tenant: TenantId::from_uuid(Uuid::from_u128(tenant)),
        destination: DestinationId::from_uuid(Uuid::from_u128(destination)),
    }
}

fn fixture_context() -> SealContext {
    seal_context(FIXTURE_TENANT, FIXTURE_DESTINATION)
}
const PLAINTEXT: &[u8] = br#"{"url":"https://example.com/hook"}"#;
/// Version byte, nonce and tag.
const SEAL_OVERHEAD: usize = 1 + 12 + 16;

#[test]
fn master_keys_are_exactly_32_bytes() {
    for len in [0, 1, 16, 31, 33, 64] {
        assert_eq!(
            MasterKey::from_bytes(&vec![7; len]).err(),
            Some(KeyFormatError::WrongLength),
            "{len}"
        );
    }
    let bytes: Vec<u8> = (0..32).collect();
    assert_eq!(
        fixture_master().unwrap().expose_secret().as_slice(),
        bytes.as_slice()
    );
    let generated = MasterKey::generate().unwrap();
    assert_ne!(
        generated.expose_secret(),
        fixture_master().unwrap().expose_secret()
    );
    assert_ne!(
        generated.expose_secret(),
        MasterKey::generate().unwrap().expose_secret()
    );
}

#[test]
fn sealed_secrets_open_to_their_plaintext() {
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    let large = vec![0xa5; 64 * 1024];
    for plaintext in [&b""[..], b"x", PLAINTEXT, &large] {
        let sealed = cipher.seal(fixture_context(), plaintext).unwrap();
        assert_eq!(sealed.as_bytes().len(), plaintext.len() + SEAL_OVERHEAD);
        assert_eq!(sealed.as_bytes()[0], 1, "version byte");
        let opened = cipher.open(fixture_context(), &sealed).unwrap();
        assert_eq!(opened.expose_secret(), plaintext);
        let stored = SealedSecret::from_bytes(sealed.as_bytes().to_vec());
        assert_eq!(stored, sealed);
        assert_eq!(
            cipher
                .open(fixture_context(), &stored)
                .unwrap()
                .expose_secret(),
            plaintext
        );
    }
}

#[test]
fn every_seal_draws_a_fresh_nonce() {
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    let first = cipher.seal(fixture_context(), PLAINTEXT).unwrap();
    let second = cipher.seal(fixture_context(), PLAINTEXT).unwrap();
    assert_ne!(first.as_bytes()[1..13], second.as_bytes()[1..13]);
    assert_ne!(first, second);
}

#[test]
fn sealing_matches_an_independent_implementation() {
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    let sealed = SealedSecret::from_bytes(unhex(SEALED_FIXTURE).unwrap());
    assert_eq!(
        cipher
            .open(fixture_context(), &sealed)
            .unwrap()
            .expose_secret(),
        PLAINTEXT
    );
}

#[test]
fn every_flipped_bit_is_refused() {
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    let fixture = unhex(SEALED_FIXTURE).unwrap();
    for index in 0..fixture.len() {
        for bit in 0..8 {
            let mut tampered = fixture.clone();
            tampered[index] ^= 1 << bit;
            let expected = if index == 0 {
                OpenError::UnknownVersion(tampered[0])
            } else {
                OpenError::Forged
            };
            assert_eq!(
                cipher
                    .open(fixture_context(), &SealedSecret::from_bytes(tampered))
                    .err(),
                Some(expected),
                "byte {index} bit {bit}"
            );
        }
    }
}

#[test]
fn truncated_and_extended_blobs_are_refused() {
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    let fixture = unhex(SEALED_FIXTURE).unwrap();
    for len in 0..fixture.len() {
        let expected = if len < SEAL_OVERHEAD {
            OpenError::Truncated
        } else {
            OpenError::Forged
        };
        let blob = SealedSecret::from_bytes(fixture[..len].to_vec());
        assert_eq!(
            cipher.open(fixture_context(), &blob).err(),
            Some(expected),
            "length {len}"
        );
    }
    let mut extended = fixture.clone();
    extended.push(0);
    assert_eq!(
        cipher
            .open(fixture_context(), &SealedSecret::from_bytes(extended))
            .err(),
        Some(OpenError::Forged)
    );
}

#[test]
fn a_blob_sealed_under_another_key_is_refused() {
    let sealed = MasterKey::generate()
        .unwrap()
        .secret_cipher()
        .unwrap()
        .seal(fixture_context(), PLAINTEXT)
        .unwrap();
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    assert_eq!(
        cipher.open(fixture_context(), &sealed).err(),
        Some(OpenError::Forged)
    );
}

#[test]
fn a_blob_moved_to_another_row_is_refused() {
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    let fixture = SealedSecret::from_bytes(unhex(SEALED_FIXTURE).unwrap());
    let sealed = cipher.seal(fixture_context(), PLAINTEXT).unwrap();
    let other_tenant = seal_context(FIXTURE_TENANT + 10, FIXTURE_DESTINATION);
    let other_destination = seal_context(FIXTURE_TENANT, FIXTURE_DESTINATION + 10);
    let swapped = seal_context(FIXTURE_DESTINATION, FIXTURE_TENANT);
    for blob in [&fixture, &sealed] {
        assert_eq!(
            cipher
                .open(fixture_context(), blob)
                .unwrap()
                .expose_secret(),
            PLAINTEXT
        );
        for (context, name) in [
            (other_tenant, "another tenant"),
            (other_destination, "another destination"),
            (swapped, "tenant and destination swapped"),
        ] {
            assert_eq!(
                cipher.open(context, blob).err(),
                Some(OpenError::Forged),
                "{name}"
            );
        }
    }
}

#[test]
fn unknown_versions_are_refused_before_decryption() {
    let cipher = fixture_master().unwrap().secret_cipher().unwrap();
    for version in [0, 2, 0x7f, 0xff] {
        let mut blob = unhex(SEALED_FIXTURE).unwrap();
        blob[0] = version;
        assert_eq!(
            cipher
                .open(fixture_context(), &SealedSecret::from_bytes(blob))
                .err(),
            Some(OpenError::UnknownVersion(version))
        );
    }
    assert_eq!(
        cipher
            .open(fixture_context(), &SealedSecret::from_bytes(vec![0]))
            .err(),
        Some(OpenError::UnknownVersion(0))
    );
}

// --- API keys ----------------------------------------------------------------------------------

/// Independent: base32 of bytes 0..=9, lowercase.
const FIXTURE_ID: &str = "aaaqeayeaudaocaj";
/// Independent: unpadded base64url of bytes 32..=63.
const FIXTURE_SECRET_PART: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
/// Independent: HMAC-SHA256(HKDF-SHA256(master 0..=31, no salt, "polyzing/v1/api-key-pepper"),
/// bytes 32..=63).
const FIXTURE_MAC: &str = "aaca3e673d3ebadd293dbd9380ce3722249c60ae1c943c4315c1daf6136ab3c8";

fn fixture_api_key_text() -> String {
    format!("pzk_{FIXTURE_ID}_{FIXTURE_SECRET_PART}")
}

#[test]
fn generated_api_keys_have_the_documented_format() {
    let generated = ApiKey::generate().unwrap();
    let text = generated.expose_secret();
    assert_eq!(text.len(), 64);
    assert!(text.starts_with("pzk_"));
    assert_eq!(&text[4..20], generated.id().to_string());
    assert_eq!(&text[20..21], "_");
    assert!(
        text[21..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    let parsed = ApiKey::parse(text).unwrap();
    assert_eq!(parsed.id(), generated.id());
    let pepper = fixture_master().unwrap().api_key_pepper().unwrap();
    assert_eq!(
        parsed.verify(&pepper, &generated.mac(&pepper)),
        Verdict::Match
    );
    let other = ApiKey::generate().unwrap();
    assert_ne!(other.id(), generated.id());
    assert_ne!(other.mac(&pepper), generated.mac(&pepper));
}

#[test]
fn api_key_macs_match_an_independent_implementation() {
    let key = ApiKey::parse(&fixture_api_key_text()).unwrap();
    let id_bytes: Vec<u8> = (0..10).collect();
    assert_eq!(key.id().as_bytes().as_slice(), id_bytes.as_slice());
    assert_eq!(key.id(), FIXTURE_ID.parse::<ApiKeyId>().unwrap());
    assert_eq!(key.expose_secret(), fixture_api_key_text());
    let pepper = fixture_master().unwrap().api_key_pepper().unwrap();
    let mac = key.mac(&pepper);
    assert_eq!(hex(mac.as_bytes()), FIXTURE_MAC);
    let mut stored = [0; 32];
    stored.copy_from_slice(&unhex(FIXTURE_MAC).unwrap());
    assert_eq!(ApiKeyMac::from_bytes(stored), mac);
    assert_eq!(
        key.verify(&pepper, &ApiKeyMac::from_bytes(stored)),
        Verdict::Match
    );
}

#[test]
fn api_key_verification_rejects_other_secrets_and_peppers() {
    let key = ApiKey::parse(&fixture_api_key_text()).unwrap();
    let pepper = fixture_master().unwrap().api_key_pepper().unwrap();
    let mac = key.mac(&pepper);
    let other_pepper = MasterKey::generate().unwrap().api_key_pepper().unwrap();
    assert_eq!(key.verify(&other_pepper, &mac), Verdict::Mismatch);
    let mut flipped = *mac.as_bytes();
    flipped[31] ^= 1;
    assert_eq!(
        key.verify(&pepper, &ApiKeyMac::from_bytes(flipped)),
        Verdict::Mismatch
    );
    assert_ne!(ApiKeyMac::from_bytes(flipped), mac);
    let same_id_other_secret =
        ApiKey::parse(&format!("pzk_{FIXTURE_ID}_{}A", &FIXTURE_SECRET_PART[..42])).unwrap();
    assert_eq!(same_id_other_secret.id(), key.id());
    assert_eq!(
        same_id_other_secret.verify(&pepper, &mac),
        Verdict::Mismatch
    );
    assert_eq!(
        key.verify(&pepper, &ApiKeyMac::from_bytes([0; 32])),
        Verdict::Mismatch
    );
}

#[test]
fn malformed_api_keys_are_refused() {
    let valid = fixture_api_key_text();
    let secret = FIXTURE_SECRET_PART;
    let cases = [
        (String::new(), KeyFormatError::WrongPrefix),
        ("pzk".to_owned(), KeyFormatError::WrongPrefix),
        (
            valid.replacen("pzk_", "PZK_", 1),
            KeyFormatError::WrongPrefix,
        ),
        (
            valid.replacen("pzk_", "pzs_", 1),
            KeyFormatError::WrongPrefix,
        ),
        (valid[4..].to_owned(), KeyFormatError::WrongPrefix),
        (format!(" {valid}"), KeyFormatError::WrongPrefix),
        ("pzk_".to_owned(), KeyFormatError::WrongLength),
        (valid[..63].to_owned(), KeyFormatError::WrongLength),
        (format!("{valid}A"), KeyFormatError::WrongLength),
        (format!("{valid}\n"), KeyFormatError::WrongLength),
        (
            format!("pzk_{}_{secret}", FIXTURE_ID.to_uppercase()),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_aaaqeayeaudaoca1_{secret}"),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_aaaqeayeaudaoca8_{secret}"),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_{FIXTURE_ID}-{secret}"),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_{FIXTURE_ID}{secret}_"),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_{FIXTURE_ID}_{}+", &secret[..42]),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_{FIXTURE_ID}_{}=", &secret[..42]),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_{FIXTURE_ID}_{}9", &secret[..42]),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_aaaqeayeaudao\u{e9}j_{secret}"),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("pzk_{FIXTURE_ID}_{}\u{e9}", &secret[..41]),
            KeyFormatError::BadEncoding,
        ),
    ];
    for (text, expected) in &cases {
        assert_eq!(ApiKey::parse(text).err(), Some(*expected), "{text:?}");
    }
}

// --- Session and setup tokens ------------------------------------------------------------------

/// Independent: unpadded base64url of bytes 64..=95, and the SHA-256 of those bytes.
const FIXTURE_TOKEN: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8";
const FIXTURE_TOKEN_SHA256: &str =
    "ca2a4fe727faaecf16ecd130a86e0885c5540c05375340445071c0657555fd42";

fn assert_token_text(text: &str) {
    assert_eq!(text.len(), 43);
    assert!(
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{text:?}"
    );
}

#[test]
fn session_tokens_are_stored_as_the_sha256_of_their_bytes() {
    let token = SessionToken::parse(FIXTURE_TOKEN).unwrap();
    assert_eq!(token.expose_secret(), FIXTURE_TOKEN);
    let hash = token.hash();
    assert_eq!(hex(hash.as_bytes()), FIXTURE_TOKEN_SHA256);
    assert_eq!(SessionTokenHash::from_bytes(*hash.as_bytes()), hash);
}

#[test]
fn generated_session_tokens_are_distinct_base64url_text() {
    let first = SessionToken::generate().unwrap();
    let second = SessionToken::generate().unwrap();
    assert_token_text(first.expose_secret());
    assert_ne!(first.expose_secret(), second.expose_secret());
    assert_ne!(first.hash(), second.hash());
    let reparsed = SessionToken::parse(first.expose_secret()).unwrap();
    assert_eq!(reparsed.hash(), first.hash());
}

fn malformed_tokens() -> Vec<(String, KeyFormatError)> {
    let valid = FIXTURE_TOKEN;
    vec![
        (String::new(), KeyFormatError::WrongLength),
        (valid[..42].to_owned(), KeyFormatError::WrongLength),
        (format!("{valid}A"), KeyFormatError::WrongLength),
        (format!("{valid}="), KeyFormatError::WrongLength),
        (format!("{valid}\n"), KeyFormatError::WrongLength),
        (format!("{}+", &valid[..42]), KeyFormatError::BadEncoding),
        (format!("{}/", &valid[..42]), KeyFormatError::BadEncoding),
        (format!("{} ", &valid[..42]), KeyFormatError::BadEncoding),
        (format!("{}9", &valid[..42]), KeyFormatError::BadEncoding),
        (
            format!("{}\u{e9}", &valid[..41]),
            KeyFormatError::BadEncoding,
        ),
    ]
}

#[test]
fn malformed_session_tokens_are_refused() {
    for (text, expected) in malformed_tokens() {
        assert_eq!(SessionToken::parse(&text).err(), Some(expected), "{text:?}");
    }
}

#[test]
fn setup_tokens_verify_only_themselves() {
    let token = SetupToken::generate().unwrap();
    let text = token.expose_secret().to_owned();
    assert_token_text(&text);
    assert_eq!(token.verify(&text), Verdict::Match);
    let other = SetupToken::generate().unwrap();
    assert_ne!(other.expose_secret(), text);
    let near_misses = [
        String::new(),
        other.expose_secret().to_owned(),
        text[..42].to_owned(),
        format!("{text}A"),
        format!("{text}\n"),
        format!(" {text}"),
        text.to_uppercase(),
        text.to_lowercase(),
    ];
    for presented in near_misses.iter().filter(|p| **p != text) {
        assert_eq!(token.verify(presented), Verdict::Mismatch, "{presented:?}");
    }
    let from_file = SetupToken::parse(&text).unwrap();
    assert_eq!(from_file.verify(&text), Verdict::Match);
    for (bad, expected) in malformed_tokens() {
        assert_eq!(SetupToken::parse(&bad).err(), Some(expected), "{bad:?}");
    }
}

// --- Standard Webhooks ---------------------------------------------------------------------

const VECTOR_WHSEC: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const VECTOR_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const VECTOR_TIMESTAMP: i64 = 1_614_265_330;
const VECTOR_BODY: &[u8] = br#"{"test": 2432232314}"#;
const VECTOR_SIGNATURE: &str = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";
/// Signature of the vector message under a key the vector's secret is not.
const FOREIGN_SIGNATURE: &str = "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=";

fn vector_whsec() -> Result<WebhookSecret, KeyFormatError> {
    WebhookSecret::parse(VECTOR_WHSEC)
}

fn vector_id() -> Result<WebhookId, InvalidWebhookId> {
    WebhookId::parse(VECTOR_ID)
}

fn at_secs(secs: i64) -> UtcMillis {
    UtcMillis::from_millis(secs * 1000)
}

fn headers<'a>(timestamp: &'a str, signature: &'a str) -> SignedHeaders<'a> {
    SignedHeaders {
        id: VECTOR_ID,
        timestamp,
        signature,
    }
}

#[test]
fn signing_matches_the_official_vectors() {
    let timestamp = WebhookTimestamp::from_secs(VECTOR_TIMESTAMP);
    assert_eq!(
        standard_webhooks::sign(
            &vector_whsec().unwrap(),
            None,
            &vector_id().unwrap(),
            timestamp,
            VECTOR_BODY
        ),
        VECTOR_SIGNATURE
    );
    let rust_library = WebhookSecret::parse("whsec_C2FVsBQIhrscChlQIMV+b5sSYspob7oD").unwrap();
    assert_eq!(
        standard_webhooks::sign(
            &rust_library,
            None,
            &WebhookId::parse("msg_27UH4WbU6Z5A5EzD8u03UvzRbpk").unwrap(),
            WebhookTimestamp::from_secs(1_649_367_553),
            br#"{"email":"test@example.com","username":"test_user"}"#,
        ),
        "v1,tZ1I4/hDygAJgO5TYxiSd6Sd0kDW6hPenDe+bTa3Kkw="
    );
}

#[test]
fn verification_follows_the_official_scenarios() {
    let secret = vector_whsec().unwrap();
    let now = at_secs(VECTOR_TIMESTAMP);
    let ts = VECTOR_TIMESTAMP.to_string();
    let verify = |signature: &str| {
        standard_webhooks::verify(&secret, &headers(&ts, signature), VECTOR_BODY, now)
    };
    assert_eq!(verify(VECTOR_SIGNATURE), Ok(()), "valid signature is valid");
    assert_eq!(
        verify(FOREIGN_SIGNATURE),
        Err(VerifyError::NoMatch),
        "invalid"
    );
    assert_eq!(verify("v1,"), Err(VerifyError::NoMatch), "partial");
    assert_eq!(
        verify(&VECTOR_SIGNATURE[..8]),
        Err(VerifyError::NoMatch),
        "partial"
    );
    assert_eq!(verify(""), Err(VerifyError::NoMatch), "empty");
    let multi = format!(
        "{FOREIGN_SIGNATURE} {} {VECTOR_SIGNATURE} {FOREIGN_SIGNATURE}",
        FOREIGN_SIGNATURE.replacen("v1,", "v2,", 1)
    );
    assert_eq!(verify(&multi), Ok(()), "valid multi sig is valid");
    assert_eq!(
        verify(&format!("v1 {VECTOR_SIGNATURE}")),
        Ok(()),
        "entry without a comma followed by a valid signature"
    );
    assert_eq!(
        verify(&format!(",,, v1,not,base64  {VECTOR_SIGNATURE}")),
        Ok(()),
        "malformed entries followed by a valid signature"
    );
    assert_eq!(
        verify(&VECTOR_SIGNATURE.replacen("v1,", "v2,", 1)),
        Err(VerifyError::NoMatch),
        "a valid signature under another version"
    );
    assert_eq!(
        verify(&format!("{VECTOR_SIGNATURE},extra")),
        Err(VerifyError::NoMatch),
        "trailing data"
    );
}

#[test]
fn verification_enforces_a_five_minute_tolerance() {
    let secret = vector_whsec().unwrap();
    let ts = VECTOR_TIMESTAMP.to_string();
    let verify_at = |now: UtcMillis| {
        standard_webhooks::verify(&secret, &headers(&ts, VECTOR_SIGNATURE), VECTOR_BODY, now)
    };
    assert_eq!(verify_at(at_secs(VECTOR_TIMESTAMP + 300)), Ok(()));
    assert_eq!(
        verify_at(UtcMillis::from_millis(
            (VECTOR_TIMESTAMP + 300) * 1000 + 999
        )),
        Ok(())
    );
    assert_eq!(
        verify_at(at_secs(VECTOR_TIMESTAMP + 301)),
        Err(VerifyError::TooOld)
    );
    assert_eq!(verify_at(at_secs(VECTOR_TIMESTAMP - 300)), Ok(()));
    assert_eq!(
        verify_at(at_secs(VECTOR_TIMESTAMP - 301)),
        Err(VerifyError::TooNew)
    );
    assert_eq!(verify_at(at_secs(0)), Err(VerifyError::TooNew));
    assert_eq!(
        verify_at(UtcMillis::from_millis(i64::MAX)),
        Err(VerifyError::TooOld)
    );
    assert_eq!(
        verify_at(UtcMillis::from_millis(i64::MIN)),
        Err(VerifyError::TooNew)
    );
}

#[test]
fn verification_rejects_bad_timestamps_and_changed_fields() {
    let secret = vector_whsec().unwrap();
    let now = at_secs(VECTOR_TIMESTAMP);
    let verify = |headers: SignedHeaders<'_>, body: &[u8]| {
        standard_webhooks::verify(&secret, &headers, body, now)
    };
    for bad in [
        "",
        "hello",
        "1614265330.0",
        "1e9",
        "0x60365f72",
        "99999999999999999999",
    ] {
        assert_eq!(
            verify(headers(bad, VECTOR_SIGNATURE), VECTOR_BODY),
            Err(VerifyError::BadTimestamp),
            "{bad:?}"
        );
    }
    assert_eq!(
        verify(
            headers(&(VECTOR_TIMESTAMP + 1).to_string(), VECTOR_SIGNATURE),
            VECTOR_BODY
        ),
        Err(VerifyError::NoMatch),
        "the timestamp is signed"
    );
    let other_id = SignedHeaders {
        id: "msg_p5jXN8AQM9LWM0D4loKWxJel",
        timestamp: &VECTOR_TIMESTAMP.to_string(),
        signature: VECTOR_SIGNATURE,
    };
    assert_eq!(
        verify(other_id, VECTOR_BODY),
        Err(VerifyError::NoMatch),
        "the id is signed"
    );
    assert_eq!(
        verify(
            headers(&VECTOR_TIMESTAMP.to_string(), VECTOR_SIGNATURE),
            br#"{"test": 2432232315}"#
        ),
        Err(VerifyError::NoMatch),
        "the body is signed"
    );
    let other_secret = WebhookSecret::generate().unwrap();
    assert_eq!(
        standard_webhooks::verify(
            &other_secret,
            &headers(&VECTOR_TIMESTAMP.to_string(), VECTOR_SIGNATURE),
            VECTOR_BODY,
            now
        ),
        Err(VerifyError::NoMatch),
        "another secret"
    );
}

#[test]
fn webhook_timestamps_are_parsed_strictly() {
    let secret = vector_whsec().unwrap();
    let now = at_secs(VECTOR_TIMESTAMP);
    let verify = |timestamp: &str| {
        standard_webhooks::verify(
            &secret,
            &headers(timestamp, VECTOR_SIGNATURE),
            VECTOR_BODY,
            now,
        )
    };
    for bad in [
        "+1614265330",
        "01614265330",
        "001614265330",
        "-1614265330",
        " 1614265330",
        "1614265330 ",
        "1614265330\n",
        "1_614_265_330",
        "00",
        "-0",
        "+0",
        "\u{661}\u{666}\u{661}\u{664}",
    ] {
        assert_eq!(verify(bad), Err(VerifyError::BadTimestamp), "{bad:?}");
    }
    assert_eq!(
        verify("0"),
        Err(VerifyError::TooOld),
        "a bare zero is a timestamp"
    );
    assert_eq!(verify(&VECTOR_TIMESTAMP.to_string()), Ok(()));
}

#[test]
fn webhook_ids_are_visible_ascii_without_dots() {
    let longest = "x".repeat(WebhookId::MAX_LEN);
    let punctuation = "!\"#$%&'()*+,-/:;<=>?@[\\]^_`{|}~";
    for good in [VECTOR_ID, "a", "0", longest.as_str(), punctuation] {
        assert_eq!(WebhookId::parse(good).unwrap().as_str(), good);
    }
    let delivery = DeliveryId::from_uuid(Uuid::from_u128(FIXTURE_DESTINATION));
    assert_eq!(
        WebhookId::from(delivery).as_str(),
        "dlv_0190f0e4b9a87c3d8e2f000000000002"
    );
    let too_long = "x".repeat(WebhookId::MAX_LEN + 1);
    for bad in [
        "",
        ".",
        "msg.1",
        "msg_p5jXN8AQM9LWM0D4loKWxJek.",
        too_long.as_str(),
        "msg 1",
        " msg",
        "msg\t1",
        "msg\n",
        "msg\u{7f}",
        "msg\u{0}",
        "msg\u{e9}",
    ] {
        assert_eq!(WebhookId::parse(bad), Err(InvalidWebhookId), "{bad:?}");
    }
}

#[test]
fn verification_refuses_bad_webhook_ids_first() {
    let secret = vector_whsec().unwrap();
    let now = at_secs(VECTOR_TIMESTAMP);
    let ts = VECTOR_TIMESTAMP.to_string();
    let too_long = "x".repeat(WebhookId::MAX_LEN + 1);
    for bad in [
        "",
        "msg.1",
        too_long.as_str(),
        "msg 1",
        "msg\u{e9}",
        "msg\n",
    ] {
        for timestamp in [ts.as_str(), "not a timestamp"] {
            let received = SignedHeaders {
                id: bad,
                timestamp,
                signature: VECTOR_SIGNATURE,
            };
            assert_eq!(
                standard_webhooks::verify(&secret, &received, VECTOR_BODY, now),
                Err(VerifyError::BadId),
                "{bad:?} with timestamp {timestamp:?}"
            );
        }
    }
}

#[test]
fn signed_text_splits_one_way_only() {
    // A genuine message whose body starts with digits and a dot. Re-split, the same bytes would
    // read as id "msg.<ts>", the same timestamp and a shorter body: the id check refuses that.
    let secret = vector_whsec().unwrap();
    let ts = VECTOR_TIMESTAMP.to_string();
    let body = format!("{ts}.{{\"test\": 1}}");
    let signature = standard_webhooks::sign(
        &secret,
        None,
        &WebhookId::parse("msg").unwrap(),
        WebhookTimestamp::from_secs(VECTOR_TIMESTAMP),
        body.as_bytes(),
    );
    let now = at_secs(VECTOR_TIMESTAMP);
    let genuine = SignedHeaders {
        id: "msg",
        timestamp: &ts,
        signature: &signature,
    };
    assert_eq!(
        standard_webhooks::verify(&secret, &genuine, body.as_bytes(), now),
        Ok(())
    );
    let resplit_id = format!("msg.{ts}");
    let resplit = SignedHeaders {
        id: &resplit_id,
        timestamp: &ts,
        signature: &signature,
    };
    assert_eq!(
        standard_webhooks::verify(&secret, &resplit, br#"{"test": 1}"#, now),
        Err(VerifyError::BadId)
    );
}

#[test]
fn only_plausible_signature_entries_are_compared() {
    let secret = vector_whsec().unwrap();
    let now = at_secs(VECTOR_TIMESTAMP);
    let ts = VECTOR_TIMESTAMP.to_string();
    let verify = |signature: &str| {
        standard_webhooks::verify(&secret, &headers(&ts, signature), VECTOR_BODY, now)
    };
    let encoded = &VECTOR_SIGNATURE[3..];
    assert_eq!(
        verify(&format!("   {VECTOR_SIGNATURE}   ")),
        Ok(()),
        "empty entries"
    );
    let junk = "v2,x ".repeat(10_000);
    assert_eq!(
        verify(&format!("{junk}{VECTOR_SIGNATURE}")),
        Ok(()),
        "many junk entries"
    );
    for near_miss in [
        format!("V1,{encoded}"),
        format!("v1,,{encoded}"),
        format!("v1;{encoded}"),
        format!("v1,{encoded}="),
        format!("v1,{}", &encoded[..43]),
        format!("v1, {encoded}"),
        format!("v1,{encoded}\t"),
        format!("x\t{VECTOR_SIGNATURE}"),
        format!("v1,{}", encoded.to_lowercase()),
    ] {
        assert_eq!(
            verify(&near_miss),
            Err(VerifyError::NoMatch),
            "{near_miss:?}"
        );
    }
}

#[test]
fn rotation_signs_with_both_secrets() {
    let current = WebhookSecret::generate().unwrap();
    let previous = vector_whsec().unwrap();
    let timestamp = WebhookTimestamp::from_secs(VECTOR_TIMESTAMP);
    let header = standard_webhooks::sign(
        &current,
        Some(&previous),
        &vector_id().unwrap(),
        timestamp,
        VECTOR_BODY,
    );
    let alone = standard_webhooks::sign(
        &current,
        None,
        &vector_id().unwrap(),
        timestamp,
        VECTOR_BODY,
    );
    assert_eq!(header, format!("{alone} {VECTOR_SIGNATURE}"));
    let ts = timestamp.to_string();
    let now = at_secs(VECTOR_TIMESTAMP);
    for secret in [&current, &previous] {
        assert_eq!(
            standard_webhooks::verify(secret, &headers(&ts, &header), VECTOR_BODY, now),
            Ok(())
        );
    }
    let stranger = WebhookSecret::generate().unwrap();
    assert_eq!(
        standard_webhooks::verify(&stranger, &headers(&ts, &header), VECTOR_BODY, now),
        Err(VerifyError::NoMatch)
    );
}

#[test]
fn webhook_secrets_use_the_whsec_format() {
    let generated = WebhookSecret::generate().unwrap();
    let text = generated.expose_secret();
    assert!(text.starts_with("whsec_"));
    assert_eq!(text.len(), 6 + 44, "32 bytes in padded base64");
    let reparsed = WebhookSecret::parse(text).unwrap();
    let timestamp = WebhookTimestamp::from_secs(VECTOR_TIMESTAMP);
    assert_eq!(
        standard_webhooks::sign(
            &reparsed,
            None,
            &vector_id().unwrap(),
            timestamp,
            VECTOR_BODY
        ),
        standard_webhooks::sign(
            &generated,
            None,
            &vector_id().unwrap(),
            timestamp,
            VECTOR_BODY
        )
    );
    assert_ne!(WebhookSecret::generate().unwrap().expose_secret(), text);
    let a24 = "A".repeat(32);
    let a64 = format!("{}AA==", "A".repeat(84));
    for accepted in [format!("whsec_{a24}"), format!("whsec_{a64}")] {
        assert_eq!(
            WebhookSecret::parse(&accepted).unwrap().expose_secret(),
            accepted
        );
    }
}

#[test]
fn malformed_webhook_secrets_are_refused() {
    let body = &VECTOR_WHSEC[6..];
    let cases = [
        (String::new(), KeyFormatError::WrongPrefix),
        (body.to_owned(), KeyFormatError::WrongPrefix),
        (format!("WHSEC_{body}"), KeyFormatError::WrongPrefix),
        (format!("whsk_{body}"), KeyFormatError::WrongPrefix),
        ("whsec_".to_owned(), KeyFormatError::WrongLength),
        (
            format!("whsec_{}", "A".repeat(28)),
            KeyFormatError::WrongLength,
        ),
        (
            format!("whsec_{}=", "A".repeat(31)),
            KeyFormatError::WrongLength,
        ),
        (
            format!("whsec_{}", "A".repeat(88)),
            KeyFormatError::WrongLength,
        ),
        (
            format!("whsec_{}", "A".repeat(4000)),
            KeyFormatError::WrongLength,
        ),
        (
            format!("whsec_{}!", &body[..31]),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("whsec_{}-", &body[..31]),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("whsec_{}_", &body[..31]),
            KeyFormatError::BadEncoding,
        ),
        (
            format!("whsec_{}", &body[..31]),
            KeyFormatError::BadEncoding,
        ),
        (format!("whsec_{body} "), KeyFormatError::BadEncoding),
    ];
    for (text, expected) in &cases {
        assert_eq!(
            WebhookSecret::parse(text).err(),
            Some(*expected),
            "{text:?}"
        );
    }
}

#[test]
fn webhook_timestamps_are_whole_seconds() {
    let at = |millis| WebhookTimestamp::at(UtcMillis::from_millis(millis));
    assert_eq!(at(1_614_265_330_000).as_secs(), 1_614_265_330);
    assert_eq!(at(1_614_265_330_999).as_secs(), 1_614_265_330);
    assert_eq!(at(0).as_secs(), 0);
    assert_eq!(at(-1).as_secs(), -1, "rounds down before the epoch");
    assert_eq!(at(1_614_265_330_999).to_string(), "1614265330");
    assert_eq!(WebhookTimestamp::from_secs(-5).to_string(), "-5");
}

// --- Subkey bytes ------------------------------------------------------------------------------

/// Independent: HKDF-SHA256(master 0..=31, no salt, "polyzing/v1/secret-cipher"), 32 bytes.
const SECRET_CIPHER_SUBKEY: &str =
    "d63dc63ff03cc548174c915d026516bbe3a1eb688c6c0771bbb34658a72c4c05";
/// Independent: HKDF-SHA256(master 0..=31, no salt, "polyzing/v1/api-key-pepper"), 32 bytes.
const API_KEY_PEPPER_SUBKEY: &str =
    "5cd605dad4812b032b6843f5ab9f07ec112189d00c282dcce5b9bb2c7084fc60";

/// A subkey as a process that never saw the master key holds it.
fn subkey_from_hex(text: &str) -> Result<SecretBox<[u8; 32]>, std::num::ParseIntError> {
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&unhex(text)?);
    Ok(SecretBox::new(Box::new(bytes)))
}

#[test]
fn subkeys_match_an_independent_implementation() {
    let master = fixture_master().unwrap();
    assert_eq!(
        hex(master.secret_cipher_subkey().unwrap().expose_secret()),
        SECRET_CIPHER_SUBKEY
    );
    assert_eq!(
        hex(master.api_key_pepper_subkey().unwrap().expose_secret()),
        API_KEY_PEPPER_SUBKEY
    );
}

#[test]
fn subkeys_differ_per_label_and_per_master_key() {
    let master = fixture_master().unwrap();
    let other = MasterKey::generate().unwrap();
    let subkeys = [
        master.secret_cipher_subkey().unwrap(),
        master.api_key_pepper_subkey().unwrap(),
        other.secret_cipher_subkey().unwrap(),
        other.api_key_pepper_subkey().unwrap(),
    ];
    for (i, a) in subkeys.iter().enumerate() {
        assert_ne!(a.expose_secret(), master.expose_secret(), "subkey {i}");
        for b in &subkeys[i + 1..] {
            assert_ne!(a.expose_secret(), b.expose_secret(), "subkey {i}");
        }
    }
    assert_eq!(
        master.secret_cipher_subkey().unwrap().expose_secret(),
        subkeys[0].expose_secret(),
        "deterministic"
    );
}

#[test]
fn a_pepper_from_subkey_bytes_macs_like_the_master_key_pepper() {
    let master = fixture_master().unwrap();
    let key = ApiKey::parse(&fixture_api_key_text()).unwrap();
    let from_master = master.api_key_pepper().unwrap();
    let from_subkey = ApiKeyPepper::from_bytes(&master.api_key_pepper_subkey().unwrap());
    let from_stored = ApiKeyPepper::from_bytes(&subkey_from_hex(API_KEY_PEPPER_SUBKEY).unwrap());
    for pepper in [&from_master, &from_subkey, &from_stored] {
        assert_eq!(hex(key.mac(pepper).as_bytes()), FIXTURE_MAC);
    }
    let mac = key.mac(&from_master);
    assert_eq!(key.verify(&from_subkey, &mac), Verdict::Match);
    assert_eq!(
        key.verify(&from_master, &key.mac(&from_subkey)),
        Verdict::Match
    );
    let generated = ApiKey::generate().unwrap();
    assert_eq!(generated.mac(&from_subkey), generated.mac(&from_master));
    let wrong_label = ApiKeyPepper::from_bytes(&master.secret_cipher_subkey().unwrap());
    assert_eq!(key.verify(&wrong_label, &mac), Verdict::Mismatch);
}

#[test]
fn a_cipher_from_subkey_bytes_interoperates_with_the_master_key_cipher() {
    let master = fixture_master().unwrap();
    let from_master = master.secret_cipher().unwrap();
    let from_subkey = SecretCipher::from_bytes(&master.secret_cipher_subkey().unwrap()).unwrap();
    let from_stored =
        SecretCipher::from_bytes(&subkey_from_hex(SECRET_CIPHER_SUBKEY).unwrap()).unwrap();
    let fixture = SealedSecret::from_bytes(unhex(SEALED_FIXTURE).unwrap());
    for cipher in [&from_master, &from_subkey, &from_stored] {
        assert_eq!(
            cipher
                .open(fixture_context(), &fixture)
                .unwrap()
                .expose_secret(),
            PLAINTEXT
        );
    }
    for (sealer, opener) in [(&from_master, &from_subkey), (&from_subkey, &from_master)] {
        let sealed = sealer.seal(fixture_context(), PLAINTEXT).unwrap();
        assert_eq!(
            opener
                .open(fixture_context(), &sealed)
                .unwrap()
                .expose_secret(),
            PLAINTEXT
        );
    }
    let wrong_label = SecretCipher::from_bytes(&master.api_key_pepper_subkey().unwrap()).unwrap();
    assert_eq!(
        wrong_label.open(fixture_context(), &fixture).err(),
        Some(OpenError::Forged)
    );
}

#[test]
fn no_subkey_appears_in_debug_output() {
    let master = fixture_master().unwrap();
    let cipher_subkey = master.secret_cipher_subkey().unwrap();
    let pepper_subkey = master.api_key_pepper_subkey().unwrap();
    let secrets = [
        SECRET_CIPHER_SUBKEY.to_owned(),
        API_KEY_PEPPER_SUBKEY.to_owned(),
        format!("{:?}", cipher_subkey.expose_secret()),
        format!("{:?}", pepper_subkey.expose_secret()),
        hex(master.expose_secret()),
    ];
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
    assert_redacted(&cipher_subkey, &secrets);
    assert_redacted(&pepper_subkey, &secrets);
    assert_redacted(&SecretCipher::from_bytes(&cipher_subkey).unwrap(), &secrets);
    assert_redacted(&ApiKeyPepper::from_bytes(&pepper_subkey), &secrets);
}

// --- Debug output --------------------------------------------------------------------------

/// Asserts the `Debug` output of `value` contains none of `secrets` and says it was redacted.
fn assert_redacted(value: &impl std::fmt::Debug, secrets: &[&str]) {
    let debug = format!("{value:?} {value:#?}");
    for secret in secrets {
        assert!(!debug.contains(secret), "{debug} leaks {secret}");
    }
    assert!(debug.contains("REDACTED"), "{debug}");
}

#[test]
fn no_secret_appears_in_any_debug_output() {
    let master = fixture_master().unwrap();
    let master_hex = hex(master.expose_secret());
    let master_bytes = format!("{:?}", master.expose_secret());
    assert_redacted(&master, &[&master_hex, &master_bytes, "31"]);

    let cipher = master.secret_cipher().unwrap();
    assert_redacted(&cipher, &[&master_hex]);
    let pepper = master.api_key_pepper().unwrap();
    assert_redacted(&pepper, &[&master_hex]);

    let key = ApiKey::parse(&fixture_api_key_text()).unwrap();
    assert_redacted(&key, &[FIXTURE_SECRET_PART, &fixture_api_key_text()]);
    let mac = key.mac(&pepper);
    assert_redacted(&mac, &[FIXTURE_MAC, &format!("{:?}", mac.as_bytes())]);

    let session = SessionToken::parse(FIXTURE_TOKEN).unwrap();
    assert_redacted(&session, &[FIXTURE_TOKEN]);
    let session_hash = session.hash();
    assert_redacted(
        &session_hash,
        &[
            FIXTURE_TOKEN_SHA256,
            &format!("{:?}", session_hash.as_bytes()),
        ],
    );
    let setup = SetupToken::generate().unwrap();
    let setup_text = setup.expose_secret().to_owned();
    assert_redacted(&setup, &[&setup_text]);

    let hash = PasswordHash::parse(REFERENCE_PHC).unwrap();
    assert_redacted(
        &hash,
        &[REFERENCE_PHC, "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"],
    );

    let whsec = vector_whsec().unwrap();
    assert_redacted(&whsec, &[VECTOR_WHSEC, &VECTOR_WHSEC[6..]]);
    let received = headers("1614265330", VECTOR_SIGNATURE);
    assert_redacted(
        &received,
        &[&VECTOR_SIGNATURE[3..], &VECTOR_SIGNATURE[3..20]],
    );
    let received_debug = format!("{received:?}");
    assert!(received_debug.contains(VECTOR_ID), "{received_debug}");

    let opened = cipher
        .open(
            fixture_context(),
            &SealedSecret::from_bytes(unhex(SEALED_FIXTURE).unwrap()),
        )
        .unwrap();
    assert_redacted(&opened, &["example.com", &format!("{:?}", PLAINTEXT)]);
    let sealed = SealedSecret::from_bytes(unhex(SEALED_FIXTURE).unwrap());
    let sealed_debug = format!("{sealed:?}");
    assert!(
        !sealed_debug.contains(&SEALED_FIXTURE[2..20]),
        "{sealed_debug}"
    );
    assert!(sealed_debug.contains("63 bytes"), "{sealed_debug}");

    let errors = [
        format!(
            "{:?}",
            ApiKey::parse(&format!("{}+", &fixture_api_key_text()[..63])).err()
        ),
        format!("{:?}", SessionToken::parse(&FIXTURE_TOKEN[..42]).err()),
        format!("{:?}", WebhookSecret::parse(&VECTOR_WHSEC[..37]).err()),
        format!("{:?}", PasswordHash::parse(&REFERENCE_PHC[..60]).err()),
    ];
    for error in errors {
        for secret in [
            &FIXTURE_SECRET_PART[..20],
            &FIXTURE_TOKEN[..20],
            &VECTOR_WHSEC[6..26],
        ] {
            assert!(!error.contains(secret), "{error} leaks input");
        }
    }
}
