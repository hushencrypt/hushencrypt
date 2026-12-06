//! Post-quantum [age](https://age-encryption.org/v1) encryption, and the `.encrypt` file format.
//! This is the only module that calls into the [`age`](https://crates.io/crates/age) crate
//! ([rage](https://github.com/str4d/rage)).
//!
//! A `.encrypt` file is one ASCII line followed by a standard [age](https://age-encryption.org/v1) file:
//!
//! ```text
//! hushencrypt v1 recipients-sha256=<64 hex digits>
//! <age file, binary>
//! ```
//!
//! The digest is SHA-256 over the recipients' public keys, sorted, each followed by `\n`.
//! It lets hush check, without any key, that a file was sealed to exactly the recipients
//! listed in `encrypt.toml`. [`age`](https://crates.io/crates/age) output is randomised, so callers compare plaintext.

use std::fmt;
use std::io::{Read, Write};
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use sha2::{Digest, Sha256};

use crate::error::Error;

/// A post-quantum [age](https://age-encryption.org/v1) identity. Debug output is redacted so a log cannot pick up the secret.
pub struct Identity {
    inner: age::pq::Identity,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity([redacted])")
    }
}

impl Identity {
    /// Generates a new post-quantum identity.
    pub fn generate() -> Self {
        Self {
            inner: age::pq::Identity::generate(),
        }
    }

    /// Parses an identity file. Blank lines and `#` comments are ignored.
    pub fn from_file_text(text: &str) -> Result<Self, Error> {
        let mut found: Option<age::pq::Identity> = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if found.is_some() {
                return Err(Error::Message(
                    "identity file contains more than one key".into(),
                ));
            }
            let identity = age::pq::Identity::from_str(line).map_err(|_| {
                Error::Message("identity file is not a post-quantum age key".into())
            })?;
            found = Some(identity);
        }
        found
            .map(|inner| Self { inner })
            .ok_or_else(|| Error::Message("identity file contains no key".into()))
    }

    /// File text for `identity.txt`. The result is the secret; callers must not log it.
    pub fn to_file_text(&self) -> String {
        let secret = self.inner.to_string();
        format!(
            "# hushencrypt identity: the private key for this machine. Keep an offline backup; this file must never be committed or uploaded.\n{}\n",
            secret.expose_secret()
        )
    }

    /// The public recipient key for this identity.
    pub fn public_key(&self) -> String {
        self.inner.to_public().to_string()
    }
}

/// A post-quantum [age](https://age-encryption.org/v1) recipient. Only these keys are accepted; classic x25519 keys are rejected.
#[derive(Clone)]
pub struct Recipient {
    inner: age::pq::Recipient,
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Recipient({})", self.inner)
    }
}

impl Recipient {
    /// Parses a public key. The supplied string is not included in errors, in case it is a secret.
    pub fn parse(key: &str) -> Result<Self, Error> {
        let key = key.trim();
        age::pq::Recipient::from_str(key)
            .map(|inner| Self { inner })
            .map_err(|_| {
                Error::Message(
                    "key is not a post-quantum age recipient (expected an age1pq... key)".into(),
                )
            })
    }

    /// The canonical public key string.
    pub fn to_public_string(&self) -> String {
        self.inner.to_string()
    }
}

/// Start of the first line of every `.encrypt` file.
const HEADER_PREFIX: &str = "hushencrypt v1 recipients-sha256=";

/// The digest written in a `.encrypt` header for this set of public keys.
pub fn recipients_digest<S: AsRef<str>>(keys: &[S]) -> String {
    let mut sorted: Vec<&str> = keys.iter().map(AsRef::as_ref).collect();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    for key in sorted {
        hasher.update(key.as_bytes());
        hasher.update(b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The recipients digest in a `.encrypt` file's header, or `None` when the header is missing or malformed.
pub fn sealed_for(file: &[u8]) -> Option<&str> {
    let (digest, _) = split_header(file)?;
    Some(digest)
}

/// Encrypts `plaintext` to every recipient and returns a complete `.encrypt` file.
///
/// [`age`](https://crates.io/crates/age) seals with a fresh nonce, so two calls on the same bytes do not match.
pub fn seal(plaintext: &[u8], recipients: &[Recipient]) -> Result<Vec<u8>, Error> {
    if recipients.is_empty() {
        return Err(Error::Message("no recipients".into()));
    }
    let keys: Vec<String> = recipients.iter().map(Recipient::to_public_string).collect();
    let mut file = format!("{HEADER_PREFIX}{}\n", recipients_digest(&keys)).into_bytes();
    let encryptor = age::Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| &recipient.inner as &dyn age::Recipient),
    )
    .map_err(encrypt_failed)?;
    let mut writer = encryptor.wrap_output(&mut file).map_err(encrypt_failed)?;
    writer.write_all(plaintext).map_err(encrypt_failed)?;
    writer.finish().map_err(encrypt_failed)?;
    Ok(file)
}

/// Decrypts a `.encrypt` file with `identity`.
pub fn open(file: &[u8], identity: &Identity) -> Result<Vec<u8>, Error> {
    let (_, age_file) = split_header(file).ok_or(Error::BadCiphertext(
        "it does not start with a hushencrypt header",
    ))?;
    let decryptor = age::Decryptor::new(age_file)
        .map_err(|_| Error::BadCiphertext("it is not a valid age file"))?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity.inner as &dyn age::Identity))
        .map_err(|err| match err {
            age::DecryptError::NoMatchingKeys => Error::NotForThisKey,
            _ => Error::BadCiphertext("it could not be decrypted"),
        })?;
    let mut plain = Vec::new();
    reader
        .read_to_end(&mut plain)
        .map_err(|_| Error::BadCiphertext("it is damaged"))?;
    Ok(plain)
}

/// Splits a `.encrypt` file into the header's digest and the [age](https://age-encryption.org/v1) file that follows.
/// How many recipient stanzas the age header of a `.encrypt` file holds, or `None` when the
/// header is malformed or does not end within `file`. [age](https://age-encryption.org/v1) may add a "grease" stanza that
/// no key opens, so those are not counted.
pub fn recipient_stanzas(file: &[u8]) -> Option<usize> {
    let (_, age_file) = split_header(file)?;
    let mut lines = age_file.split(|&byte| byte == b'\n');
    if lines.next()? != b"age-encryption.org/v1" {
        return None;
    }
    let mut count = 0;
    for line in lines {
        if line.starts_with(b"--- ") {
            return Some(count);
        }
        if let Some(stanza) = line.strip_prefix(b"-> ") {
            let kind = stanza
                .split(|&byte| byte == b' ')
                .next()
                .unwrap_or_default();
            if !kind.ends_with(b"-grease") {
                count += 1;
            }
        }
    }
    None
}

fn split_header(file: &[u8]) -> Option<(&str, &[u8])> {
    let end = file.iter().position(|&byte| byte == b'\n')?;
    let line = std::str::from_utf8(&file[..end]).ok()?;
    let digest = line.strip_prefix(HEADER_PREFIX)?;
    let well_formed = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    well_formed.then_some((digest, &file[end + 1..]))
}

// The age error is dropped on purpose, so the message is fixed and can never carry file bytes.
fn encrypt_failed<E>(_: E) -> Error {
    Error::Message("could not encrypt".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_a_second_recipient_can_open_the_same_file() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let recipients = vec![
            Recipient::parse(&alice.public_key()).unwrap(),
            Recipient::parse(&bob.public_key()).unwrap(),
        ];
        let plaintext = b"database password = EXAMPLE_NOT_A_REAL_SECRET";
        let ciphertext = seal(plaintext, &recipients).unwrap();
        assert_eq!(open(&ciphertext, &alice).unwrap(), plaintext);
        assert_eq!(open(&ciphertext, &bob).unwrap(), plaintext);
        assert_eq!(recipient_stanzas(&ciphertext), Some(2));
        let one = seal(plaintext, &recipients[..1]).unwrap();
        assert_eq!(recipient_stanzas(&one), Some(1));
        // A header cut short is not counted.
        assert_eq!(recipient_stanzas(&ciphertext[..200]), None);
    }

    #[test]
    fn ciphertext_is_randomised_and_does_not_contain_the_plaintext() {
        let identity = Identity::generate();
        let recipients = vec![Recipient::parse(&identity.public_key()).unwrap()];
        let plaintext = b"unique-plaintext-value-EXAMPLE_NOT_A_REAL_SECRET-0123456789";
        let first = seal(plaintext, &recipients).unwrap();
        let second = seal(plaintext, &recipients).unwrap();
        assert_ne!(first, second);
        assert!(
            !first
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
        assert_eq!(open(&first, &identity).unwrap(), plaintext);
    }

    #[test]
    fn the_wrong_key_fails_without_echoing_plaintext() {
        let owner = Identity::generate();
        let stranger = Identity::generate();
        let recipients = vec![Recipient::parse(&owner.public_key()).unwrap()];
        let plaintext = b"super-secret-plaintext";
        let ciphertext = seal(plaintext, &recipients).unwrap();
        let err = open(&ciphertext, &stranger).unwrap_err();
        assert!(matches!(err, Error::NotForThisKey));
        assert!(!err.to_string().contains("super-secret"));
    }

    #[test]
    fn a_classic_looking_key_is_rejected() {
        let err =
            Recipient::parse("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsq9q2yq")
                .unwrap_err();
        assert!(err.to_string().contains("post-quantum"));
        assert!(!err.to_string().contains("age1qqq"));
    }

    #[test]
    fn identity_file_round_trip_skips_the_comment() {
        let identity = Identity::generate();
        let text = identity.to_file_text();
        assert!(text.starts_with('#'));
        let loaded = Identity::from_file_text(&text).unwrap();
        assert_eq!(loaded.public_key(), identity.public_key());
        let debug = format!("{identity:?}");
        assert!(!debug.contains("AGE-SECRET-KEY"));
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let identity = Identity::generate();
        let recipients = vec![Recipient::parse(&identity.public_key()).unwrap()];
        let ciphertext = seal(b"", &recipients).unwrap();
        assert_eq!(open(&ciphertext, &identity).unwrap(), b"");
    }

    #[test]
    fn the_header_names_the_recipient_set_in_any_order() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let a = Recipient::parse(&alice.public_key()).unwrap();
        let b = Recipient::parse(&bob.public_key()).unwrap();
        let file = seal(b"x", &[a.clone(), b.clone()]).unwrap();
        let expected = recipients_digest(&[bob.public_key(), alice.public_key()]);
        assert_eq!(sealed_for(&file), Some(expected.as_str()));
        assert_ne!(
            sealed_for(&file),
            Some(recipients_digest(&[alice.public_key()]).as_str())
        );
        assert!(file.starts_with(b"hushencrypt v1 recipients-sha256="));
    }

    #[test]
    fn a_file_without_a_valid_header_or_age_body_is_named_as_damaged() {
        let identity = Identity::generate();
        let recipients = vec![Recipient::parse(&identity.public_key()).unwrap()];
        let good = seal(b"x", &recipients).unwrap();
        let body_only = &good[good.iter().position(|&b| b == b'\n').unwrap() + 1..];
        assert!(matches!(
            open(body_only, &identity),
            Err(Error::BadCiphertext(_))
        ));
        assert!(sealed_for(body_only).is_none());
        let mut truncated = good.clone();
        truncated.truncate(good.len() - 10);
        assert!(matches!(
            open(&truncated, &identity),
            Err(Error::BadCiphertext(_))
        ));
        assert!(matches!(
            open(b"not age\n", &identity),
            Err(Error::BadCiphertext(_))
        ));
    }
}
