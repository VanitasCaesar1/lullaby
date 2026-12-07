//! Envelope encryption for secrets stored in the database (Phase 4 item 8).
//!
//! A [`SecretBox`] holds the master keys from `SECRETS_MASTER_KEYS`, a comma-separated list of
//! `kid:base64(32 bytes)` entries. The first entry is the active key: every new value is
//! encrypted under it. Every listed key can decrypt, so a rotation is: put the new key first,
//! keep the old one listed, run `POST /admin/secrets/rotate`, check `GET /admin/secrets/status`
//! reports no stragglers, then drop the old key from the list.
//!
//! Blob format (one text value, safe in a TEXT column or as a JSON string):
//!
//! ```text
//! v1.<kid>.<nonce>.<ciphertext+tag>
//! ```
//!
//! `kid` is 1 to 32 characters of `A-Za-z0-9_-`; `nonce` (random 96 bits per value) and
//! `ciphertext+tag` are unpadded URL-safe base64. The cipher is AES-256-GCM. The caller passes
//! the row's purpose as the associated data (`totp_secret:<user_id>`), so a blob copied to
//! another row or column no longer authenticates.
//!
//! Values that do not start with `v1.` are legacy plaintext: [`SecretBox::decrypt`] returns them
//! unchanged, so rows written before the migration keep working until a rotation rewrites them.
//! With no keys configured ([`SecretBox::disabled`]) every value passes through unchanged and
//! `Config::validate_for_production` reports the missing variable.
//!
//! Random 96-bit nonces are safe for up to about 2^32 values per key; this table set holds
//! millions at most, so rotate keys on a schedule rather than for volume.
//!
//! Key material is never logged: `Debug` prints key ids only and error values carry no key
//! bytes.

use std::fmt;

use aes_gcm::aead::{Aead, Nonce, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;

/// Lowercase hex SHA-256 of `s`'s UTF-8 bytes. The same output as Postgres
/// `encode(sha256(convert_to(s, 'UTF8')), 'hex')`, so SQL can hash a one-time code the same way
/// (`authorization_codes.code`, `email_verifications.token`, `device_codes.device_code`).
///
/// The rule for store methods: a value that came from a client is hashed inside the store; a
/// value read back from the database is already a hash and is passed through, in a method named
/// `*_by_hash`. An unkeyed hash is enough for these values because each is a random,
/// high-entropy, short-lived string; it is not a way to store anything guessable.
pub fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Environment variable holding the key list.
pub const ENV_VAR: &str = "SECRETS_MASTER_KEYS";

/// Version tag every blob starts with.
const PREFIX: &str = "v1.";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const MAX_KID_LEN: usize = 32;

/// JSON object keys whose string values are encrypted inside `organizations.sso_config`.
/// (`idp_certificate` is public and stays readable.)
pub const SSO_SECRET_KEYS: &[&str] = &[
    "client_secret",
    "private_key",
    "sp_private_key",
    "signing_key",
    "secret",
    "password",
];

/// Why a key list could not be parsed or a value could not be sealed or opened. Messages name
/// the position of a bad entry, never its content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("entry {0} is not of the form kid:base64key")]
    MalformedEntry(usize),
    #[error("entry {0} has a key id that is not 1 to 32 characters of A-Za-z0-9_-")]
    BadKid(usize),
    #[error("entry {0} repeats the key id of an earlier entry")]
    DuplicateKid(usize),
    #[error("entry {0} is not base64 of exactly 32 bytes")]
    BadKey(usize),
    #[error("value is not a well-formed encrypted blob")]
    MalformedBlob,
    #[error("value is encrypted under key id {0}, which is not in SECRETS_MASTER_KEYS")]
    UnknownKid(String),
    #[error("value is encrypted but SECRETS_MASTER_KEYS is not set")]
    Disabled,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong key or associated data, or the value was altered)")]
    Decrypt,
}

struct KeyEntry {
    kid: String,
    cipher: Aes256Gcm,
}

/// The configured master keys. Cheap to share behind an `Arc`.
#[derive(Default)]
pub struct SecretBox {
    /// First entry is the active key.
    keys: Vec<KeyEntry>,
}

impl fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBox")
            .field("active", &self.active_kid())
            .field("kids", &self.kids())
            .finish()
    }
}

fn valid_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= MAX_KID_LEN
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn decode_key(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(text).ok())
        .filter(|bytes| bytes.len() == KEY_LEN)
}

impl SecretBox {
    /// No keys: values pass through unchanged. Used when `SECRETS_MASTER_KEYS` is unset (the
    /// production check reports that) and by tests that do not care.
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Parse a `kid:base64key,kid2:base64key2` list. The first entry is the active key.
    /// A blank list is [`SecretBox::disabled`].
    pub fn parse(spec: &str) -> Result<Self, CryptoError> {
        if spec.trim().is_empty() {
            return Ok(Self::disabled());
        }
        let mut keys: Vec<KeyEntry> = Vec::new();
        for (i, entry) in spec.split(',').enumerate() {
            let (kid, key_b64) = entry
                .split_once(':')
                .ok_or(CryptoError::MalformedEntry(i))?;
            let kid = kid.trim();
            if !valid_kid(kid) {
                return Err(CryptoError::BadKid(i));
            }
            if keys.iter().any(|k| k.kid == kid) {
                return Err(CryptoError::DuplicateKid(i));
            }
            let mut bytes = decode_key(key_b64).ok_or(CryptoError::BadKey(i))?;
            let cipher = Aes256Gcm::new_from_slice(&bytes).map_err(|_| CryptoError::BadKey(i));
            bytes.fill(0);
            keys.push(KeyEntry {
                kid: kid.to_string(),
                cipher: cipher?,
            });
        }
        Ok(Self { keys })
    }

    /// Read `SECRETS_MASTER_KEYS` from the process environment. Unset or blank is
    /// [`SecretBox::disabled`]; set but malformed is an error (never a silent downgrade).
    pub fn from_env() -> Result<Self, CryptoError> {
        match std::env::var(ENV_VAR) {
            Ok(spec) => Self::parse(&spec),
            Err(_) => Ok(Self::disabled()),
        }
    }

    /// True when at least one key is configured.
    pub fn is_enabled(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Id of the key new values are encrypted under.
    pub fn active_kid(&self) -> Option<&str> {
        self.keys.first().map(|k| k.kid.as_str())
    }

    /// Every listed key id, active first.
    pub fn kids(&self) -> Vec<&str> {
        self.keys.iter().map(|k| k.kid.as_str()).collect()
    }

    /// True when `value` has the `v1.<kid>.<nonce>.<data>` shape. Anything else is treated as
    /// legacy plaintext.
    pub fn is_encrypted(value: &str) -> bool {
        Self::split_blob(value).is_some()
    }

    /// The key id a blob was encrypted under, `None` for plaintext.
    pub fn blob_kid(value: &str) -> Option<&str> {
        Self::split_blob(value).map(|(kid, _, _)| kid)
    }

    fn split_blob(value: &str) -> Option<(&str, &str, &str)> {
        let rest = value.strip_prefix(PREFIX)?;
        let mut parts = rest.split('.');
        let (kid, nonce, data) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || !valid_kid(kid) || nonce.is_empty() || data.is_empty() {
            return None;
        }
        Some((kid, nonce, data))
    }

    /// Encrypt `plaintext` under the active key, bound to `aad`. Passes the value through when
    /// no keys are configured.
    pub fn encrypt(&self, plaintext: &str, aad: &str) -> Result<String, CryptoError> {
        let Some(active) = self.keys.first() else {
            return Ok(plaintext.to_string());
        };
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::<Aes256Gcm>::from(nonce_bytes);
        let sealed = active
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        Ok(format!(
            "{PREFIX}{}.{}.{}",
            active.kid,
            URL_SAFE_NO_PAD.encode(nonce_bytes),
            URL_SAFE_NO_PAD.encode(sealed)
        ))
    }

    /// Decrypt a blob with whichever listed key it names. A value that is not a blob (legacy
    /// plaintext) is returned unchanged. A blob with no keys configured, an unlisted key id, a
    /// different `aad` or any alteration is an error.
    pub fn decrypt(&self, value: &str, aad: &str) -> Result<String, CryptoError> {
        let Some((kid, nonce_b64, data_b64)) = Self::split_blob(value) else {
            return Ok(value.to_string());
        };
        if self.keys.is_empty() {
            return Err(CryptoError::Disabled);
        }
        let key = self
            .keys
            .iter()
            .find(|k| k.kid == kid)
            .ok_or_else(|| CryptoError::UnknownKid(kid.to_string()))?;
        let nonce_bytes: [u8; NONCE_LEN] = URL_SAFE_NO_PAD
            .decode(nonce_b64)
            .map_err(|_| CryptoError::MalformedBlob)?
            .try_into()
            .map_err(|_| CryptoError::MalformedBlob)?;
        let data = URL_SAFE_NO_PAD
            .decode(data_b64)
            .map_err(|_| CryptoError::MalformedBlob)?;
        let nonce = Nonce::<Aes256Gcm>::from(nonce_bytes);
        let plain = key
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &data,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        String::from_utf8(plain).map_err(|_| CryptoError::Decrypt)
    }

    /// True when `value` should be rewritten by a rotation: plaintext, or encrypted under a key
    /// other than the active one. Always false with no keys configured.
    pub fn needs_rotation(&self, value: &str) -> bool {
        match self.active_kid() {
            None => false,
            Some(active) => Self::blob_kid(value) != Some(active),
        }
    }

    /// Re-encrypt under the active key. A blob already under it is returned unchanged;
    /// plaintext is encrypted; with no keys configured the value passes through.
    pub fn rotate(&self, value: &str, aad: &str) -> Result<String, CryptoError> {
        if !self.needs_rotation(value) {
            return Ok(value.to_string());
        }
        let plain = self.decrypt(value, aad)?;
        self.encrypt(&plain, aad)
    }

    // ---- secrets inside a JSON document (organizations.sso_config) ----

    /// Encrypt every non-empty string under a key of [`SSO_SECRET_KEYS`], at any depth. The
    /// associated data is `<aad_prefix>:<key>`. Already-encrypted values are left alone.
    pub fn seal_json(&self, doc: &mut Value, aad_prefix: &str) -> Result<(), CryptoError> {
        self.map_json_secrets(doc, aad_prefix, &mut |value, aad| {
            if Self::is_encrypted(value) {
                Ok(None)
            } else {
                self.encrypt(value, aad).map(Some)
            }
        })
    }

    /// Inverse of [`SecretBox::seal_json`]; plaintext values stay as they are.
    pub fn open_json(&self, doc: &mut Value, aad_prefix: &str) -> Result<(), CryptoError> {
        self.map_json_secrets(doc, aad_prefix, &mut |value, aad| {
            if Self::is_encrypted(value) {
                self.decrypt(value, aad).map(Some)
            } else {
                Ok(None)
            }
        })
    }

    /// Re-encrypt every secret in the document under the active key. Returns whether anything
    /// changed.
    pub fn rotate_json(&self, doc: &mut Value, aad_prefix: &str) -> Result<bool, CryptoError> {
        let mut changed = false;
        self.map_json_secrets(doc, aad_prefix, &mut |value, aad| {
            if self.needs_rotation(value) {
                changed = true;
                self.rotate(value, aad).map(Some)
            } else {
                Ok(None)
            }
        })?;
        Ok(changed)
    }

    /// Counts of the document's secrets: `(all, plaintext, under another key id)`.
    pub fn json_secret_counts(&self, doc: &Value) -> (usize, usize, usize) {
        let mut counts = (0, 0, 0);
        visit_json_secrets(doc, &mut |value| {
            counts.0 += 1;
            if !Self::is_encrypted(value) {
                counts.1 += 1;
            } else if self.needs_rotation(value) {
                counts.2 += 1;
            }
        });
        counts
    }

    fn map_json_secrets(
        &self,
        doc: &mut Value,
        aad_prefix: &str,
        f: &mut SecretVisitor<'_>,
    ) -> Result<(), CryptoError> {
        match doc {
            Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    if SSO_SECRET_KEYS.contains(&key.as_str()) {
                        if let Value::String(s) = child {
                            if s.is_empty() {
                                continue;
                            }
                            let aad = format!("{aad_prefix}:{key}");
                            if let Some(new) = f(s, &aad)? {
                                *s = new;
                            }
                            continue;
                        }
                    }
                    self.map_json_secrets(child, aad_prefix, f)?;
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.map_json_secrets(item, aad_prefix, f)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Called with a secret value and its associated data; `Some` replaces the value.
type SecretVisitor<'a> = dyn FnMut(&str, &str) -> Result<Option<String>, CryptoError> + 'a;

fn visit_json_secrets(doc: &Value, f: &mut dyn FnMut(&str)) {
    match doc {
        Value::Object(map) => {
            for (key, child) in map {
                match child {
                    Value::String(s) if SSO_SECRET_KEYS.contains(&key.as_str()) => {
                        if !s.is_empty() {
                            f(s);
                        }
                    }
                    _ => visit_json_secrets(child, f),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|i| visit_json_secrets(i, f)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Fixed, public, test-only keys. Never used outside tests.
    const K1: &str = "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const K2: &str = "k2:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

    #[test]
    fn sha256_hex_matches_the_known_vectors() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Multi-byte input is hashed as UTF-8, as Postgres `convert_to(s, 'UTF8')` does.
        assert_eq!(sha256_hex("é").len(), 64);
    }

    fn boxed(spec: &str) -> SecretBox {
        SecretBox::parse(spec).expect("test key list parses")
    }

    #[test]
    fn round_trip() {
        let b = boxed(K1);
        let blob = b.encrypt("JBSWY3DPEHPK3PXP", "totp_secret:u1").unwrap();
        assert!(blob.starts_with("v1.k1."), "{blob}");
        assert!(SecretBox::is_encrypted(&blob));
        assert!(!blob.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            b.decrypt(&blob, "totp_secret:u1").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn nonce_is_random_per_value() {
        let b = boxed(K1);
        assert_ne!(b.encrypt("x", "a").unwrap(), b.encrypt("x", "a").unwrap());
    }

    #[test]
    fn wrong_aad_fails() {
        let b = boxed(K1);
        let blob = b.encrypt("secret", "totp_secret:u1").unwrap();
        assert_eq!(
            b.decrypt(&blob, "totp_secret:u2"),
            Err(CryptoError::Decrypt)
        );
        assert_eq!(
            b.decrypt(&blob, "backup_codes:u1"),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn wrong_key_fails() {
        let blob = boxed(K1).encrypt("secret", "a").unwrap();
        // Same kid, different key bytes.
        let other = boxed("k1:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=");
        assert_eq!(other.decrypt(&blob, "a"), Err(CryptoError::Decrypt));
        // Key id not listed at all.
        let unlisted = boxed(K2);
        assert_eq!(
            unlisted.decrypt(&blob, "a"),
            Err(CryptoError::UnknownKid("k1".into()))
        );
    }

    #[test]
    fn tampering_is_detected() {
        let b = boxed(K1);
        let blob = b.encrypt("secret", "a").unwrap();
        let mut parts: Vec<String> = blob.split('.').map(str::to_string).collect();
        let last = parts.len() - 1;
        let flipped = if parts[last].starts_with('A') {
            'B'
        } else {
            'A'
        };
        parts[last].replace_range(0..1, &flipped.to_string());
        assert_eq!(b.decrypt(&parts.join("."), "a"), Err(CryptoError::Decrypt));
    }

    #[test]
    fn legacy_plaintext_passes_through() {
        let b = boxed(K1);
        assert!(!SecretBox::is_encrypted("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            b.decrypt("JBSWY3DPEHPK3PXP", "a").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(b.decrypt("whsec_abc.def", "a").unwrap(), "whsec_abc.def");
        assert!(!SecretBox::is_encrypted("v1.only.three"));
        assert!(!SecretBox::is_encrypted("v1..x.y"));
    }

    #[test]
    fn decrypt_accepts_every_listed_key() {
        let old = boxed(K2).encrypt("s", "a").unwrap();
        let both = boxed(&format!("{K1},{K2}"));
        assert_eq!(both.active_kid(), Some("k1"));
        assert_eq!(both.decrypt(&old, "a").unwrap(), "s");
    }

    #[test]
    fn rotation_changes_the_kid() {
        let old = boxed(K2).encrypt("s", "a").unwrap();
        assert_eq!(SecretBox::blob_kid(&old), Some("k2"));
        let both = boxed(&format!("{K1},{K2}"));
        assert!(both.needs_rotation(&old));
        let new = both.rotate(&old, "a").unwrap();
        assert_eq!(SecretBox::blob_kid(&new), Some("k1"));
        assert_eq!(both.decrypt(&new, "a").unwrap(), "s");
        assert!(!both.needs_rotation(&new));
        // Already current: unchanged, not re-encrypted.
        assert_eq!(both.rotate(&new, "a").unwrap(), new);
        // Plaintext is encrypted by a rotation.
        let from_plain = both.rotate("plain", "a").unwrap();
        assert_eq!(SecretBox::blob_kid(&from_plain), Some("k1"));
        // The new key alone can read it once k2 is dropped.
        assert_eq!(boxed(K1).decrypt(&new, "a").unwrap(), "s");
    }

    #[test]
    fn debug_prints_no_key_bytes() {
        let b = boxed(&format!("{K1},{K2}"));
        let dbg = format!("{b:?}");
        assert!(dbg.contains("k1") && dbg.contains("k2"), "{dbg}");
        for needle in ["AAECAwQ", "ICEiIyQ", "Aes256", "cipher"] {
            assert!(!dbg.contains(needle), "{dbg}");
        }
    }

    #[test]
    fn disabled_passes_values_through() {
        let b = SecretBox::disabled();
        assert!(!b.is_enabled());
        assert_eq!(b.active_kid(), None);
        assert_eq!(b.encrypt("s", "a").unwrap(), "s");
        assert_eq!(b.decrypt("s", "a").unwrap(), "s");
        assert_eq!(b.rotate("s", "a").unwrap(), "s");
        assert!(!b.needs_rotation("s"));
        // An encrypted value cannot be read without keys.
        let blob = boxed(K1).encrypt("s", "a").unwrap();
        assert_eq!(b.decrypt(&blob, "a"), Err(CryptoError::Disabled));
        assert!(!SecretBox::parse("  ").unwrap().is_enabled());
    }

    #[test]
    fn parse_rejects_bad_lists_without_echoing_them() {
        for (spec, want) in [
            ("nocolon", CryptoError::MalformedEntry(0)),
            (&format!("{K1},bad"), CryptoError::MalformedEntry(1)),
            (
                "k.1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                CryptoError::BadKid(0),
            ),
            (
                ":AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                CryptoError::BadKid(0),
            ),
            ("k1:tooshort", CryptoError::BadKey(0)),
            (
                &format!("{K1},k1:{}", &K2[3..]),
                CryptoError::DuplicateKid(1),
            ),
            (&format!("{K1},"), CryptoError::MalformedEntry(1)),
        ] {
            let err = SecretBox::parse(spec).unwrap_err();
            assert_eq!(err, want, "{spec}");
            assert!(!err.to_string().contains("AAECAw"), "{err}");
        }
    }

    #[test]
    fn json_secrets_are_sealed_opened_and_rotated() {
        let doc = json!({
            "type": "oidc",
            "client_id": "abc",
            "client_secret": "hunter2",
            "idp_certificate": "-----BEGIN CERTIFICATE-----",
            "nested": [{"private_key": "pem"}],
            "empty": {"client_secret": ""},
        });
        let old = boxed(K2);
        let mut sealed = doc.clone();
        old.seal_json(&mut sealed, "sso_config:o1").unwrap();
        assert_eq!(sealed["client_id"], "abc");
        assert_eq!(sealed["idp_certificate"], "-----BEGIN CERTIFICATE-----");
        assert_eq!(sealed["empty"]["client_secret"], "");
        assert!(SecretBox::is_encrypted(
            sealed["client_secret"].as_str().unwrap()
        ));
        assert!(SecretBox::is_encrypted(
            sealed["nested"][0]["private_key"].as_str().unwrap()
        ));
        // Sealing twice does not double-encrypt.
        let mut twice = sealed.clone();
        old.seal_json(&mut twice, "sso_config:o1").unwrap();
        assert_eq!(twice, sealed);

        let both = boxed(&format!("{K1},{K2}"));
        assert_eq!(both.json_secret_counts(&sealed), (2, 0, 2));
        assert_eq!(both.json_secret_counts(&doc), (2, 2, 0));
        assert!(both.rotate_json(&mut sealed, "sso_config:o1").unwrap());
        assert_eq!(both.json_secret_counts(&sealed), (2, 0, 0));
        assert!(!both.rotate_json(&mut sealed, "sso_config:o1").unwrap());

        let mut opened = sealed.clone();
        both.open_json(&mut opened, "sso_config:o1").unwrap();
        assert_eq!(opened, doc);
        // Another organization's id does not open it.
        let mut wrong = sealed;
        assert!(both.open_json(&mut wrong, "sso_config:o2").is_err());
    }
}
