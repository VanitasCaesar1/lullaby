use std::sync::Arc;

use chrono::{DateTime, Utc};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use lullaby_common::b64::decode_standard_lenient;
use lullaby_common::{Error, IdTokenClaims, Jwk, Jwks, Result, SecretBox};
use lullaby_storage::secrets::aad_signing_key;
use lullaby_storage::signing_keys::{KeyStatus, SigningKeyRow};
use lullaby_storage::Storage;
use rsa::traits::PublicKeyParts;
use serde::Serialize;

/// RSA Key Pair for signing JWTs (OIDC ID tokens)
pub struct RsaKeyPair {
    pub kid: String,
    encoding_key: EncodingKey,
    // Store modulus and exponent for JWKS
    pub modulus_b64: String,
    pub exponent_b64: String,
    /// Kept so the key can be sealed for the `signing_keys` table (`seal`) and handed to
    /// `JwtService` (`private_pem`). `PrivateKey` wipes itself on drop.
    private_key: rsa::PrivateKey,
}

impl std::fmt::Debug for RsaKeyPair {
    /// The `kid` only: never any key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaKeyPair")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// Why a stored key was not trusted (trust rules 2 and 3 of the design). The text names no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealedKeyError {
    #[error("the stored value is not a sealed blob")]
    NotSealed,
    #[error("the stored blob does not open under the master keys for this key id")]
    CannotOpen,
    #[error("the stored blob does not hold an RSA private key")]
    NotAKey,
    #[error("the stored key derives a different key id than its row")]
    KidMismatch,
}

impl RsaKeyPair {
    /// Generate a new RSA key pair (in-memory only — legacy)
    pub fn generate() -> Result<Self> {
        use getrandom::SysRng;
        use rsa::PrivateKey;

        // H8: Use SysRng (OS-provided CSPRNG) for cryptographic key generation
        let bits = 2048;
        let private_key = PrivateKey::new(&mut SysRng, bits)
            .map_err(|e| Error::Validation(format!("Failed to generate RSA key: {}", e)))?;

        Self::from_private_key(&private_key)
    }

    /// Load RSA key pair from PEM files, or generate and save if they don't exist.
    pub fn load_or_generate(private_path: &str, public_path: &str) -> Result<Self> {
        use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
        use rsa::PrivateKey;
        use std::path::Path;

        let priv_p = Path::new(private_path);

        if priv_p.exists() {
            // Load existing key
            let pem = std::fs::read_to_string(priv_p)
                .map_err(|e| Error::Config(format!("Failed to read RSA private key: {}", e)))?;
            let private_key = PrivateKey::from_pkcs8_pem(&pem)
                .map_err(|e| Error::Config(format!("Failed to parse RSA private key: {}", e)))?;
            tracing::info!("Loaded RSA key pair from {}", private_path);
            Self::from_private_key(&private_key)
        } else {
            // Generate new key pair and save
            use getrandom::SysRng;
            // H8: Use SysRng for cryptographic key generation
            let private_key = PrivateKey::new(&mut SysRng, 2048)
                .map_err(|e| Error::Validation(format!("Failed to generate RSA key: {}", e)))?;

            // Save private key
            if let Some(parent) = priv_p.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| Error::Config(format!("Failed to create key directory: {}", e)))?;
            }
            let priv_pem = private_key
                .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                .map_err(|e| Error::Config(format!("Failed to export private key: {}", e)))?;
            std::fs::write(priv_p, priv_pem.as_bytes())
                .map_err(|e| Error::Config(format!("Failed to write private key: {}", e)))?;

            // Save public key
            let pub_p = Path::new(public_path);
            if let Some(parent) = pub_p.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| Error::Config(format!("Failed to create key directory: {}", e)))?;
            }
            let pub_pem = private_key
                .to_public_key()
                .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
                .map_err(|e| Error::Config(format!("Failed to export public key: {}", e)))?;
            std::fs::write(pub_p, pub_pem.as_bytes())
                .map_err(|e| Error::Config(format!("Failed to write public key: {}", e)))?;

            tracing::info!("Generated and saved RSA key pair to {}", private_path);
            Self::from_private_key(&private_key)
        }
    }

    /// Async version of `load_or_generate` — uses `tokio::fs` to avoid blocking.
    /// Preferred in async contexts (e.g., server startup).
    pub async fn load_or_generate_async(private_path: &str, public_path: &str) -> Result<Self> {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::PrivateKey;
        use std::path::Path;

        let priv_p = Path::new(private_path);

        if priv_p.exists() {
            let pem = tokio::fs::read_to_string(priv_p)
                .await
                .map_err(|e| Error::Config(format!("Failed to read RSA private key: {}", e)))?;
            let private_key = PrivateKey::from_pkcs8_pem(&pem)
                .map_err(|e| Error::Config(format!("Failed to parse RSA private key: {}", e)))?;
            tracing::info!("Loaded RSA key pair from {}", private_path);
            Self::from_private_key(&private_key)
        } else {
            // Key generation is CPU-bound — run in blocking task
            let private_path = private_path.to_string();
            let public_path = public_path.to_string();
            tokio::task::spawn_blocking(move || Self::load_or_generate(&private_path, &public_path))
                .await
                .map_err(|e| Error::Config(format!("Key generation task panicked: {}", e)))?
        }
    }

    /// Load RSA key pair from a PEM string (e.g. from env var).
    /// Accepts either raw PEM or base64-encoded PEM (for container platforms
    /// that mangle multiline env vars with NUL bytes). One decoder for every reader of
    /// `RSA_PRIVATE_KEY`: [`decode_seed_pem`].
    pub fn from_pem(input: &str) -> Result<Self> {
        let pem = decode_seed_pem(input)?;
        let key = Self::from_pkcs8_pem(&pem).map_err(|_| {
            Error::Config("RSA_PRIVATE_KEY does not hold a PKCS#8 RSA private key".to_string())
        })?;
        tracing::info!("Loaded RSA key pair from RSA_PRIVATE_KEY env var");
        Ok(key)
    }

    /// Parse a PKCS#8 PEM. The error never carries the key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        use rsa::pkcs8::DecodePrivateKey;
        let private_key = rsa::PrivateKey::from_pkcs8_pem(pem)
            .map_err(|_| Error::Config("Failed to parse an RSA private key".to_string()))?;
        Self::from_private_key(&private_key)
    }

    /// The PKCS#8 PEM, for `JwtService` and for sealing. Never logged, never returned to a caller
    /// outside this crate.
    pub(crate) fn encoding_key(&self) -> &EncodingKey {
        &self.encoding_key
    }

    pub(crate) fn private_pem(&self) -> Result<rsa::pkcs8::der::zeroize::Zeroizing<String>> {
        use rsa::pkcs8::EncodePrivateKey;
        self.private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|_| Error::Validation("Failed to export key".to_string()))
    }

    /// Seal the private half for the `signing_keys` table: a `v1.` SecretBox blob of the PKCS#8
    /// PEM, bound to this key's `kid`. Refused without master keys: a key is stored only when
    /// it can be sealed and authenticated.
    pub fn seal(&self, secret_box: &SecretBox) -> Result<String> {
        if !secret_box.is_enabled() {
            return Err(Error::Config(
                "SECRETS_MASTER_KEYS is not set: a signing key is never stored unsealed"
                    .to_string(),
            ));
        }
        let pem = self.private_pem()?;
        let blob = secret_box
            .encrypt(&pem, &aad_signing_key(&self.kid))
            .map_err(|_| Error::Validation("Failed to seal the signing key".to_string()))?;
        if !SecretBox::is_encrypted(&blob) {
            return Err(Error::Validation(
                "Failed to seal the signing key".to_string(),
            ));
        }
        Ok(blob)
    }

    /// Open a stored key under the trust rules: the value must be a sealed blob, it must open
    /// under its own row's `kid` as associated data, and the `kid` derived from the key must
    /// equal the row's. A plaintext PEM, a blob sealed for another `kid` or a key that derives
    /// another `kid` is refused, never used.
    pub fn open_sealed(
        secret_box: &SecretBox,
        kid: &str,
        stored: &str,
    ) -> std::result::Result<Self, SealedKeyError> {
        if !SecretBox::is_encrypted(stored) {
            return Err(SealedKeyError::NotSealed);
        }
        let pem = secret_box
            .decrypt(stored, &aad_signing_key(kid))
            .map_err(|_| SealedKeyError::CannotOpen)?;
        let key = Self::from_pkcs8_pem(&pem).map_err(|_| SealedKeyError::NotAKey)?;
        if key.kid != kid {
            return Err(SealedKeyError::KidMismatch);
        }
        Ok(key)
    }

    /// Build from an existing RSA private key
    fn from_private_key(private_key: &rsa::PrivateKey) -> Result<Self> {
        use rsa::pkcs8::EncodePrivateKey;

        let public_key = private_key.to_public_key();
        let n = public_key.n();
        let e = public_key.e();

        let n_bytes = n.as_ref().to_be_bytes_trimmed_vartime();
        let e_bytes = e.to_be_bytes_trimmed_vartime();

        let modulus_b64 = base64_url_encode(&n_bytes);
        let exponent_b64 = base64_url_encode(&e_bytes);

        let pem = private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|_| Error::Validation("Failed to export key".to_string()))?;

        let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes())
            .map_err(|e| Error::Validation(format!("Failed to create encoding key: {}", e)))?;

        // Deterministic kid from modulus hash (stable across restarts)
        let kid = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(&n_bytes);
            let hash = hasher.finalize();
            hex_encode(&hash[..8])
        };

        Ok(Self {
            kid,
            encoding_key,
            modulus_b64,
            exponent_b64,
            private_key: private_key.clone(),
        })
    }

    /// Sign an ID token
    pub fn sign_id_token(&self, claims: &IdTokenClaims) -> Result<String> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());

        encode(&header, claims, &self.encoding_key)
            .map_err(|e| Error::Validation(format!("Failed to sign ID token: {}", e)))
    }

    /// Get the JWK representation of the public key
    pub fn to_jwk(&self) -> Jwk {
        Jwk {
            kty: "RSA".to_string(),
            use_: "sig".to_string(),
            kid: self.kid.clone(),
            alg: "RS256".to_string(),
            n: self.modulus_b64.clone(),
            e: self.exponent_b64.clone(),
        }
    }

    /// Get JWKS containing this key
    pub fn to_jwks(&self) -> Jwks {
        Jwks {
            keys: vec![self.to_jwk()],
        }
    }
}

/// Sign any serializable claims with RS256
pub fn sign_claims<T: Serialize>(key: &RsaKeyPair, claims: &T) -> Result<String> {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(key.kid.clone());

    encode(&header, claims, &key.encoding_key)
        .map_err(|e| Error::Validation(format!("Failed to sign claims: {}", e)))
}

/// Base64 URL-safe encoding without padding.
fn base64_url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

// ---- the key the process boots with ----

/// The one decoder of `RSA_PRIVATE_KEY`. Raw PEM, or base64 of a PEM, with the NUL
/// bytes some hosting platforms inject removed. It strips every ASCII whitespace (so a 76-column wrapped value
/// works) and accepts padded and unpadded base64, as the two hand-written decoders it replaces did,
/// so the `kid` of today's key cannot change. The error says nothing about the value.
pub fn decode_seed_pem(input: &str) -> Result<String> {
    let cleaned: String = input.chars().filter(|c| *c != '\0').collect();
    let cleaned = cleaned.trim();
    if cleaned.starts_with("-----BEGIN") {
        return Ok(cleaned.to_string());
    }
    let compact: String = cleaned
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let decoded = decode_standard_lenient(&compact)
        .map_err(|_| Error::Config("RSA_PRIVATE_KEY is not valid PEM or base64".to_string()))?;
    // The decoded bytes may carry NULs too (belt and suspenders).
    let clean: Vec<u8> = decoded.into_iter().filter(|b| *b != 0).collect();
    String::from_utf8(clean)
        .map_err(|_| Error::Config("RSA_PRIVATE_KEY decoded to invalid UTF-8".to_string()))
}

/// Where the seed key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedSource {
    /// `RSA_PRIVATE_KEY`.
    Env,
    /// The key file at `keys.rsa_private_key_path`.
    File,
}

/// A key that exists outside the table and can seed an empty one.
#[derive(Debug)]
pub struct Seed {
    pub key: RsaKeyPair,
    pub source: SeedSource,
}

/// Find today's key: `RSA_PRIVATE_KEY` first, then the key file when it exists. `Ok(None)` when
/// neither is set. A set `RSA_PRIVATE_KEY` that does not decode is an error on a public bind (it
/// used to fall back silently to another key, which changes the `kid` every verifier caches); on a
/// loopback bind it is a warning and the file is tried. A key file that exists and does not parse
/// is an error anywhere. `LULLABY_ALLOW_INSECURE` does not reach this function: a changed `kid` is
/// never a local-only risk.
pub fn resolve_seed(
    env_value: Option<&str>,
    key_path: &str,
    public_bind: bool,
) -> Result<Option<Seed>> {
    if let Some(raw) = env_value.filter(|v| !v.trim().is_empty()) {
        match RsaKeyPair::from_pem(raw) {
            Ok(key) => {
                return Ok(Some(Seed {
                    key,
                    source: SeedSource::Env,
                }))
            }
            Err(e) if public_bind => {
                return Err(Error::Config(format!(
                    "RSA_PRIVATE_KEY is set but does not load ({e}); refusing to start, because \
                     falling back to another key would change the key id every verifier has cached"
                )));
            }
            Err(e) => tracing::warn!(
                error = %e,
                "RSA_PRIVATE_KEY is set but does not load; trying the key file (loopback only)"
            ),
        }
    }
    if !key_path.is_empty() && std::path::Path::new(key_path).exists() {
        let pem = std::fs::read_to_string(key_path)
            .map_err(|e| Error::Config(format!("Failed to read RSA private key: {e}")))?;
        let key = RsaKeyPair::from_pkcs8_pem(&pem)?;
        tracing::info!(path = key_path, "Loaded RSA key pair from the key file");
        return Ok(Some(Seed {
            key,
            source: SeedSource::File,
        }));
    }
    Ok(None)
}

/// What [`boot_signing_keys`] needs to know about the process.
#[derive(Debug, Clone)]
pub struct BootParams {
    /// `RSA_PRIVATE_KEY`, raw.
    pub seed_env: Option<String>,
    /// `keys.rsa_private_key_path` (empty when unset).
    pub key_path: String,
    /// `keys.rsa_public_key_path`: written next to a generated key file in single-key mode, as
    /// before.
    pub public_key_path: String,
    /// Bound to `0.0.0.0` or `::`.
    pub public_bind: bool,
    /// `DEPLOYMENT_NAME == production`.
    pub production: bool,
}

/// How the signing key was obtained at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSource {
    /// The table was empty and this process imported its seed key (or lost the race to an
    /// instance that did; either way the table holds it now).
    Imported(SeedSource),
    /// The table's `active` key. Any env or file key is ignored.
    Database,
    /// No key existed anywhere on a non-production deployment: generated and stored.
    Generated,
    /// No master keys: today's single key from the environment or file, nothing stored.
    SingleKey,
}

/// A published key other than the signer: `pending` (published ahead of its turn) or `retired`
/// (still verifying until `verify_until`).
#[derive(Debug, Clone)]
pub struct PublishedKey {
    pub key: Arc<RsaKeyPair>,
    pub status: KeyStatus,
    pub verify_until: Option<DateTime<Utc>>,
}

/// The keys a process serves and signs with.
#[derive(Debug)]
pub struct BootKeys {
    /// The key that signs: access tokens, ID tokens.
    pub signer: Arc<RsaKeyPair>,
    /// The other published keys, `pending` first, in table order.
    pub others: Vec<PublishedKey>,
    /// The JWKS: the signer first, then `others`.
    pub jwks: Jwks,
    /// The `signing_key_epoch` read before the table was (0 in single-key mode): a change that
    /// commits during the load leaves the ring behind the epoch, so the next poll reloads.
    pub epoch: i64,
    pub source: BootSource,
}

async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|_| Error::Config("a key task did not finish".to_string()))?
}

async fn generate_key() -> Result<RsaKeyPair> {
    blocking(RsaKeyPair::generate).await
}

fn no_key_on_production() -> Error {
    Error::Config(
        "no signing key anywhere (no signing_keys row, no RSA_PRIVATE_KEY, no key file) and \
         DEPLOYMENT_NAME is production: refusing to generate one, because it would change the \
         key id every verifier has cached"
            .to_string(),
    )
}

/// Decide the process's signing key.
///
/// * **Master keys set** (`SECRETS_MASTER_KEYS`): the table is the source of truth. If it is
///   empty, today's key (`RSA_PRIVATE_KEY`, else the key file) is imported as `active` under its
///   existing `kid` (`INSERT ... ON CONFLICT DO NOTHING` under an advisory lock, safe with several
///   instances); with no key anywhere, production refuses to start and any other deployment
///   generates one and stores it. If the table has rows, the env or file key is ignored with a
///   warning: the database wins, so an old env var cannot undo a rotation. A row is used only if it
///   is a sealed blob that opens under its own `kid` and derives that `kid` ([`RsaKeyPair::open_sealed`]);
///   anything else is skipped with a warning. With no usable `active` row the boot is refused on
///   a public bind; on loopback a key is generated for the process (and stored when no `active`
///   row blocks the slot).
/// * **No master keys**: the table is not used and nothing is stored. The process keeps today's
///   single key. A table that already has rows cannot be opened without the master keys: refused
///   on a public bind (a public bind without master keys is already a config problem).
pub async fn boot_signing_keys(storage: &Storage, params: &BootParams) -> Result<BootKeys> {
    let secret_box = Arc::clone(storage.secret_box());
    let store = storage.signing_keys();
    let seed_env = params.seed_env.clone();
    let key_path = params.key_path.clone();
    let public_bind = params.public_bind;
    let seed = move || resolve_seed(seed_env.as_deref(), &key_path, public_bind);

    if !secret_box.is_enabled() {
        let rows = store.count().await?;
        if rows > 0 {
            if params.public_bind {
                return Err(Error::Config(
                    "signing_keys has rows but SECRETS_MASTER_KEYS is not set: their keys cannot \
                     be opened, so refusing to start"
                        .to_string(),
                ));
            }
            tracing::warn!(
                rows,
                "signing_keys has rows but SECRETS_MASTER_KEYS is not set: the table is ignored"
            );
        }
        let key = match blocking(seed).await? {
            Some(seed) => seed.key,
            None if params.production => return Err(no_key_on_production()),
            None if !params.key_path.is_empty() => {
                // Today's behaviour: load the file, or generate it and save it for the next boot.
                let (private, public) = (params.key_path.clone(), params.public_key_path.clone());
                blocking(move || RsaKeyPair::load_or_generate(&private, &public)).await?
            }
            None => generate_key().await?,
        };
        let signer = Arc::new(key);
        return Ok(BootKeys {
            jwks: Jwks {
                keys: vec![signer.to_jwk()],
            },
            signer,
            others: Vec::new(),
            epoch: 0,
            source: BootSource::SingleKey,
        });
    }

    let epoch = store.epoch().await?;
    let mut rows = store.list().await?;
    let mut origin = BootSource::Database;
    if rows.is_empty() {
        let (key, source) = match blocking(seed).await? {
            Some(seed) => (seed.key, BootSource::Imported(seed.source)),
            None if params.production => return Err(no_key_on_production()),
            None => {
                let key = generate_key().await?;
                tracing::warn!(
                    kid = %key.kid,
                    "No signing key anywhere: generated one and storing it (not production)"
                );
                (key, BootSource::Generated)
            }
        };
        let sealed = key.seal(&secret_box)?;
        if store.import_if_empty(&key.kid, &sealed).await? {
            tracing::info!(kid = %key.kid, "Imported the signing key into signing_keys");
            crate::key_lifecycle::audit_boot_created(storage, &key.kid, "boot").await;
        } else {
            tracing::info!("Another instance imported the signing key first; reading the table");
        }
        origin = source;
        rows = store.list().await?;
    } else if params
        .seed_env
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty())
    {
        tracing::warn!(
            "RSA_PRIVATE_KEY is set but signing_keys has rows: the database wins and the \
             environment key is ignored"
        );
    }

    let (signer, others) = open_rows(&secret_box, &rows, Utc::now());
    let (signer, source) = match signer {
        Some(signer) => (signer, origin),
        None if params.public_bind => {
            return Err(Error::Config(
                "signing_keys has no usable active signer (no active row, or it is not a sealed \
                 key for its own key id): refusing to start"
                    .to_string(),
            ))
        }
        None => {
            let key = generate_key().await?;
            let sealed = key.seal(&secret_box)?;
            let stored = store.insert_active_if_none(&key.kid, &sealed).await?;
            if stored {
                crate::key_lifecycle::audit_boot_created(storage, &key.kid, "boot_generated").await;
            }
            tracing::warn!(
                kid = %key.kid,
                stored,
                "signing_keys has no usable active signer: using a generated key (loopback only)"
            );
            (key, BootSource::Generated)
        }
    };
    let signer = Arc::new(signer);
    let mut keys = vec![signer.to_jwk()];
    keys.extend(others.iter().map(|o| o.key.to_jwk()));
    Ok(BootKeys {
        signer,
        others,
        jwks: Jwks { keys },
        epoch,
        source,
    })
}

/// Open every published row under the trust rules. Returns the `active` key (if usable) and the
/// other usable published keys (`pending`, and `retired` while `verify_until` is in the future), in
/// table order. Rows that fail are skipped with a warning that names the `kid` and the reason,
/// never a value. A `retired` row with no `verify_until` is skipped: only a rotation sets it, and
/// an open-ended verifier is not one it made.
pub(crate) fn open_rows(
    secret_box: &SecretBox,
    rows: &[SigningKeyRow],
    now: DateTime<Utc>,
) -> (Option<RsaKeyPair>, Vec<PublishedKey>) {
    let mut signer = None;
    let mut others = Vec::new();
    for row in rows {
        let Some(status) = row.status.filter(|s| s.is_published()) else {
            continue;
        };
        if status == KeyStatus::Retired && row.verify_until.is_none_or(|until| until <= now) {
            continue;
        }
        let Some(stored) = row.private_sealed.as_deref() else {
            tracing::warn!(kid = %row.kid, status = status.as_str(), "signing key row has no private half: skipped");
            continue;
        };
        match RsaKeyPair::open_sealed(secret_box, &row.kid, stored) {
            Ok(key) if status == KeyStatus::Active => {
                if signer.is_none() {
                    signer = Some(key);
                }
            }
            Ok(key) => others.push(PublishedKey {
                key: Arc::new(key),
                status,
                verify_until: row.verify_until,
            }),
            Err(reason) => tracing::warn!(
                kid = %row.kid,
                status = status.as_str(),
                %reason,
                "signing key row is not trusted: skipped"
            ),
        }
    }
    (signer, others)
}

/// Compute access token hash for ID token (at_hash claim)
pub fn compute_at_hash(access_token: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(access_token.as_bytes());
    let hash = hasher.finalize();

    // Take left half of hash
    let left_half = &hash[..16];
    base64_url_encode(left_half)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The test-only key committed for the K1 characterization tests in `crates/api`.
    const SEED_PEM: &str = include_str!("../../api/src/testdata/wave4_seed_key.pem");
    const SEED_KID: &str = "cef5802eda51f8ff";
    const OTHER_PEM: &str = include_str!("../../api/src/testdata/wave4_other_key.pem");

    /// A key made and encoded by `rsa` 0.9 (the release this code used before 0.10, still in the tree
    /// through jsonwebtoken and openidconnect) must load with `rsa` 0.10 and give the same `kid`, JWKS
    /// `n` and `e`, PKCS#8 PEM and RS256 tokens, so keys already stored keep working. Nothing secret
    /// is committed: the key is generated here.
    #[test]
    fn rsa_key_made_by_rsa_0_9_loads_signs_and_verifies_the_same() {
        use rsa_09::pkcs8::{EncodePrivateKey, LineEnding};
        use rsa_09::signature::{Keypair, SignatureEncoding, Signer, Verifier};
        use rsa_09::traits::PublicKeyParts;

        let old = rsa_09::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let old_pem = old.to_pkcs8_pem(LineEnding::LF).unwrap();
        let old_n = old.n().to_bytes_be();
        let old_e = old.e().to_bytes_be();

        let key = RsaKeyPair::from_pkcs8_pem(&old_pem).unwrap();
        assert_eq!(key.modulus_b64, URL_SAFE_NO_PAD.encode(&old_n));
        assert_eq!(key.exponent_b64, URL_SAFE_NO_PAD.encode(&old_e));
        // The kid is the first 8 bytes of SHA-256 over the modulus, as it always was.
        let old_kid = {
            use sha2::{Digest, Sha256};
            hex::encode(&Sha256::digest(&old_n)[..8])
        };
        assert_eq!(key.kid, old_kid);
        assert_eq!(key.private_pem().unwrap().as_str(), old_pem.as_str());

        // PKCS#1 v1.5 is deterministic: both sides sign the same bytes.
        let claims = serde_json::json!({
            "iss": "https://lullaby.test", "sub": "compat", "exp": 4102444800i64
        });
        let ours = sign_claims(&key, &claims).unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(old_kid);
        let theirs = encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(old_pem.as_bytes()).unwrap(),
        )
        .unwrap();
        assert_eq!(ours, theirs);

        // The raw signature equals the one rsa 0.9 makes, and 0.9 verifies it.
        let (signing_input, sig_b64) = ours.rsplit_once('.').unwrap();
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        let signer = rsa_09::pkcs1v15::SigningKey::<sha2_010::Sha256>::new(old);
        assert_eq!(signer.sign(signing_input.as_bytes()).to_vec(), sig);
        let sig = rsa_09::pkcs1v15::Signature::try_from(sig.as_slice()).unwrap();
        signer
            .verifying_key()
            .verify(signing_input.as_bytes(), &sig)
            .unwrap();

        // And the published JWK verifies the token.
        let jwk = key.to_jwk();
        let decoding = jsonwebtoken::DecodingKey::from_rsa_components(&jwk.n, &jwk.e).unwrap();
        let mut validation = jsonwebtoken::Validation::new(Algorithm::RS256);
        validation.set_issuer(&["https://lullaby.test"]);
        validation.validate_aud = false;
        let data =
            jsonwebtoken::decode::<serde_json::Value>(&ours, &decoding, &validation).unwrap();
        assert_eq!(data.claims["sub"], "compat");
    }

    /// RS256 is deterministic: for the committed test key and fixed claims, the token's signature must
    /// equal the PKCS#1 v1.5 / SHA-256 signature `rsa` 0.10 makes directly over the same signing input,
    /// and the header and payload segments must be exactly the compact JSON `jsonwebtoken` has always
    /// written. This pins the bytes we mint across `jsonwebtoken` upgrades.
    #[test]
    fn rs256_token_is_the_rsa_0_10_pkcs1v15_signature_over_the_pinned_signing_input() {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::signature::{SignatureEncoding, Signer};

        let key = RsaKeyPair::from_pkcs8_pem(SEED_PEM).unwrap();
        assert_eq!(key.kid, SEED_KID);
        let claims = serde_json::json!({
            "iss": "https://lullaby.test", "sub": "known-answer", "exp": 4102444800i64
        });
        let token = sign_claims(&key, &claims).unwrap();

        let (signing_input, sig_b64) = token.rsplit_once('.').unwrap();
        // Pinned header and payload segments (serde_json's map keeps keys sorted).
        let expected_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(format!(
                r#"{{"typ":"JWT","alg":"RS256","kid":"{SEED_KID}"}}"#
            )),
            URL_SAFE_NO_PAD
                .encode(r#"{"exp":4102444800,"iss":"https://lullaby.test","sub":"known-answer"}"#),
        );
        assert_eq!(signing_input, expected_input);

        let private = rsa::PrivateKey::from_pkcs8_pem(SEED_PEM).unwrap();
        let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private);
        let expected_sig = signer.sign(signing_input.as_bytes()).to_vec();
        assert_eq!(URL_SAFE_NO_PAD.decode(sig_b64).unwrap(), expected_sig);
    }

    fn secret_box() -> SecretBox {
        SecretBox::parse("t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=").unwrap()
    }

    // The two hand-written encoders and decoders this commit removed, kept verbatim as the
    // reference the replacements are compared with.

    fn legacy_base64_url_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut result = String::new();
        let mut bits = 0u32;
        let mut bit_count = 0;
        for &byte in data {
            bits = (bits << 8) | (byte as u32);
            bit_count += 8;
            while bit_count >= 6 {
                bit_count -= 6;
                let index = ((bits >> bit_count) & 0x3F) as usize;
                result.push(ALPHABET[index] as char);
            }
        }
        if bit_count > 0 {
            let index = ((bits << (6 - bit_count)) & 0x3F) as usize;
            result.push(ALPHABET[index] as char);
        }
        result
    }

    fn legacy_base64_standard_decode(input: &str) -> std::result::Result<Vec<u8>, String> {
        const DECODE: [i8; 128] = {
            let mut table = [-1i8; 128];
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut i = 0;
            while i < 64 {
                table[alphabet[i] as usize] = i as i8;
                i += 1;
            }
            table
        };
        let input = input.as_bytes();
        let mut output = Vec::with_capacity(input.len() * 3 / 4);
        let mut buf: u32 = 0;
        let mut bits: u32 = 0;
        for &b in input {
            if b == b'=' || b == b'\n' || b == b'\r' || b == b' ' {
                continue;
            }
            if b >= 128 {
                return Err(format!("invalid base64 byte: {}", b));
            }
            let val = DECODE[b as usize];
            if val < 0 {
                return Err(format!("invalid base64 character: {}", b as char));
            }
            buf = (buf << 6) | (val as u32);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                output.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
        Ok(output)
    }

    /// What `RsaKeyPair::from_pem` used to do to a base64 value before parsing the PEM.
    fn legacy_seed_pem(input: &str) -> Option<String> {
        let cleaned: String = input.chars().filter(|c| *c != '\0').collect();
        let cleaned = cleaned.trim();
        if cleaned.starts_with("-----BEGIN") {
            return Some(cleaned.to_string());
        }
        let decoded = legacy_base64_standard_decode(cleaned).ok()?;
        let clean: Vec<u8> = decoded.into_iter().filter(|b| *b != 0).collect();
        String::from_utf8(clean).ok()
    }

    proptest! {
        /// The JWKS `n` and `e` and `at_hash` are byte-identical to what the hand-written encoder gave.
        #[test]
        fn base64url_encoding_is_unchanged(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            prop_assert_eq!(base64_url_encode(&data), legacy_base64_url_encode(&data));
        }

        /// For any text, encoded padded or unpadded and wrapped any way the old decoder accepted
        /// (LF, CRLF, spaces), the shared decoder gives the same PEM text as before.
        #[test]
        fn seed_decoding_agrees_with_the_old_decoder(
            text in "[ -~\n]{1,300}",
            padded in any::<bool>(),
            width in 8usize..120,
            crlf in any::<bool>(),
        ) {
            prop_assume!(!text.trim().starts_with("-----BEGIN"));
            let engine = if padded {
                base64::engine::general_purpose::STANDARD
            } else {
                base64::engine::general_purpose::STANDARD_NO_PAD
            };
            let encoded = engine.encode(&text);
            let eol = if crlf { "\r\n" } else { "\n" };
            let wrapped = encoded
                .as_bytes()
                .chunks(width)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join(eol);
            let old = legacy_seed_pem(&wrapped);
            let new = decode_seed_pem(&wrapped).ok();
            prop_assert_eq!(new, old);
        }
    }

    #[test]
    fn the_seed_fixture_keeps_its_kid_through_every_wrapping() {
        let engine = base64::engine::general_purpose::STANDARD;
        let flat = engine.encode(SEED_PEM);
        let wrapped = flat
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        for v in [SEED_PEM.to_string(), flat, wrapped] {
            assert_eq!(RsaKeyPair::from_pem(&v).unwrap().kid, SEED_KID);
        }
    }

    #[test]
    fn a_sealed_key_opens_only_for_its_own_kid_and_never_as_plaintext() {
        let sb = secret_box();
        let key = RsaKeyPair::from_pem(SEED_PEM).unwrap();
        let blob = key.seal(&sb).unwrap();
        assert!(SecretBox::is_encrypted(&blob));
        assert!(!blob.contains("PRIVATE KEY"));
        let opened = RsaKeyPair::open_sealed(&sb, SEED_KID, &blob).unwrap();
        assert_eq!(opened.kid, SEED_KID);
        assert_eq!(opened.modulus_b64, key.modulus_b64);

        // Sealed for one kid, presented under another row.
        assert_eq!(
            RsaKeyPair::open_sealed(&sb, "0000000000000000", &blob).err(),
            Some(SealedKeyError::CannotOpen)
        );
        // A plaintext PEM in the column.
        assert_eq!(
            RsaKeyPair::open_sealed(&sb, SEED_KID, SEED_PEM).err(),
            Some(SealedKeyError::NotSealed)
        );
        // A genuine blob whose key derives another kid than its row claims (the forger sealed it
        // under the row's AAD).
        let other = RsaKeyPair::from_pem(OTHER_PEM).unwrap();
        let forged = sb.encrypt(SEED_PEM, &aad_signing_key(&other.kid)).unwrap();
        assert_eq!(
            RsaKeyPair::open_sealed(&sb, &other.kid, &forged).err(),
            Some(SealedKeyError::KidMismatch)
        );
        // A blob that holds something else.
        let junk = sb.encrypt("not a key", &aad_signing_key(SEED_KID)).unwrap();
        assert_eq!(
            RsaKeyPair::open_sealed(&sb, SEED_KID, &junk).err(),
            Some(SealedKeyError::NotAKey)
        );
        // No master keys: nothing opens and nothing is sealed.
        assert!(key.seal(&SecretBox::disabled()).is_err());
        assert_eq!(
            RsaKeyPair::open_sealed(&SecretBox::disabled(), SEED_KID, &blob).err(),
            Some(SealedKeyError::CannotOpen)
        );
    }

    #[test]
    fn debug_and_errors_never_carry_key_material() {
        let key = RsaKeyPair::from_pem(SEED_PEM).unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains(SEED_KID));
        assert!(!shown.contains(&key.modulus_b64));
        let err = RsaKeyPair::from_pem(
            "-----BEGIN PRIVATE KEY-----\nTOPSECRETJUNK\n-----END PRIVATE KEY-----",
        )
        .err()
        .unwrap();
        assert!(!err.to_string().contains("TOPSECRETJUNK"), "{err}");
        let err = decode_seed_pem("TOPSECRET*JUNK").err().unwrap();
        assert!(!err.to_string().contains("TOPSECRET"), "{err}");
    }

    #[test]
    fn a_key_file_seeds_when_no_env_key_is_set() {
        let dir = std::env::temp_dir().join(format!("lullaby-keys-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rsa_private.pem");
        std::fs::write(&path, SEED_PEM).unwrap();
        let seed = resolve_seed(None, path.to_str().unwrap(), true)
            .unwrap()
            .unwrap();
        assert_eq!(seed.source, SeedSource::File);
        assert_eq!(seed.key.kid, SEED_KID);
        // The environment wins over the file.
        let seed = resolve_seed(Some(OTHER_PEM), path.to_str().unwrap(), true)
            .unwrap()
            .unwrap();
        assert_eq!(seed.source, SeedSource::Env);
        assert_ne!(seed.key.kid, SEED_KID);
        // A file that exists and is not a key is an error even on loopback.
        std::fs::write(&path, "garbage").unwrap();
        assert!(resolve_seed(None, path.to_str().unwrap(), false).is_err());
        // A path with no file is "not set".
        assert!(
            resolve_seed(None, dir.join("absent.pem").to_str().unwrap(), true)
                .unwrap()
                .is_none()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
