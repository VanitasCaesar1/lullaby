use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use lullaby_common::{Error, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::key_ring::{KeyRing, Snapshot};

// ── RBAC Claims (nested under "lullaby" in JWT) ─────────────────

/// Active organization context embedded in JWT
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LullabyActiveOrg {
    pub id: String,
    /// The organization's kind: "organization", "department" or "team"
    pub org_type: String,
    /// User's primary role within this org: "owner", "admin", "member" or another template role
    pub role: String,
    /// Resolved permissions for this org context
    pub permissions: Vec<String>,
}

/// One active organization membership of the user, listed under `lullaby.tenants`.
///
/// Informational for clients and gateways (what the user can switch to and roughly what they
/// may do there); organization endpoints still read scopes from the database per request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct LullabyTenant {
    /// Organization id
    pub id: String,
    /// Organization kind: "organization", "department" or "team"
    pub kind: String,
    pub slug: String,
    /// The user's organization role names here
    pub roles: Vec<String>,
    /// Scope names the user holds here, own and inherited from ancestor organizations.
    /// Omitted when the token would otherwise get too large (see `tenants_truncated`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Lullaby-specific claims nested under the "lullaby" key in JWT
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LullabyClaims {
    /// Enrollment flag; sensitive endpoints also require signed MFA methods and auth_time.
    #[serde(default)]
    pub mfa_enabled: bool,
    /// Global roles: the names of the `roles` rows with no organization type the user holds
    /// (granted in the console or with `global_roles:write`).
    pub global_roles: Vec<String>,
    /// Active organization context (if user selected one)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_org: Option<LullabyActiveOrg>,
    /// Every active organization membership (at most 20, first by join date). Absent when the
    /// user has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenants: Option<Vec<LullabyTenant>>,
    /// True when `tenants` is not the whole story: memberships beyond the cap were left out,
    /// or `scopes` (and then entries) were dropped to keep the token small.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tenants_truncated: bool,
    /// Bumped with every seat or platform-role change of the user. A gateway
    /// that sees a newer value on `GET /sessions` knows this token's seats are stale. Absent
    /// while the user has never had a change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authz_version: Option<i64>,
    /// The user's `public_metadata` object, set by an administrator and meant for apps to
    /// read. Never `private_metadata`. Absent when the user has none, or when it did not fit
    /// the token (then `public_metadata_truncated` is set). See site/content/docs/concepts/user-metadata.mdx.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_metadata: Option<serde_json::Value>,
    /// True when the user has public metadata that was left out to keep the token small.
    #[serde(default, skip_serializing_if = "is_false")]
    pub public_metadata_truncated: bool,
    /// The claims of the app's JWT template (`lullaby.custom`): only on an access token
    /// minted for a client that has a template, always nested here so a template cannot
    /// shadow a registered or Lullaby claim. Absent without a template, when the template renders
    /// nothing, and when the block was dropped (then `custom_truncated` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<serde_json::Map<String, serde_json::Value>>,
    /// True when the template's claims were left out: the rendered block was over 1,024 bytes
    /// or did not fit the token's size budget next to what the token already carried.
    #[serde(default, skip_serializing_if = "is_false")]
    pub custom_truncated: bool,
    /// The organization whose identity provider signed this session in (`lullaby.sso_org`). Set
    /// only for an SSO-bound session, which acts only in that organization (enterprise SSO
    /// design §A.5); a gateway must not honour any other organization for such a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_org: Option<String>,
}

// ── JWT Claims ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // User ID
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    /// `true` when `email` is set: the issuer puts an address in an access token only once the
    /// account proved it (audit 30 Oct 2026). Absent with no `email`, and on every token minted
    /// before this rule, so a gateway can tell a vouched-for address from an older token's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub iss: String, // Issuer
    pub iat: i64,    // Issued at
    pub exp: i64,    // Expiration
    /// Audience — the OAuth client_id(s) this token is intended for, or the
    /// issuer for tokens not bound to a client (impersonation, no client_id).
    /// Verification requires it to be one of the service's expected audiences.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Vec<String>>,
    /// Phone number (E.164 format)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Whether the phone number has been verified
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_verified: Option<bool>,
    /// DEPRECATED: flat roles array — use lullaby.global_roles instead.
    /// Kept for backward compat during migration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    /// DEPRECATED: flat org_id — use lullaby.active_org.id instead.
    /// Kept for backward compat during migration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// DEPRECATED: flat impersonator_id — use `act` claim instead.
    /// Kept for backward compat during migration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impersonator_id: Option<String>,
    /// RBAC claims: global roles + active org permissions
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lullaby: Option<LullabyClaims>,
    /// Actor claim (RFC 8693 §4.1) — present during impersonation.
    /// Contains the impersonator's identity for audit trail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    /// JWT ID — unique identifier for this token (used for blocklist on early termination)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// The session the token was issued for (`sessions.id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
}

/// The audience of an organization M2M token.
pub const M2M_AUDIENCE: &str = lullaby_common::oauth::ORG_M2M_AUDIENCE;

/// The issuer of an organization M2M token: the issuer with `/m2m` added. It is not an OIDC issuer
/// and has no discovery document. A verifier that wants these tokens is configured with the JWKS
/// URL and this string; every verifier configured with the plain issuer refuses them.
pub fn m2m_issuer(issuer: &str) -> String {
    format!("{}/m2m", issuer.trim_end_matches('/'))
}

/// Claims of an organization M2M token. Not [`Claims`]: there is no person, no
/// `lullaby` block, no `sid` and no `act`, and `azp` (the app's client id) is a claim here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgM2mClaims {
    pub iss: String,
    /// `m2m:<client_id>`: not a UUID, so nothing that parses `sub` as a user can read it.
    pub sub: String,
    /// Exactly `["lullaby-api"]`.
    pub aud: Vec<String>,
    /// The machine app's client id.
    pub azp: String,
    /// The organization that owns the app (the existing flat claim).
    pub org_id: String,
    /// Space-separated granted scopes.
    pub scope: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

impl OrgM2mClaims {
    /// The granted scopes.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope.split_whitespace()
    }
}

/// Actor claim per RFC 8693 §4.1 — identifies the impersonator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorClaim {
    /// Impersonator's user ID
    pub sub: String,
    /// Impersonator's email
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Impersonator's display name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Reference to impersonation_sessions.id
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

pub struct JwtService {
    secret: Vec<u8>,
    /// The signing keys. With a ring, access tokens are signed RS256 by its active key (or the
    /// mint answers `NoSigner`: never HS256) and RS256 tokens verify by `kid` over its snapshot.
    /// Without one (tests, a bare service) tokens are signed HS256 with `secret`.
    key_ring: Option<Arc<KeyRing>>,
    issuer: String,
    access_ttl_secs: u64,
    refresh_ttl_secs: u64,
    /// Refresh token TTL for native mobile clients (longer, no rotation)
    mobile_refresh_ttl_secs: u64,
    /// Audiences accepted by `verify_access_token`: the issuer and every
    /// registered OAuth client id. Guarded by a std lock that
    /// is never held across an await point.
    expected_audiences: Arc<RwLock<HashSet<String>>>,
}

/// Baseline audiences every verifier accepts: the issuer itself (tokens minted
/// without a client and impersonation tokens).
fn base_audiences(issuer: &str) -> HashSet<String> {
    HashSet::from([issuer.to_string()])
}

impl JwtService {
    /// Create with a random secret (legacy — tokens invalidate on restart)
    pub fn new(
        issuer: String,
        access_ttl_secs: u64,
        refresh_ttl_secs: u64,
        mobile_refresh_ttl_secs: u64,
    ) -> Self {
        use rand::rngs::OsRng;
        let secret: Vec<u8> = rand::Rng::gen::<[u8; 32]>(&mut OsRng).to_vec();
        Self {
            secret,
            key_ring: None,
            expected_audiences: Arc::new(RwLock::new(base_audiences(&issuer))),
            issuer,
            access_ttl_secs,
            refresh_ttl_secs,
            mobile_refresh_ttl_secs,
        }
    }

    /// Create with an explicit secret (persistent — survives restarts)
    pub fn with_secret(
        secret: Vec<u8>,
        issuer: String,
        access_ttl_secs: u64,
        refresh_ttl_secs: u64,
        mobile_refresh_ttl_secs: u64,
    ) -> Self {
        Self {
            secret,
            key_ring: None,
            expected_audiences: Arc::new(RwLock::new(base_audiences(&issuer))),
            issuer,
            access_ttl_secs,
            refresh_ttl_secs,
            mobile_refresh_ttl_secs,
        }
    }

    /// Replace the set of accepted audiences with `audiences` plus the
    /// always-accepted issuer.
    pub fn set_expected_audiences<I, S>(&self, audiences: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut set = base_audiences(&self.issuer);
        set.extend(audiences.into_iter().map(Into::into));
        match self.expected_audiences.write() {
            Ok(mut guard) => *guard = set,
            Err(poisoned) => *poisoned.into_inner() = set,
        }
    }

    /// Accept tokens whose `aud` is `audience` (call after registering a new
    /// OAuth client at runtime).
    pub fn add_expected_audience(&self, audience: &str) {
        match self.expected_audiences.write() {
            Ok(mut guard) => {
                guard.insert(audience.to_string());
            }
            Err(poisoned) => {
                poisoned.into_inner().insert(audience.to_string());
            }
        }
    }

    /// Snapshot of the accepted audiences (sorted-by-nothing; for validation).
    fn audience_snapshot(&self) -> Vec<String> {
        match self.expected_audiences.read() {
            Ok(guard) => guard.iter().cloned().collect(),
            Err(poisoned) => poisoned.into_inner().iter().cloned().collect(),
        }
    }

    /// Attach the signing keys. From now on access tokens are signed RS256 by the ring's active
    /// key, and RS256 tokens verify by `kid` over its snapshot. HS256 tokens are refused from
    /// then on: the secret only serves a service without a ring.
    pub fn set_key_ring(&mut self, ring: Arc<KeyRing>) {
        self.key_ring = Some(ring);
    }

    /// The attached key ring, if any.
    pub fn key_ring(&self) -> Option<&Arc<KeyRing>> {
        self.key_ring.as_ref()
    }

    /// Set a one-key ring from PEM bytes and public key components (tests, and any caller that
    /// holds a bare key). `kid` is whatever the caller names the key.
    ///
    /// NOTE: `DecodingKey::from_rsa_pem` with a PKCS#8 private key PEM
    /// extracts the wrong ASN.1 element (OctetString = private key bytes
    /// instead of BitString = public key bytes), causing verification to
    /// always fail. Using `from_rsa_components` avoids this entirely.
    pub fn set_rsa_encoding_key(
        &mut self,
        pem: &[u8],
        kid: String,
        modulus_b64: &str,
        exponent_b64: &str,
    ) -> Result<()> {
        let enc_key = EncodingKey::from_rsa_pem(pem)
            .map_err(|e| Error::Config(format!("Failed to create RSA encoding key: {}", e)))?;
        let dec_key = DecodingKey::from_rsa_components(modulus_b64, exponent_b64)
            .map_err(|e| Error::Config(format!("Failed to create RSA decoding key: {}", e)))?;
        let jwk = lullaby_common::Jwk {
            kty: "RSA".to_string(),
            use_: "sig".to_string(),
            kid: kid.clone(),
            alg: "RS256".to_string(),
            n: modulus_b64.to_string(),
            e: exponent_b64.to_string(),
        };
        self.key_ring = Some(KeyRing::from_snapshot(Snapshot::from_parts(
            kid, enc_key, dec_key, jwk,
        )));
        Ok(())
    }

    /// Sign access-token claims: RS256 by the ring's active key, or HS256 with the legacy secret
    /// when no ring is attached. With a ring there is no HS256 fallback: no signer is `NoSigner`.
    fn sign_access<T: Serialize>(&self, claims: &T) -> Result<String> {
        match &self.key_ring {
            Some(ring) => ring.sign_claims(claims),
            None => {
                // jsonwebtoken 12 refuses an empty HMAC secret at key construction.
                let key = EncodingKey::from_secret(&self.secret)
                    .map_err(|e| Error::Validation(format!("Failed to create token: {e}")))?;
                encode(&Header::default(), claims, &key)
                    .map_err(|e| Error::Validation(format!("Failed to create token: {e}")))
            }
        }
    }

    /// Load or generate a persistent HS256 secret from a file path.
    /// If the file exists, reads it. If not, generates a 32-byte secret and saves it.
    pub fn load_or_generate_secret(path: &str) -> Result<Vec<u8>> {
        use std::fs;
        use std::path::Path;

        let p = Path::new(path);
        if p.exists() {
            let data = fs::read(p)
                .map_err(|e| Error::Config(format!("Failed to read HS256 secret: {}", e)))?;
            if data.len() < 32 {
                return Err(Error::Config(
                    "HS256 secret must be at least 32 bytes".to_string(),
                ));
            }
            tracing::info!("Loaded HS256 secret from {}", path);
            Ok(data)
        } else {
            // Generate and persist
            let secret: Vec<u8> = rand::Rng::gen::<[u8; 32]>(&mut rand::rngs::OsRng).to_vec();
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| Error::Config(format!("Failed to create key directory: {}", e)))?;
            }
            fs::write(p, &secret)
                .map_err(|e| Error::Config(format!("Failed to write HS256 secret: {}", e)))?;
            tracing::info!("Generated and saved new HS256 secret to {}", path);
            Ok(secret)
        }
    }

    /// Create an access token for a user (basic — no phone/RBAC/audience claims)
    pub fn create_access_token(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
    ) -> Result<String> {
        self.create_access_token_with_rbac(user_id, email, name, None, None, None, None)
    }

    /// Create an access token with full claims (phone + lullaby RBAC + audience).
    /// Deprecated `roles`/`org_id` flat fields are no longer emitted — use
    /// `lullaby.global_roles` and `lullaby.active_org` instead.
    ///
    /// `client_id` sets the `aud` claim to restrict which client can use this token.
    #[allow(clippy::too_many_arguments)]
    pub fn create_access_token_with_rbac(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
        phone: Option<&str>,
        phone_verified: Option<bool>,
        lullaby_claims: Option<LullabyClaims>,
        client_id: Option<&str>,
    ) -> Result<String> {
        self.create_access_token_with_rbac_and_authentication(
            user_id,
            email,
            name,
            phone,
            phone_verified,
            lullaby_claims,
            client_id,
            None,
        )
    }

    /// Authentication methods must come only from a completed server-side ceremony.
    #[allow(clippy::too_many_arguments)]
    pub fn create_access_token_with_rbac_and_authentication(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
        phone: Option<&str>,
        phone_verified: Option<bool>,
        lullaby_claims: Option<LullabyClaims>,
        client_id: Option<&str>,
        authenticated_methods: Option<&[String]>,
    ) -> Result<String> {
        self.create_access_token_for_session(
            user_id,
            email,
            name,
            phone,
            phone_verified,
            lullaby_claims,
            client_id,
            authenticated_methods,
            None,
        )
    }

    /// Create a standard Lullaby access token bound to its persisted session.
    /// Session-bound tokens are required for sensitive recent-auth checks.
    #[allow(clippy::too_many_arguments)]
    pub fn create_access_token_with_rbac_for_session(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
        phone: Option<&str>,
        phone_verified: Option<bool>,
        lullaby_claims: Option<LullabyClaims>,
        client_id: Option<&str>,
        authenticated_methods: Option<&[String]>,
        session_id: Uuid,
    ) -> Result<String> {
        self.create_access_token_for_session(
            user_id,
            email,
            name,
            phone,
            phone_verified,
            lullaby_claims,
            client_id,
            authenticated_methods,
            Some(session_id),
        )
    }

    /// Create an access token for a persisted session without asserting MFA.
    #[allow(clippy::too_many_arguments)]
    pub fn create_access_token_with_session(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
        phone: Option<&str>,
        phone_verified: Option<bool>,
        lullaby_claims: Option<LullabyClaims>,
        client_id: Option<&str>,
        session_id: Uuid,
    ) -> Result<String> {
        self.create_access_token_with_rbac_for_session(
            user_id,
            email,
            name,
            phone,
            phone_verified,
            lullaby_claims,
            client_id,
            None,
            session_id,
        )
    }

    /// Create a session-bound access token while preserving assurance claims
    /// from a previously verified access token, as used by org context switches.
    #[allow(clippy::too_many_arguments)]
    pub fn create_access_token_with_rbac_for_session_and_assurance(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
        phone: Option<&str>,
        phone_verified: Option<bool>,
        lullaby_claims: Option<LullabyClaims>,
        client_id: Option<&str>,
        session_id: Uuid,
        acr: Option<&str>,
        amr: &[String],
        auth_time: Option<i64>,
    ) -> Result<String> {
        self.create_access_token_for_session_claims(
            user_id,
            email,
            name,
            phone,
            phone_verified,
            lullaby_claims,
            client_id,
            Some(session_id),
            acr,
            amr,
            auth_time,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_access_token_for_session(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
        phone: Option<&str>,
        phone_verified: Option<bool>,
        lullaby_claims: Option<LullabyClaims>,
        client_id: Option<&str>,
        authenticated_methods: Option<&[String]>,
        session_id: Option<Uuid>,
    ) -> Result<String> {
        // `mfa` and `urn:lullaby:mfa` only for two verified factor classes (a user-verified
        // passkey is two: `passkey` + `uv`); a single factor records its method and nothing more.
        let recorded = authenticated_methods.map(lullaby_common::amr::with_mfa_marker);
        let (acr, amr, auth_time) = match &recorded {
            Some(methods) => (
                lullaby_common::amr::is_multi_factor(methods).then_some("urn:lullaby:mfa"),
                &methods[..],
                Some(Utc::now().timestamp()),
            ),
            None => (None, &[][..], None),
        };
        self.create_access_token_for_session_claims(
            user_id,
            email,
            name,
            phone,
            phone_verified,
            lullaby_claims,
            client_id,
            session_id,
            acr,
            amr,
            auth_time,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_access_token_for_session_claims(
        &self,
        user_id: Uuid,
        email: &str,
        name: Option<&str>,
        phone: Option<&str>,
        phone_verified: Option<bool>,
        lullaby_claims: Option<LullabyClaims>,
        client_id: Option<&str>,
        session_id: Option<Uuid>,
        acr: Option<&str>,
        amr: &[String],
        auth_time: Option<i64>,
    ) -> Result<String> {
        let now = Utc::now();
        let exp = now + Duration::seconds(self.access_ttl_secs as i64);

        let claims = Claims {
            sub: user_id.to_string(),
            email: email.to_string(),
            email_verified: (!email.is_empty()).then_some(true),
            name: name.map(String::from),
            iss: self.issuer.clone(),
            iat: now.timestamp(),
            exp: exp.timestamp(),
            // Every access token carries an audience: the client it was minted
            // for, or the issuer when no client is involved.
            aud: Some(vec![client_id.unwrap_or(&self.issuer).to_string()]),
            phone: phone.map(String::from),
            phone_verified,
            roles: None,
            org_id: None,
            impersonator_id: None,
            lullaby: lullaby_claims,
            act: None,
            // One unique id per issued token: `iat` has one-second resolution, so without
            // it two tokens minted in the same second for the same subject are identical.
            jti: Some(Uuid::new_v4().to_string()),
            sid: session_id.map(|id| id.to_string()),
            scope: None,
            acr: acr.map(str::to_string),
            amr: amr.to_vec(),
            auth_time,
        };

        self.sign_access(&claims)
    }

    /// Create an impersonation access token with RFC 8693 `act` claim.
    ///
    /// The token's `sub` is the target user (so downstream services treat it as the target).
    /// The `act` claim contains the impersonator's identity for audit trail.
    /// No refresh token is issued — when the access token expires, impersonation ends.
    #[allow(clippy::too_many_arguments)]
    pub fn create_impersonation_token(
        &self,
        target_user_id: Uuid,
        target_email: &str,
        target_name: Option<&str>,
        target_phone: Option<&str>,
        admin_id: Uuid,
        admin_email: &str,
        admin_name: Option<&str>,
        session_id: Uuid,
        ttl_secs: u64,
        lullaby_claims: Option<LullabyClaims>,
    ) -> Result<(String, Uuid)> {
        let now = Utc::now();
        let exp = now + Duration::seconds(ttl_secs as i64);
        let jti = Uuid::new_v4();

        let claims = Claims {
            sub: target_user_id.to_string(),
            email: target_email.to_string(),
            email_verified: (!target_email.is_empty()).then_some(true),
            name: target_name.map(String::from),
            iss: self.issuer.clone(),
            iat: now.timestamp(),
            exp: exp.timestamp(),
            aud: Some(vec![self.issuer.clone()]), // issuer-scoped: not tied to any client
            phone: target_phone.map(String::from),
            phone_verified: None,
            roles: None,
            org_id: None,
            impersonator_id: Some(admin_id.to_string()), // backward compat
            lullaby: lullaby_claims,
            act: Some(ActorClaim {
                sub: admin_id.to_string(),
                email: Some(admin_email.to_string()),
                name: admin_name.map(String::from),
                session_id: Some(session_id.to_string()),
            }),
            jti: Some(jti.to_string()),
            sid: None,
            scope: None,
            acr: None,
            amr: Vec::new(),
            auth_time: None,
        };

        let token = self.sign_access(&claims)?;

        Ok((token, jti))
    }

    /// Create a refresh token (opaque random string)
    pub fn create_refresh_token(&self) -> String {
        use rand::rngs::OsRng;
        let bytes: [u8; 32] = rand::Rng::gen(&mut OsRng);
        hex::encode(bytes)
    }

    /// Get refresh token expiration time
    pub fn refresh_token_expiry(&self) -> chrono::DateTime<Utc> {
        Utc::now() + Duration::seconds(self.refresh_ttl_secs as i64)
    }

    /// Get refresh token expiration time for native mobile clients (90 days)
    pub fn mobile_refresh_token_expiry(&self) -> chrono::DateTime<Utc> {
        Utc::now() + Duration::seconds(self.mobile_refresh_ttl_secs as i64)
    }

    /// Verify and decode an access token.
    ///
    /// * `alg = RS256`: needs a key ring and a `kid` in its current snapshot; verifies with that key
    ///   only, no fallback to another. A `kid` the snapshot does not hold is
    ///   [`Error::UnknownKid`] (`AppState::verify_bearer` reloads once and retries); a token with no
    ///   `kid`, or with no ring attached, is [`Error::InvalidToken`].
    /// * `alg = HS256`: the legacy secret, and only when no ring is attached (tests, a bare
    ///   service). With a ring it is [`Error::InvalidToken`]: the secret must not mint tokens.
    /// * Anything else (`none`, `HS512`, ...) is [`Error::InvalidToken`].
    ///
    /// The `aud` claim is required and must be one of the expected audiences
    /// (issuer, registered OAuth clients).
    pub fn verify_access_token(&self, token: &str) -> Result<Claims> {
        let audiences = self.audience_snapshot();
        let header = jsonwebtoken::decode_header(token).map_err(|_| Error::InvalidToken)?;

        match header.alg {
            Algorithm::RS256 => {
                let ring = self.key_ring.as_ref().ok_or(Error::InvalidToken)?;
                let kid = header.kid.ok_or(Error::InvalidToken)?;
                let snapshot = ring.snapshot();
                let key = snapshot
                    .verifier(&kid, Utc::now())
                    .ok_or_else(|| Error::UnknownKid(kid.clone()))?;
                let mut validation = Validation::new(Algorithm::RS256);
                self.configure_validation(&mut validation, &audiences);
                decode::<Claims>(token, key, &validation)
                    .map(|data| data.claims)
                    .map_err(|e| match e.kind() {
                        jsonwebtoken::errors::ErrorKind::ExpiredSignature => Error::TokenExpired,
                        _ => Error::InvalidToken,
                    })
            }
            // The legacy secret verifies only when no ring is attached. With a ring, anyone holding
            // `JWT_SECRET` could otherwise mint an access token.
            Algorithm::HS256 if self.key_ring.is_none() => {
                let mut validation = Validation::default();
                self.configure_validation(&mut validation, &audiences);
                let key =
                    DecodingKey::from_secret(&self.secret).map_err(|_| Error::InvalidToken)?;
                decode::<Claims>(token, &key, &validation)
                    .map(|data| data.claims)
                    .map_err(|e| match e.kind() {
                        jsonwebtoken::errors::ErrorKind::ExpiredSignature => Error::TokenExpired,
                        _ => Error::InvalidToken,
                    })
            }
            _ => Err(Error::InvalidToken),
        }
    }

    /// Verify an ID token this service issued, as an `id_token_hint` (OpenID Connect
    /// RP-Initiated Logout §2): RS256 by `kid` over the ring, this issuer, an audience of a
    /// registered client. Its expiry is not checked: a hint names who is signing out and may be
    /// old; it grants nothing.
    pub fn verify_id_token_hint(&self, token: &str) -> Result<lullaby_common::IdTokenClaims> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| Error::InvalidToken)?;
        if header.alg != Algorithm::RS256 {
            return Err(Error::InvalidToken);
        }
        let ring = self.key_ring.as_ref().ok_or(Error::InvalidToken)?;
        let kid = header.kid.ok_or(Error::InvalidToken)?;
        let snapshot = ring.snapshot();
        let key = snapshot
            .verifier(&kid, Utc::now())
            .ok_or(Error::InvalidToken)?;
        let mut validation = Validation::new(Algorithm::RS256);
        self.configure_validation(&mut validation, &self.audience_snapshot());
        validation.validate_exp = false;
        validation.required_spec_claims.remove("exp");
        decode::<lullaby_common::IdTokenClaims>(token, key, &validation)
            .map(|data| data.claims)
            .map_err(|_| Error::InvalidToken)
    }

    /// Mint an organization M2M token for the machine app `client_id` of organization `org_id`
    /// with `scopes`, signed by the ring's active key. [`Error::NoSigner`] without a ring or an
    /// active key: these tokens are never HS256. The caller records the token (so `/introspect`
    /// and the developer middleware can see it) and has already checked the credential.
    pub fn create_org_m2m_token(
        &self,
        client_id: &str,
        org_id: Uuid,
        scopes: &[String],
    ) -> Result<String> {
        let ring = self.key_ring.as_ref().ok_or(Error::NoSigner)?;
        let now = Utc::now();
        let claims = OrgM2mClaims {
            iss: m2m_issuer(&self.issuer),
            sub: format!("m2m:{client_id}"),
            aud: vec![M2M_AUDIENCE.to_string()],
            azp: client_id.to_string(),
            org_id: org_id.to_string(),
            scope: scopes.join(" "),
            iat: now.timestamp(),
            exp: (now + Duration::seconds(self.access_ttl_secs as i64)).timestamp(),
            jti: Uuid::new_v4().to_string(),
        };
        ring.sign_claims(&claims)
    }

    /// Verify an organization M2M token: RS256 by `kid` over the ring's snapshot, issuer
    /// `<issuer>/m2m`, audience `lullaby-api`, not expired. No HS256 and no other algorithm: a token
    /// that is not RS256 with a `kid` of the ring is [`Error::InvalidToken`] (an unknown `kid` is
    /// [`Error::UnknownKid`], so the caller may reload once). This only proves the service signed
    /// the token; whether the app, its credential and its organization are still in good standing
    /// is the caller's check.
    pub fn verify_org_m2m_token(&self, token: &str) -> Result<OrgM2mClaims> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| Error::InvalidToken)?;
        if header.alg != Algorithm::RS256 {
            return Err(Error::InvalidToken);
        }
        let ring = self.key_ring.as_ref().ok_or(Error::InvalidToken)?;
        let kid = header.kid.ok_or(Error::InvalidToken)?;
        let snapshot = ring.snapshot();
        let key = snapshot
            .verifier(&kid, Utc::now())
            .ok_or_else(|| Error::UnknownKid(kid.clone()))?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[m2m_issuer(&self.issuer)]);
        validation.set_audience(&[M2M_AUDIENCE]);
        validation.validate_aud = true;
        validation.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);
        decode::<OrgM2mClaims>(token, key, &validation)
            .map(|data| data.claims)
            .map_err(|e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => Error::TokenExpired,
                _ => Error::InvalidToken,
            })
    }

    /// Issuer + audience validation shared by the RS256 and HS256 paths.
    /// jsonwebtoken skips the audience check when the claim is absent, so
    /// `aud` is also marked as a required claim.
    fn configure_validation(&self, validation: &mut Validation, audiences: &[String]) {
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(audiences);
        validation.validate_aud = true;
        validation.required_spec_claims.insert("aud".to_string());
    }

    /// Hash a refresh token for storage
    pub fn hash_refresh_token(token: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        hex::encode(hasher.finalize())
    }
}

// hex crate used for encoding (replaces custom implementation — M2 fix)

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn test_jwt_service() -> JwtService {
        JwtService::with_secret(
            b"test-secret-key-at-least-32-bytes".to_vec(),
            "https://test.lullaby.test".to_string(),
            3600,
            86400,
            7776000,
        )
    }

    #[test]
    fn access_token_roundtrip() {
        let svc = test_jwt_service();
        let uid = Uuid::new_v4();
        let token = svc
            .create_access_token(uid, "test@example.com", Some("Test"))
            .unwrap();
        let claims = svc.verify_access_token(&token).unwrap();
        assert_eq!(claims.sub, uid.to_string());
        assert_eq!(claims.email, "test@example.com");
    }

    #[test]
    fn access_tokens_minted_together_differ_and_carry_a_uuid_jti() {
        let svc = test_jwt_service();
        let uid = Uuid::new_v4();
        let a = svc
            .create_access_token(uid, "same@example.com", Some("Same"))
            .unwrap();
        let b = svc
            .create_access_token(uid, "same@example.com", Some("Same"))
            .unwrap();
        // Same subject, same claims, same second: only the `jti` tells them apart.
        assert_ne!(a, b);
        let (ca, cb) = (
            svc.verify_access_token(&a).unwrap(),
            svc.verify_access_token(&b).unwrap(),
        );
        let (ja, jb) = (ca.jti.unwrap(), cb.jti.unwrap());
        assert_ne!(ja, jb);
        for jti in [&ja, &jb] {
            let parsed = Uuid::parse_str(jti).unwrap();
            assert_eq!(parsed.get_version_num(), 4);
        }
    }

    #[test]
    fn a_single_factor_gets_no_mfa_marker_and_no_mfa_acr() {
        let svc = test_jwt_service();
        for methods in [
            vec!["passkey".to_string()],
            vec!["passkey".to_string(), "mfa".to_string()],
            vec!["email_otp".to_string(), "mfa".to_string()],
        ] {
            let token = svc
                .create_access_token_with_rbac_and_authentication(
                    Uuid::new_v4(),
                    "qa@example.test",
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&methods),
                )
                .unwrap();
            let claims = svc.verify_access_token(&token).unwrap();
            assert!(!claims.amr.iter().any(|m| m == "mfa"), "{methods:?}");
            assert_eq!(claims.amr, vec![methods[0].clone()]);
            assert_eq!(claims.acr, None, "{methods:?}");
            assert!(claims.auth_time.is_some());
        }
    }

    #[test]
    fn verified_mfa_is_carried_in_direct_login_token() {
        let svc = test_jwt_service();
        let methods = vec![
            "password".to_string(),
            "totp".to_string(),
            "mfa".to_string(),
        ];
        svc.add_expected_audience("test-native");
        let token = svc
            .create_access_token_with_rbac_and_authentication(
                Uuid::new_v4(),
                "qa@example.test",
                None,
                None,
                None,
                Some(LullabyClaims {
                    global_roles: vec!["user".into()],
                    active_org: None,
                    mfa_enabled: true,
                    ..Default::default()
                }),
                Some("test-native"),
                Some(&methods),
            )
            .unwrap();
        let claims = svc.verify_access_token(&token).unwrap();
        assert_eq!(claims.amr, methods);
        assert!(claims.auth_time.is_some());
        assert!(claims.lullaby.unwrap().mfa_enabled);
    }

    #[test]
    fn enrollment_alone_does_not_claim_completed_mfa() {
        let svc = test_jwt_service();
        svc.add_expected_audience("test-native");
        let token = svc
            .create_access_token_with_rbac(
                Uuid::new_v4(),
                "qa@example.test",
                None,
                None,
                None,
                Some(LullabyClaims {
                    global_roles: vec!["user".into()],
                    active_org: None,
                    mfa_enabled: true,
                    ..Default::default()
                }),
                Some("test-native"),
            )
            .unwrap();
        let claims = svc.verify_access_token(&token).unwrap();
        assert!(claims.amr.is_empty());
        assert!(claims.auth_time.is_none());
    }

    #[test]
    fn expired_token_rejected() {
        // Use a TTL of 1 second and sleep for 3 seconds to exceed any leeway
        let svc = JwtService::with_secret(
            b"test-secret-key-at-least-32-bytes".to_vec(),
            "https://test.lullaby.test".to_string(),
            1, // 1 second TTL
            86400,
            7776000,
        );
        let _token = svc
            .create_access_token(Uuid::new_v4(), "test@example.com", None)
            .unwrap();
        // jsonwebtoken has a default leeway of 60 seconds, so we need to wait longer
        // or use a custom validation. For unit tests, we'll create a token with exp in the past.
        // Instead, manually craft an expired claims set:
        let now = chrono::Utc::now();
        let expired_claims = Claims {
            sub: Uuid::new_v4().to_string(),
            email: "test@example.com".to_string(),
            name: None,
            iss: "https://test.lullaby.test".to_string(),
            iat: (now - chrono::Duration::hours(2)).timestamp(),
            exp: (now - chrono::Duration::hours(1)).timestamp(), // expired 1 hour ago
            aud: Some(vec!["https://test.lullaby.test".to_string()]),
            phone: None,
            phone_verified: None,
            roles: None,
            org_id: None,
            impersonator_id: None,
            lullaby: None,
            act: None,
            jti: None,
            sid: None,
            scope: None,
            acr: None,
            amr: Vec::new(),
            auth_time: None,
            email_verified: None,
        };
        let expired_token = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &expired_claims,
            &jsonwebtoken::EncodingKey::from_secret(b"test-secret-key-at-least-32-bytes").unwrap(),
        )
        .unwrap();
        let result = svc.verify_access_token(&expired_token);
        assert!(
            matches!(result, Err(Error::TokenExpired)),
            "Expired token should be rejected as expired"
        );
    }

    #[test]
    fn wrong_secret_rejected() {
        let svc1 = JwtService::with_secret(
            b"secret-one-at-least-32-bytes-long".to_vec(),
            "https://test.lullaby.test".to_string(),
            3600,
            86400,
            7776000,
        );
        let svc2 = JwtService::with_secret(
            b"secret-two-at-least-32-bytes-long".to_vec(),
            "https://test.lullaby.test".to_string(),
            3600,
            86400,
            7776000,
        );
        let token = svc1
            .create_access_token(Uuid::new_v4(), "test@example.com", None)
            .unwrap();
        let result = svc2.verify_access_token(&token);
        assert!(result.is_err());
    }

    #[test]
    fn wrong_issuer_rejected() {
        let svc = JwtService::with_secret(
            b"test-secret-key-at-least-32-bytes".to_vec(),
            "https://test.lullaby.test".to_string(),
            3600,
            86400,
            7776000,
        );
        let svc_wrong_iss = JwtService::with_secret(
            b"test-secret-key-at-least-32-bytes".to_vec(),
            "https://evil.example.com".to_string(),
            3600,
            86400,
            7776000,
        );
        let token = svc
            .create_access_token(Uuid::new_v4(), "test@example.com", None)
            .unwrap();
        let result = svc_wrong_iss.verify_access_token(&token);
        assert!(result.is_err());
    }

    #[test]
    fn refresh_token_hash_deterministic() {
        let token = "some-refresh-token-value";
        let h1 = JwtService::hash_refresh_token(token);
        let h2 = JwtService::hash_refresh_token(token);
        assert_eq!(h1, h2);
    }

    #[test]
    fn refresh_token_hash_different_inputs() {
        let h1 = JwtService::hash_refresh_token("token-a");
        let h2 = JwtService::hash_refresh_token("token-b");
        assert_ne!(h1, h2);
    }

    #[test]
    fn impersonation_token_has_act_claim() {
        let svc = test_jwt_service();
        let target = Uuid::new_v4();
        let admin = Uuid::new_v4();
        let session = Uuid::new_v4();
        let (token, jti) = svc
            .create_impersonation_token(
                target,
                "target@example.com",
                Some("Target"),
                None,
                admin,
                "admin@example.com",
                Some("Admin"),
                session,
                3600,
                None,
            )
            .unwrap();
        let claims = svc.verify_access_token(&token).unwrap();
        assert_eq!(claims.sub, target.to_string());
        assert!(claims.act.is_some());
        assert_eq!(claims.act.as_ref().unwrap().sub, admin.to_string());
        assert!(claims.jti.is_some());
        assert_eq!(claims.jti.unwrap(), jti.to_string());
    }

    // --- Audience validation ---

    const TEST_SECRET: &[u8] = b"test-secret-key-at-least-32-bytes";
    const TEST_ISSUER: &str = "https://test.lullaby.test";

    fn claims_with_aud(aud: Option<Vec<String>>) -> Claims {
        let now = Utc::now();
        Claims {
            sub: Uuid::new_v4().to_string(),
            email: "aud@example.com".to_string(),
            name: None,
            iss: TEST_ISSUER.to_string(),
            iat: now.timestamp(),
            exp: (now + Duration::hours(1)).timestamp(),
            aud,
            phone: None,
            phone_verified: None,
            roles: None,
            org_id: None,
            impersonator_id: None,
            lullaby: None,
            act: None,
            jti: None,
            sid: None,
            scope: None,
            acr: None,
            amr: Vec::new(),
            auth_time: None,
            email_verified: None,
        }
    }

    fn hs256_token(claims: &impl Serialize) -> String {
        encode(
            &Header::default(),
            claims,
            &EncodingKey::from_secret(TEST_SECRET).unwrap(),
        )
        .unwrap()
    }

    fn mint(svc: &JwtService, client_id: Option<&str>) -> String {
        svc.create_access_token_with_rbac(
            Uuid::new_v4(),
            "aud@example.com",
            None,
            None,
            None,
            None,
            client_id,
        )
        .unwrap()
    }

    fn aud_of(token: &str) -> Vec<String> {
        use base64::Engine;
        let payload = token.split('.').nth(1).unwrap();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["aud"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect()
    }

    /// RS256-enabled service plus the same key's HS256 fallback secret.
    fn rs256_jwt_service() -> JwtService {
        use rsa::pkcs8::EncodePrivateKey;
        use rsa::traits::PublicKeyParts;
        use std::sync::OnceLock;

        static KEY: OnceLock<(String, String, String)> = OnceLock::new();
        let (pem, n, e) = KEY.get_or_init(|| {
            use base64::Engine;
            let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
            let b64 = |b: Vec<u8>| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            (
                key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                    .unwrap()
                    .to_string(),
                b64(key.n().as_ref().to_be_bytes_trimmed_vartime().to_vec()),
                b64(key.e().to_be_bytes_trimmed_vartime().to_vec()),
            )
        });
        let mut svc = test_jwt_service();
        svc.set_rsa_encoding_key(pem.as_bytes(), "test-kid".to_string(), n, e)
            .unwrap();
        svc
    }

    /// ‡ A characterization test: it passes on the parent commit. `alg: none` and an
    /// HS256 header signed with the wrong secret are refused, with and without an RSA key; an
    /// HS256 token signed with the legacy secret is accepted only without a ring (see
    /// `hs256_is_refused_when_a_key_ring_is_attached`), and an RS256 key's public modulus used as an HMAC secret (the classic `alg`
    /// confusion) is refused.
    #[test]
    fn alg_none_and_wrong_secret_hs256_refused() {
        use base64::Engine;
        let b64 = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        let claims = claims_with_aud(Some(vec![TEST_ISSUER.to_string()]));
        let payload = b64(&serde_json::to_string(&claims).unwrap());
        for svc in [test_jwt_service(), rs256_jwt_service()] {
            for header in [
                r#"{"alg":"none","typ":"JWT"}"#,
                r#"{"alg":"None","typ":"JWT"}"#,
                r#"{"alg":"none","kid":"test-kid"}"#,
            ] {
                for signature in ["", "AAAA"] {
                    let token = format!("{}.{payload}.{signature}", b64(header));
                    assert!(
                        matches!(svc.verify_access_token(&token), Err(Error::InvalidToken)),
                        "{header} {signature:?}"
                    );
                }
            }
            let wrong = encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(b"another-secret-key-of-32-bytes!!").unwrap(),
            )
            .unwrap();
            assert!(matches!(
                svc.verify_access_token(&wrong),
                Err(Error::InvalidToken)
            ));
            // The legacy secret verifies an HS256 token only without a ring.
            assert_eq!(
                svc.verify_access_token(&hs256_token(&claims)).is_ok(),
                svc.key_ring().is_none()
            );
        }
        // Algorithm confusion: an HS256 token keyed with the RSA public modulus.
        let svc = rs256_jwt_service();
        let token = {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("test-kid".to_string());
            encode(
                &header,
                &claims,
                &EncodingKey::from_secret(b"public-modulus-bytes").unwrap(),
            )
            .unwrap()
        };
        assert!(matches!(
            svc.verify_access_token(&token),
            Err(Error::InvalidToken)
        ));
    }

    /// With a key ring attached the verifier refuses HS256 outright, even one signed with the
    /// service's own secret and carrying valid claims: holding `JWT_SECRET` must not be enough to
    /// mint an access token. An RS256 token of the ring still verifies. Without a ring (tests, a
    /// bare service) HS256 with the secret still verifies.
    #[test]
    fn hs256_is_refused_when_a_key_ring_is_attached() {
        let claims = claims_with_aud(Some(vec![TEST_ISSUER.to_string()]));
        let hs256 = hs256_token(&claims);

        let ringed = rs256_jwt_service();
        assert!(matches!(
            ringed.verify_access_token(&hs256),
            Err(Error::InvalidToken)
        ));
        // The same HS256 token with an expired claim is refused as invalid, not as expired.
        let mut stale = claims.clone();
        stale.exp = (Utc::now() - Duration::hours(1)).timestamp();
        assert!(matches!(
            ringed.verify_access_token(&hs256_token(&stale)),
            Err(Error::InvalidToken)
        ));
        // A token of the ring verifies.
        let rs256 = mint(&ringed, None);
        assert!(ringed.verify_access_token(&rs256).is_ok());

        // No ring: the legacy path is unchanged.
        let bare = test_jwt_service();
        assert!(bare.verify_access_token(&hs256).is_ok());
    }

    /// T6: a token signed by the active key but naming a `kid` the ring does not hold is refused as
    /// an unknown key (it used to verify: there was no `kid` lookup); so is one with no `kid`.
    #[test]
    fn unknown_kid_is_invalid() {
        use crate::key_ring::KeyRing;
        const PEM: &str = include_str!("../../api/src/testdata/wave4_seed_key.pem");
        let pair = Arc::new(crate::keys::RsaKeyPair::from_pem(PEM).unwrap());
        let mut svc = test_jwt_service();
        svc.set_key_ring(KeyRing::new_static(Arc::clone(&pair)));
        let claims = claims_with_aud(Some(vec![TEST_ISSUER.to_string()]));
        let sign = |kid: Option<&str>| {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = kid.map(str::to_string);
            encode(
                &header,
                &claims,
                &EncodingKey::from_rsa_pem(PEM.as_bytes()).unwrap(),
            )
            .unwrap()
        };
        assert!(svc.verify_access_token(&sign(Some(&pair.kid))).is_ok());
        match svc.verify_access_token(&sign(Some("foreign-kid"))) {
            Err(Error::UnknownKid(kid)) => assert_eq!(kid, "foreign-kid"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            svc.verify_access_token(&sign(None)),
            Err(Error::InvalidToken)
        ));
        // A token this service minted carries the ring signer's kid.
        let minted = svc
            .create_access_token(Uuid::new_v4(), "kid@example.com", None)
            .unwrap();
        assert_eq!(
            jsonwebtoken::decode_header(&minted).unwrap().kid.as_deref(),
            Some(pair.kid.as_str())
        );
        assert!(svc.verify_access_token(&minted).is_ok());
    }

    #[test]
    fn registered_client_audience_verifies() {
        let svc = test_jwt_service();
        svc.add_expected_audience("test-web");
        let token = mint(&svc, Some("test-web"));
        assert_eq!(aud_of(&token), vec!["test-web".to_string()]);
        let claims = svc.verify_access_token(&token).unwrap();
        assert_eq!(claims.aud, Some(vec!["test-web".to_string()]));
    }

    #[test]
    fn unknown_audience_rejected_until_registered() {
        let svc = test_jwt_service();
        let token = mint(&svc, Some("dyn_new_client"));
        assert!(matches!(
            svc.verify_access_token(&token),
            Err(Error::InvalidToken)
        ));
        svc.add_expected_audience("dyn_new_client");
        assert!(svc.verify_access_token(&token).is_ok());
    }

    /// The baseline is the issuer alone: no built-in client id is accepted without being
    /// registered (a client named like a former first-party app included).
    #[test]
    fn the_baseline_audience_is_the_issuer_alone() {
        let svc = test_jwt_service();
        assert_eq!(svc.audience_snapshot(), vec![TEST_ISSUER.to_string()]);
        assert!(matches!(
            svc.verify_access_token(&mint(&svc, Some("example-health"))),
            Err(Error::InvalidToken)
        ));
    }

    #[test]
    fn set_expected_audiences_replaces_but_keeps_baseline() {
        let svc = test_jwt_service();
        svc.add_expected_audience("old-client");
        svc.set_expected_audiences(["test-web-2"]);
        assert!(svc
            .verify_access_token(&mint(&svc, Some("test-web-2")))
            .is_ok());
        assert!(svc
            .verify_access_token(&mint(&svc, Some("old-client")))
            .is_err());
        // Issuer-audience tokens still verify.
        assert!(svc.verify_access_token(&mint(&svc, None)).is_ok());
    }

    #[test]
    fn token_without_client_gets_issuer_audience() {
        let svc = test_jwt_service();
        let token = svc
            .create_access_token(Uuid::new_v4(), "x@example.com", None)
            .unwrap();
        assert_eq!(aud_of(&token), vec![TEST_ISSUER.to_string()]);
        assert!(svc.verify_access_token(&token).is_ok());
    }

    #[test]
    fn token_without_aud_claim_rejected() {
        let svc = test_jwt_service();
        let token = hs256_token(&claims_with_aud(None));
        assert!(matches!(
            svc.verify_access_token(&token),
            Err(Error::InvalidToken)
        ));
    }

    #[test]
    fn token_with_wrong_audience_rejected() {
        let svc = test_jwt_service();
        let token = hs256_token(&claims_with_aud(Some(vec![
            "https://evil.example".to_string()
        ])));
        assert!(matches!(
            svc.verify_access_token(&token),
            Err(Error::InvalidToken)
        ));
    }

    #[test]
    fn expired_token_with_valid_audience_reports_expired() {
        let svc = test_jwt_service();
        let mut claims = claims_with_aud(Some(vec![TEST_ISSUER.to_string()]));
        claims.exp = (Utc::now() - Duration::hours(1)).timestamp();
        assert!(matches!(
            svc.verify_access_token(&hs256_token(&claims)),
            Err(Error::TokenExpired)
        ));
    }

    #[test]
    fn impersonation_token_has_issuer_audience_and_verifies() {
        let svc = test_jwt_service();
        let (token, _) = svc
            .create_impersonation_token(
                Uuid::new_v4(),
                "t@example.com",
                None,
                None,
                Uuid::new_v4(),
                "a@example.com",
                None,
                Uuid::new_v4(),
                600,
                None,
            )
            .unwrap();
        assert_eq!(aud_of(&token), vec![TEST_ISSUER.to_string()]);
        assert!(svc.verify_access_token(&token).is_ok());
    }

    #[test]
    fn every_create_function_sets_an_audience() {
        let svc = test_jwt_service();
        svc.add_expected_audience("test-native");
        let uid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let methods = vec!["password".to_string()];
        let tokens = [
            svc.create_access_token(uid, "e@example.com", None).unwrap(),
            svc.create_access_token_with_rbac(uid, "e@example.com", None, None, None, None, None)
                .unwrap(),
            svc.create_access_token_with_rbac_and_authentication(
                uid,
                "e@example.com",
                None,
                None,
                None,
                None,
                Some("test-native"),
                Some(&methods),
            )
            .unwrap(),
            svc.create_access_token_with_rbac_for_session(
                uid,
                "e@example.com",
                None,
                None,
                None,
                None,
                None,
                None,
                sid,
            )
            .unwrap(),
        ];
        for t in &tokens {
            assert_eq!(aud_of(t).len(), 1);
            assert!(svc.verify_access_token(t).is_ok());
        }
    }

    #[test]
    fn rs256_audience_enforced() {
        let svc = rs256_jwt_service();
        svc.add_expected_audience("test-web-2");

        let good = mint(&svc, Some("test-web-2"));
        assert_eq!(
            jsonwebtoken::decode_header(&good).unwrap().alg,
            Algorithm::RS256
        );
        assert!(svc.verify_access_token(&good).is_ok());
        assert!(svc.verify_access_token(&mint(&svc, None)).is_ok());

        let unknown = mint(&svc, Some("not-registered"));
        assert!(matches!(
            svc.verify_access_token(&unknown),
            Err(Error::InvalidToken)
        ));

        // RS256-signed token with no aud claim at all.
        let no_aud = svc.sign_access(&claims_with_aud(None)).unwrap();
        assert!(matches!(
            svc.verify_access_token(&no_aud),
            Err(Error::InvalidToken)
        ));

        // Expired RS256 token with a valid audience is still reported as expired.
        let mut expired = claims_with_aud(Some(vec![TEST_ISSUER.to_string()]));
        expired.exp = (Utc::now() - Duration::hours(1)).timestamp();
        let expired_token = svc.sign_access(&expired).unwrap();
        assert!(matches!(
            svc.verify_access_token(&expired_token),
            Err(Error::TokenExpired)
        ));
    }

    /// An OIDC ID token (`aud` is a bare string) must not be usable as an
    /// access token: it does not deserialize into `Claims`.
    #[test]
    fn id_token_shape_is_not_accepted_as_access_token() {
        let svc = test_jwt_service();
        svc.add_expected_audience("test-web");
        let now = Utc::now();
        let id_claims = lullaby_common::IdTokenClaims {
            iss: TEST_ISSUER.to_string(),
            sub: Uuid::new_v4().to_string(),
            aud: "test-web".to_string(),
            exp: (now + Duration::hours(1)).timestamp(),
            iat: now.timestamp(),
            auth_time: Some(now.timestamp()),
            amr: Vec::new(),
            acr: None,
            nonce: None,
            at_hash: None,
            sid: None,
            name: None,
            picture: None,
            email: Some("id@example.com".to_string()),
            email_verified: Some(true),
        };
        let result = svc.verify_access_token(&hs256_token(&id_claims));
        println!("ID token as access token -> {result:?}");
        assert!(matches!(result, Err(Error::InvalidToken)));

        // Same claims with `aud` as an array would be accepted: the only thing
        // stopping an ID token is the string-vs-array shape of `aud`.
        let mut v = serde_json::to_value(&id_claims).unwrap();
        v["aud"] = serde_json::json!(["test-web"]);
        assert!(svc.verify_access_token(&hs256_token(&v)).is_ok());
    }

    // --- Property-based tests ---

    /// ‡ M3a, a characterization test: it passes on the parent commit. The issuer is pinned, so a
    /// token whose `iss` is `<issuer>/m2m` is refused by `verify_access_token` even when it is
    /// signed by the service's own key and carries an audience the service accepts. This is what
    /// keeps an organization's M2M token out of every existing verifier.
    #[test]
    fn verify_access_token_refuses_m2m_issuer() {
        let mut claims = claims_with_aud(Some(vec![TEST_ISSUER.to_string()]));
        claims.iss = format!("{TEST_ISSUER}/m2m");
        claims.sub = "m2m:m2m_00000000000000000000000000000000".to_string();
        for svc in [test_jwt_service(), rs256_jwt_service()] {
            let token = svc.sign_access(&claims).unwrap();
            assert!(matches!(
                svc.verify_access_token(&token),
                Err(Error::InvalidToken)
            ));
            // The same token with the real issuer verifies: the issuer is the only difference.
            let mut plain = claims.clone();
            plain.iss = TEST_ISSUER.to_string();
            let token = svc.sign_access(&plain).unwrap();
            assert!(svc.verify_access_token(&token).is_ok());
        }
    }

    fn payload_of(token: &str) -> serde_json::Value {
        use base64::Engine;
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .unwrap(),
        )
        .unwrap()
    }

    /// M3a: an organization M2M token has its own issuer and audience and the claims
    /// of `OrgM2mClaims`, nothing of a person's token, and only `verify_org_m2m_token` accepts it.
    #[test]
    fn org_m2m_token_has_the_documented_claims_and_verifies_only_as_m2m() {
        let svc = rs256_jwt_service();
        let org = Uuid::new_v4();
        let client = "m2m_0123456789abcdef0123456789abcdef";
        let token = svc
            .create_org_m2m_token(
                client,
                org,
                &["events:read".into(), "org:members:read".into()],
            )
            .unwrap();
        let claims = svc.verify_org_m2m_token(&token).unwrap();
        assert_eq!(claims.iss, format!("{TEST_ISSUER}/m2m"));
        assert_eq!(claims.sub, format!("m2m:{client}"));
        assert_eq!(claims.aud, vec!["lullaby-api".to_string()]);
        assert_eq!(claims.azp, client);
        assert_eq!(claims.org_id, org.to_string());
        assert_eq!(claims.scope, "events:read org:members:read");
        assert_eq!(claims.exp - claims.iat, 3600);
        assert_eq!(Uuid::parse_str(&claims.jti).unwrap().get_version_num(), 4);
        assert_eq!(
            claims.scopes().collect::<Vec<_>>(),
            vec!["events:read", "org:members:read"]
        );
        // Nothing of a person's token rides along.
        let raw = payload_of(&token);
        for absent in [
            "lullaby",
            "sid",
            "act",
            "email",
            "name",
            "roles",
            "impersonator_id",
            "amr",
            "phone",
        ] {
            assert!(raw.get(absent).is_none(), "{absent} in {raw}");
        }
        // RS256 with a kid, never HS256.
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.alg, Algorithm::RS256);
        assert!(header.kid.is_some());
        // Every other verifier refuses it: the issuer is not theirs.
        assert!(matches!(
            svc.verify_access_token(&token),
            Err(Error::InvalidToken)
        ));
        // Two tokens differ (jti).
        let again = svc
            .create_org_m2m_token(client, org, &["events:read".into()])
            .unwrap();
        assert_ne!(token, again);
    }

    #[test]
    fn m2m_issuer_follows_the_issuer_without_a_trailing_slash() {
        assert_eq!(
            m2m_issuer("https://id.lullaby.test"),
            "https://id.lullaby.test/m2m"
        );
        assert_eq!(
            m2m_issuer("https://id.lullaby.test/"),
            "https://id.lullaby.test/m2m"
        );
        assert_eq!(M2M_AUDIENCE, "lullaby-api");
    }

    /// M3a: `verify_org_m2m_token` takes RS256 tokens of the ring with the M2M issuer and audience
    /// and nothing else: not a person's token, not a wrong audience, not an expired or unsigned or
    /// HS256 one, and with no ring there is nothing to sign with or verify against.
    #[test]
    fn verify_org_m2m_token_refuses_everything_else() {
        let svc = rs256_jwt_service();
        let org = Uuid::new_v4().to_string();
        let good = OrgM2mClaims {
            iss: m2m_issuer(TEST_ISSUER),
            sub: "m2m:m2m_0123456789abcdef0123456789abcdef".to_string(),
            aud: vec![M2M_AUDIENCE.to_string()],
            azp: "m2m_0123456789abcdef0123456789abcdef".to_string(),
            org_id: org,
            scope: "events:read".to_string(),
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            jti: Uuid::new_v4().to_string(),
        };
        assert!(svc
            .verify_org_m2m_token(&svc.sign_access(&good).unwrap())
            .is_ok());

        // A person's token: the issuer and the audience are the service's.
        let user = mint(&svc, None);
        assert!(matches!(
            svc.verify_org_m2m_token(&user),
            Err(Error::InvalidToken)
        ));
        let mut wrong = good.clone();
        wrong.iss = TEST_ISSUER.to_string();
        assert!(svc
            .verify_org_m2m_token(&svc.sign_access(&wrong).unwrap())
            .is_err());
        let mut wrong = good.clone();
        wrong.aud = vec![TEST_ISSUER.to_string()];
        assert!(svc
            .verify_org_m2m_token(&svc.sign_access(&wrong).unwrap())
            .is_err());
        let mut wrong = good.clone();
        wrong.aud = vec![];
        assert!(svc
            .verify_org_m2m_token(&svc.sign_access(&wrong).unwrap())
            .is_err());
        let mut expired = good.clone();
        expired.iat -= 7200;
        expired.exp = (Utc::now() - Duration::hours(1)).timestamp();
        assert!(matches!(
            svc.verify_org_m2m_token(&svc.sign_access(&expired).unwrap()),
            Err(Error::TokenExpired)
        ));
        // HS256 with the legacy secret, and `alg: none`: no fallback.
        assert!(matches!(
            svc.verify_org_m2m_token(&hs256_token(&good)),
            Err(Error::InvalidToken)
        ));
        {
            use base64::Engine;
            let b64 = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
            let none = format!(
                "{}.{}.",
                b64(r#"{"alg":"none","typ":"JWT"}"#),
                b64(&serde_json::to_string(&good).unwrap())
            );
            assert!(svc.verify_org_m2m_token(&none).is_err());
        }
        // A kid the ring does not hold is an unknown key (the caller may reload once).
        let foreign = {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some("foreign-kid".to_string());
            const PEM: &str = include_str!("../../api/src/testdata/wave4_seed_key.pem");
            encode(
                &header,
                &good,
                &EncodingKey::from_rsa_pem(PEM.as_bytes()).unwrap(),
            )
            .unwrap()
        };
        assert!(matches!(
            svc.verify_org_m2m_token(&foreign),
            Err(Error::UnknownKid(_))
        ));
        // No ring: nothing signs these tokens and nothing verifies them.
        let bare = test_jwt_service();
        assert!(matches!(
            bare.create_org_m2m_token("m2m_x", Uuid::new_v4(), &["events:read".into()]),
            Err(Error::NoSigner)
        ));
        assert!(bare.verify_org_m2m_token(&hs256_token(&good)).is_err());
    }

    proptest! {
        /// Every generated refresh token must be unique.
        #[test]
        fn refresh_tokens_unique(_seed in 0u64..10000) {
            let svc = test_jwt_service();
            let t1 = svc.create_refresh_token();
            let t2 = svc.create_refresh_token();
            prop_assert_ne!(t1, t2);
        }

        /// Refresh token hashing is deterministic.
        #[test]
        fn refresh_hash_deterministic(token in "[a-f0-9]{64}") {
            let h1 = JwtService::hash_refresh_token(&token);
            let h2 = JwtService::hash_refresh_token(&token);
            prop_assert_eq!(h1, h2);
        }

        /// Different refresh tokens produce different hashes.
        #[test]
        fn different_tokens_different_hashes(a in "[a-f0-9]{64}", b in "[a-f0-9]{64}") {
            prop_assume!(a != b);
            prop_assert_ne!(
                JwtService::hash_refresh_token(&a),
                JwtService::hash_refresh_token(&b)
            );
        }

        /// Access tokens created for different users have different `sub` claims.
        #[test]
        fn different_users_different_tokens(_seed in 0u64..1000) {
            let svc = test_jwt_service();
            let u1 = Uuid::new_v4();
            let u2 = Uuid::new_v4();
            let t1 = svc.create_access_token(u1, "a@example.com", None).unwrap();
            let t2 = svc.create_access_token(u2, "b@example.com", None).unwrap();
            prop_assert!(t1 != t2);
            let c1 = svc.verify_access_token(&t1).unwrap();
            let c2 = svc.verify_access_token(&t2).unwrap();
            prop_assert!(c1.sub != c2.sub);
        }

        /// Garbage strings must never decode as valid tokens.
        #[test]
        fn garbage_token_rejected(garbage in "\\PC{1,500}") {
            let svc = test_jwt_service();
            prop_assert!(svc.verify_access_token(&garbage).is_err());
        }

        /// Refresh tokens are always 64 hex characters.
        #[test]
        fn refresh_token_format(_seed in 0u64..1000) {
            let svc = test_jwt_service();
            let token = svc.create_refresh_token();
            prop_assert_eq!(token.len(), 64);
            prop_assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}
