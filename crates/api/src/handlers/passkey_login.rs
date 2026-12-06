//! Passwordless passkey/biometric login — Face ID, fingerprint, security key
//!
//! Two start modes, one finish:
//! * identifier-first: the user gives an email or phone, the challenge lists their passkeys;
//! * discoverable (username-less): no identifier, an empty allow list, and the authenticator
//!   names the user in its response (the user handle is the user's UUID).
//!
//! Both end in `complete_login`, which issues the session and tokens.

use axum::{extract::State, http::HeaderMap, Json};
use chrono::Utc;
use lullaby_common::{User, UserStatus};
use lullaby_core::{
    AuthenticationOutcome, AuthenticationState, DiscoverableState, JwtService, StoredPasskey,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::login::{extract_ip, extract_ua};
use super::mfa_policy::SignInOutcome;
use super::org_sign_in::{require_org_sign_in_by_passkey, SignInError};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

const WEBAUTHN_LOGIN_PREFIX: &str = "webauthn_login:";
/// Ceremony state lifetime, the same for both kinds.
const LOGIN_STATE_TTL_SECS: u64 = 300;
/// Marks a stored discoverable state. Identifier-flow states carry no `kind` field, so states
/// written before this existed still parse.
const DISCOVERABLE_KIND: &str = "discoverable";

type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PasskeyLoginStartRequest {
    /// Email or phone. Missing, null or blank means a discoverable login, so `{}`, `{"email": ""}`
    /// and `{"discoverable": true}` all start one. (`discoverable` needs no field: an unknown key
    /// is ignored, and an identifier always wins over it.)
    #[serde(default, alias = "email")]
    pub identifier: Option<String>,
    /// What the caller can do beyond tokens: `"mfa"` says it can answer the authenticator-code
    /// step, so an adaptive rule that fires on this sign-in may ask for it (`/login/passkey/finish`
    /// then answers the `mfa_required` challenge instead of tokens). A caller that omits it gets
    /// tokens, as before, and the account holder an alert.
    #[serde(default)]
    pub supports: Vec<String>,
}

/// What a client puts in `supports` to say it can answer the step an adaptive rule asks for.
const SUPPORTS_MFA: &str = "mfa";
/// Cache key prefix of the "this ceremony's caller supports the MFA step" mark, kept with the
/// ceremony state under the same session id.
const SUPPORTS_MFA_PREFIX: &str = "webauthn_login_mfa:";

/// What a start request asks for.
#[derive(Debug, PartialEq, Eq)]
enum LoginTarget<'a> {
    Identifier(&'a str),
    Discoverable,
}

impl PasskeyLoginStartRequest {
    fn target(&self) -> LoginTarget<'_> {
        match self.identifier.as_deref().map(str::trim) {
            Some(identifier) if !identifier.is_empty() => LoginTarget::Identifier(identifier),
            // The web SPA sends `{"email": ""}` for a username-less attempt.
            _ => LoginTarget::Discoverable,
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasskeyLoginStartResponse {
    pub challenge: serde_json::Value,
    pub session_id: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PasskeyLoginFinishRequest {
    pub session_id: String,
    pub credential: serde_json::Value,
    /// Which app is making this request (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id (for BFF apps)
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasskeyLoginResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub session_id: String,
}

fn internal_error() -> ApiError {
    ApiError::internal()
}

/// The one answer a discoverable login gives for every way it can fail, so a caller learns
/// nothing about which user handles or credentials exist. The reason goes to the log.
fn discoverable_rejected(reason: &str) -> ApiError {
    tracing::warn!(reason, "Discoverable passkey login rejected");
    ApiError::from_code(
        ErrorCode::PasskeyVerificationFailed,
        "Passkey verification failed",
    )
}

/// Store ceremony state under a fresh opaque id and return the id.
async fn store_login_state(state: &AppState, state_json: &str) -> ApiResult<String> {
    let session_id = Uuid::new_v4().to_string();
    let session_key = format!("{}{}", WEBAUTHN_LOGIN_PREFIX, session_id);
    state
        .storage
        .sessions()
        .store_temp(&session_key, state_json, LOGIN_STATE_TTL_SECS)
        .await
        .map_err(|e| {
            tracing::error!("Failed to store auth state: {}", e);
            internal_error()
        })?;
    Ok(session_id)
}

/// POST /login/passkey/start — Start passwordless passkey authentication
#[utoipa::path(
    post,
    path = "/login/passkey/start",
    tag = "Sign in",
    operation_id = "passkey_login_start",
    request_body = PasskeyLoginStartRequest,
    responses(
        (status = 200, description = "Success", body = PasskeyLoginStartResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    )
)]
pub async fn passkey_login_start(
    State(state): State<AppState>,
    Json(req): Json<PasskeyLoginStartRequest>,
) -> ApiResult<Json<PasskeyLoginStartResponse>> {
    super::sign_in_experience::require_method(&state, super::sign_in_experience::Method::Passkey)
        .await?;
    let started = match req.target() {
        LoginTarget::Identifier(identifier) => start_for_identifier(&state, identifier).await?,
        LoginTarget::Discoverable => start_discoverable(&state).await?,
    };
    // Kept beside the ceremony state, under its session id: the ceremony state itself is
    // unchanged, so states stored before this existed still parse.
    if req.supports.iter().any(|s| s == SUPPORTS_MFA) {
        state
            .storage
            .sessions()
            .store_temp(
                &format!("{SUPPORTS_MFA_PREFIX}{}", started.0.session_id),
                "1",
                LOGIN_STATE_TTL_SECS,
            )
            .await
            .map_err(|e| {
                tracing::error!("Failed to store the passkey MFA opt-in: {}", e);
                internal_error()
            })?;
    }
    Ok(started)
}

async fn start_discoverable(state: &AppState) -> ApiResult<Json<PasskeyLoginStartResponse>> {
    let (challenge, discoverable) =
        state
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| {
                tracing::error!("WebAuthn start_discoverable_authentication failed: {}", e);
                ApiError::internal()
            })?;

    let state_json = tagged_discoverable_state(&discoverable).map_err(|e| {
        tracing::error!("Failed to serialize discoverable state: {}", e);
        internal_error()
    })?;
    let session_id = store_login_state(state, &state_json).await?;

    let challenge_json = serde_json::to_value(&challenge).map_err(|e| {
        tracing::error!("Failed to serialize challenge: {}", e);
        internal_error()
    })?;

    tracing::debug!("Discoverable passkey login challenge issued");

    Ok(Json(PasskeyLoginStartResponse {
        challenge: challenge_json,
        session_id,
    }))
}

/// JSON for the cache: the `DiscoverableState` plus `"kind": "discoverable"`.
fn tagged_discoverable_state(state: &DiscoverableState) -> Result<String, serde_json::Error> {
    let mut value = serde_json::to_value(state)?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "kind".to_string(),
            serde_json::Value::String(DISCOVERABLE_KIND.to_string()),
        );
    }
    serde_json::to_string(&value)
}

/// The two kinds of stored ceremony state.
enum LoginState {
    Identifier(AuthenticationState),
    Discoverable(DiscoverableState),
}

fn parse_login_state(raw: &str) -> Result<LoginState, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(raw)?;
    let is_discoverable =
        value.get("kind").and_then(serde_json::Value::as_str) == Some(DISCOVERABLE_KIND);
    if is_discoverable {
        serde_json::from_value(value).map(LoginState::Discoverable)
    } else {
        serde_json::from_value(value).map(LoginState::Identifier)
    }
}

async fn start_for_identifier(
    state: &AppState,
    identifier: &str,
) -> ApiResult<Json<PasskeyLoginStartResponse>> {
    // Identify supports both phone and email accounts, so passkey login must
    // accept the same identifier that led the user to this method.
    let user = if identifier.starts_with('+') {
        state.storage.users().get_by_phone(identifier).await
    } else {
        state.storage.users().get_by_email(identifier).await
    }
    .map_err(|e| {
        tracing::error!("Database error: {}", e);
        internal_error()
    })?
    .ok_or_else(|| {
        ApiError::from_code(ErrorCode::NoAccount, "No account found for this identifier")
    })?;

    let credentials = super::passkey::load_sign_in_passkeys(state, user.id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to load passkeys: {}", e);
            internal_error()
        })?;

    if credentials.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::NoPasskeys,
            "No passkeys registered for this account",
        ));
    }

    // Start WebAuthn authentication
    let (challenge, auth_state) = state
        .webauthn
        .start_authentication(&user.id.to_string(), &credentials)
        .map_err(|e| {
            tracing::error!("WebAuthn start_authentication failed: {}", e);
            ApiError::internal()
        })?;

    let state_json = serde_json::to_string(&auth_state).map_err(|e| {
        tracing::error!("Failed to serialize auth state: {}", e);
        internal_error()
    })?;
    let session_id = store_login_state(state, &state_json).await?;

    let challenge_json = serde_json::to_value(&challenge).map_err(|e| {
        tracing::error!("Failed to serialize challenge: {}", e);
        internal_error()
    })?;

    tracing::debug!(user_id = %user.id, "Passkey login challenge issued");

    Ok(Json(PasskeyLoginStartResponse {
        challenge: challenge_json,
        session_id,
    }))
}

/// The passkey that signed a login in.
struct Matched {
    /// The passkey's row id.
    id: String,
    user_verified: bool,
    /// What the new session records as its `auth_factor_ref`.
    factor: lullaby_common::factor::FactorRef,
}

/// Apply a verified assertion to the user's passkeys and save the new counter, backup state and
/// last-used time. Returns the passkey that signed.
async fn persist_outcome(
    state: &AppState,
    credentials: &mut [StoredPasskey],
    outcome: AuthenticationOutcome,
) -> ApiResult<Matched> {
    let matched_id = outcome.passkey_id;
    let user_verified = outcome.user_verified;
    if let Some(stored) = credentials.iter_mut().find(|s| s.id == matched_id) {
        if let Some(updated) = outcome.updated_credential {
            stored.credential = updated;
        }
        stored.last_used_at = Some(Utc::now().timestamp());
    }

    if let Some(stored) = credentials.iter().find(|s| s.id == matched_id) {
        super::passkey::persist_authenticated_passkey(state, stored)
            .await
            .map_err(|e| {
                tracing::error!("Failed to save passkey after sign-in: {}", e);
                internal_error()
            })?;
    }
    let credential_id = credentials
        .iter()
        .find(|s| s.id == matched_id)
        .map(|s| s.credential.cred_id().to_vec())
        .ok_or_else(internal_error)?;
    Ok(Matched {
        id: matched_id,
        user_verified,
        factor: lullaby_common::factor::FactorRef::Passkey(hex::encode(credential_id)),
    })
}

/// Identifier flow: the state already names the user.
async fn verify_identifier(
    state: &AppState,
    auth_state: &AuthenticationState,
    credential: &webauthn_rs::prelude::PublicKeyCredential,
) -> ApiResult<(User, Matched)> {
    // Check expiry
    if auth_state.expires_at < Utc::now().timestamp() {
        return Err(ApiError::from_code(
            ErrorCode::SessionExpired,
            "Session expired",
        ));
    }

    let user_id = Uuid::parse_str(&auth_state.user_id).map_err(|_| internal_error())?;

    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            internal_error()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "User not found"))?;

    let mut credentials = super::passkey::load_sign_in_passkeys(state, user.id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to load passkeys: {}", e);
            internal_error()
        })?;

    // Finish authentication
    let outcome = state
        .webauthn
        .finish_authentication(auth_state, credential, &credentials)
        .map_err(|e| {
            tracing::error!("WebAuthn finish_authentication failed: {}", e);
            ApiError::from_code(
                ErrorCode::PasskeyVerificationFailed,
                "Passkey verification failed",
            )
        })?;
    let matched = persist_outcome(state, &mut credentials, outcome).await?;
    Ok((user, matched))
}

/// Discoverable flow: the assertion names the user. Every rejection is the same 401.
async fn verify_discoverable(
    state: &AppState,
    discoverable: &DiscoverableState,
    credential: &webauthn_rs::prelude::PublicKeyCredential,
) -> ApiResult<(User, Matched)> {
    // Untrusted until the signature is verified below: only used to find whose passkeys to load.
    let (user_id, credential_id) = state
        .webauthn
        .identify_discoverable(credential)
        .map_err(|e| discoverable_rejected(&format!("could not identify credential: {e}")))?;

    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            internal_error()
        })?
        .ok_or_else(|| discoverable_rejected("unknown user handle"))?;
    if user.status != UserStatus::Active {
        tracing::warn!(user_id = %user.id, status = ?user.status, "Discoverable login for inactive user");
        return Err(discoverable_rejected("user is not active"));
    }

    let mut credentials = super::passkey::load_sign_in_passkeys(state, user.id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to load passkeys: {}", e);
            internal_error()
        })?;
    if !credentials
        .iter()
        .any(|p| p.credential.cred_id().as_ref() == credential_id.as_slice())
    {
        tracing::warn!(user_id = %user.id, "Discoverable login with a credential the user does not have");
        return Err(discoverable_rejected("unknown credential for user"));
    }

    let outcome = state
        .webauthn
        .finish_discoverable_authentication(discoverable, credential, &credentials)
        .map_err(|e| {
            tracing::warn!(user_id = %user.id, error = %e, "Discoverable assertion failed");
            discoverable_rejected("assertion did not verify")
        })?;
    let matched = persist_outcome(state, &mut credentials, outcome).await?;
    Ok((user, matched))
}

/// A discoverable assertion that verified: whose passkey it was, which one, and
/// whether the authenticator checked the person (user verification).
pub(crate) struct VerifiedAssertion {
    pub user_id: Uuid,
    /// The passkey's row id.
    pub passkey_id: Uuid,
    pub user_verified: bool,
}

/// Verify a discoverable assertion for the first-link proof of an SSO sign-in. It is the sign-in
/// check ([`verify_discoverable`]: the user handle names the account, the credential must be one
/// of its passkeys, passkeys enrolled in an SSO-bound session are ignored) without a session:
/// the caller decides whether the account, the user verification and the anchoring suffice.
/// Every way it can fail is `None`; the reason goes to the log.
pub(crate) async fn verify_link_assertion(
    state: &AppState,
    discoverable: &DiscoverableState,
    credential: &webauthn_rs::prelude::PublicKeyCredential,
) -> Option<VerifiedAssertion> {
    let (user, matched) = verify_discoverable(state, discoverable, credential)
        .await
        .ok()?;
    Some(VerifiedAssertion {
        user_id: user.id,
        passkey_id: Uuid::parse_str(&matched.id).ok()?,
        user_verified: matched.user_verified,
    })
}

/// POST /login/passkey/finish — Complete passwordless passkey authentication
#[utoipa::path(
    post,
    path = "/login/passkey/finish",
    tag = "Sign in",
    operation_id = "passkey_login_finish",
    request_body = PasskeyLoginFinishRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<PasskeyLoginResponse>),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn passkey_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyLoginFinishRequest>,
) -> Result<Json<SignInOutcome<PasskeyLoginResponse>>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    // Load the authentication state
    let session_key = format!("{}{}", WEBAUTHN_LOGIN_PREFIX, req.session_id);
    let state_json = state
        .storage
        .sessions()
        .get_temp(&session_key)
        .await
        .map_err(|e| {
            tracing::error!("Failed to read auth state: {}", e);
            internal_error()
        })?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::InvalidPasskeySession,
                "Invalid or expired session",
            )
        })?;

    // Whether the caller said it can answer the MFA step; the mark goes with the ceremony.
    let supports_mfa_key = format!("{SUPPORTS_MFA_PREFIX}{}", req.session_id);
    let supports_mfa = state
        .storage
        .sessions()
        .get_temp(&supports_mfa_key)
        .await
        .ok()
        .flatten()
        .is_some();
    if supports_mfa {
        let _ = state
            .storage
            .sessions()
            .delete_temp(&supports_mfa_key)
            .await;
    }

    let login_state = parse_login_state(&state_json).map_err(|e| {
        tracing::error!("Failed to parse auth state: {}", e);
        internal_error()
    })?;

    // Parse the credential
    let credential: webauthn_rs::prelude::PublicKeyCredential =
        serde_json::from_value(req.credential).map_err(|e| {
            tracing::error!("Failed to parse credential: {}", e);
            ApiError::from_code(
                ErrorCode::InvalidCredential,
                "The passkey credential could not be read",
            )
        })?;

    let (user, matched) = match login_state {
        LoginState::Identifier(auth_state) => {
            let verified = verify_identifier(&state, &auth_state, &credential).await?;
            // Burn the session
            let _ = state.storage.sessions().delete_temp(&session_key).await;
            verified
        }
        LoginState::Discoverable(discoverable) => {
            // A discoverable ceremony gets one attempt: burn it before verifying so a failed
            // or replayed assertion cannot be retried against the same challenge.
            state
                .storage
                .sessions()
                .delete_temp(&session_key)
                .await
                .map_err(|e| {
                    tracing::error!("Failed to burn discoverable state: {}", e);
                    internal_error()
                })?;
            verify_discoverable(&state, &discoverable, &credential).await?
        }
    };

    complete_login(
        &state,
        &headers,
        user,
        matched,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
        supports_mfa,
    )
    .await
}

/// Issue the session and tokens for a verified passkey login. Passkey login asks for no second
/// step, except when an adaptive rule fired (`adaptive_mfa`) for a caller that opted in with
/// `supports: ["mfa"]` and the account has an authenticator app: then the answer is the
/// `mfa_required` challenge, finished at `/login/mfa` (the passkey stays in the sign-in's `amr`).
/// Every other flagged sign-in gets its tokens and the account holder an alert. A user-verified
/// assertion (the server checked the UV flag) is recorded as `amr: ["passkey", "uv"]`: possession
/// of the key plus the device's biometric or PIN, two factor classes (`lullaby_common::amr`), so
/// the token carries `mfa` and `urn:lullaby:mfa` and the console's admin MFA rule and
/// organization MFA count it (product decision). One without user verification (only
/// when `webauthn.require_user_verification` is off) records nothing.
async fn complete_login(
    state: &AppState,
    headers: &HeaderMap,
    mut user: User,
    matched: Matched,
    client_id: Option<&str>,
    app_source_hint: Option<&str>,
    supports_mfa: bool,
) -> Result<Json<SignInOutcome<PasskeyLoginResponse>>, SignInError> {
    let Matched {
        id: matched_id,
        user_verified,
        factor,
    } = matched;
    // Suspended and deleted accounts never get a session, whichever passkey
    // path brought them here. The reason stays in the log.
    if user.status != UserStatus::Active {
        tracing::warn!(user_id = %user.id, status = ?user.status, "Passkey login for inactive user");
        return Err(discoverable_rejected("inactive user").into());
    }
    // The organization that owns the account's email domain may require SSO: a
    // passkey is refused like any other method, unless it keeps the password fallback or this is
    // an owner's break-glass with a passkey anchored for the organization.
    let passkey_id = Uuid::parse_str(&matched_id).map_err(|_| internal_error())?;
    require_org_sign_in_by_passkey(state, headers, &user, passkey_id).await?;

    let client_ip = extract_ip(headers);
    let user_agent = extract_ua(headers);

    // The adaptive rules, as for every first factor. The challenge is not password-first, so it
    // sits outside the lockout gate; with no app to ask for there is nothing to challenge.
    let adaptive = super::adaptive_mfa::adaptive_reason(
        state,
        &user,
        &super::adaptive_mfa::SignInContext::from_headers(
            headers,
            lullaby_common::amr::method::PASSKEY,
        ),
    )
    .await;
    if let (Some(reason), true, true) = (adaptive, supports_mfa, user.has_totp()) {
        tracing::info!(user_id = %user.id, adaptive_reason = reason.as_str(), "Passkey sign-in flagged: authenticator code required");
        let challenge = super::login::create_mfa_challenge(
            state,
            &user,
            Some(reason),
            lullaby_common::amr::method::PASSKEY,
        )
        .await?;
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }

    // Complete login
    user.last_login = Some(Utc::now());
    user.failed_login_attempts = 0;
    user.locked_until = None;
    let _ = state.storage.users().update(&user).await;

    // Issue tokens with full claims (phone, roles)
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims for passkey login
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::fresh_sign_in(),
        )
        .client(client_id),
    )
    .await;

    let refresh_token = state.jwt_service.create_refresh_token();
    let refresh_token_hash = JwtService::hash_refresh_token(&refresh_token);

    // Device info: the app's X-Device-Name / X-Device-OS when sent, else the User-Agent
    let device = lullaby_storage::device_info_from_headers(
        &user_agent,
        headers.get("x-device-name").and_then(|v| v.to_str().ok()),
        headers.get("x-device-os").and_then(|v| v.to_str().ok()),
    );
    // Resolve geographic info from IP
    let geo = state.geoip.lookup(&client_ip);

    let app_source = super::login::effective_app_source(app_source_hint, client_id).to_string();
    super::login::enforce_session_limit_for_app(state, user.id, &app_source).await;

    let now = Utc::now();
    let mut session = super::login::new_session(state, user.id, refresh_token_hash, client_id)
        .await
        .with_metadata(
            if user_agent.is_empty() {
                None
            } else {
                Some(user_agent.to_string())
            },
            if client_ip.is_empty() {
                None
            } else {
                Some(client_ip.to_string())
            },
        )
        .with_app_source(Some(app_source.clone()), client_id.map(str::to_string))
        .with_device_info(
            device.device_name,
            device.device_type,
            device.os,
            device.browser,
        )
        .with_geo_info(
            geo.as_ref().and_then(|g| g.country.clone()),
            geo.as_ref().and_then(|g| g.country_code.clone()),
            geo.as_ref().and_then(|g| g.city.clone()),
        )
        .with_auth_factor_ref(Some(factor));

    let (access_token, expires_in) = {
        let methods = lullaby_common::amr::passkey_methods(user_verified);
        let audience = state.sign_in_audience(client_id).await;
        let access_token = state
            .jwt_service
            .create_access_token_with_rbac_for_session(
                user.id,
                user.token_email(),
                user.name.as_deref(),
                phone_ref,
                Some(user.phone_verified),
                lullaby_claims,
                audience.as_deref(),
                user_verified.then_some(&methods[..]),
                session.id,
            )
            .map_err(|e| {
                tracing::error!("Failed to create access token: {}", e);
                ApiError::internal()
            })?;
        // The session records the same assurance as the token.
        session.assurance =
            lullaby_common::SessionAssurance::verified(user_verified.then_some(&methods[..]), now);
        state
            .storage
            .sessions()
            .create(&session)
            .await
            .map_err(|e| {
                tracing::error!("Failed to create session: {}", e);
                ApiError::internal()
            })?;
        (access_token, state.config.jwt.access_token_ttl_secs)
    };

    tracing::info!(user_id = %user.id, passkey_id = %matched_id, "Passkey login complete (biometric/passwordless)");

    super::login::fire_login_events_with(
        state,
        &user,
        super::login::LoginEvent::new(
            &client_ip,
            &user_agent,
            lullaby_common::LoginMethod::Passkey,
            client_id,
            app_source_hint,
        )
        .flagged(adaptive),
    )
    .await;

    Ok(Json(SignInOutcome::Tokens(PasskeyLoginResponse {
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in,
        session_id: session.id.to_string(),
    })))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use lullaby_core::WebAuthnService;
    use serde_json::json;

    use super::{
        parse_login_state, tagged_discoverable_state, LoginState, LoginTarget,
        PasskeyLoginStartRequest, WEBAUTHN_LOGIN_PREFIX,
    };
    use crate::test_support::{app_for, request_json, test_database_url, test_state};

    fn parse(body: &str) -> PasskeyLoginStartRequest {
        serde_json::from_str(body).expect("request parses")
    }

    #[test]
    fn accepts_current_identifier_contract() {
        let request = parse(r#"{"identifier":"+919876543210"}"#);
        assert_eq!(request.target(), LoginTarget::Identifier("+919876543210"));
    }

    #[test]
    fn keeps_email_alias_for_existing_clients() {
        let request = parse(r#"{"email":"user@example.com"}"#);
        assert_eq!(
            request.target(),
            LoginTarget::Identifier("user@example.com")
        );
    }

    #[test]
    fn identifier_is_trimmed() {
        let request = parse(r#"{"identifier":"  user@example.com "}"#);
        assert_eq!(
            request.target(),
            LoginTarget::Identifier("user@example.com")
        );
    }

    #[test]
    fn missing_null_or_blank_identifier_is_discoverable() {
        for body in [
            r#"{}"#,
            r#"{"discoverable":true}"#,
            r#"{"discoverable":false}"#,
            r#"{"email":""}"#,
            r#"{"identifier":"   "}"#,
            r#"{"identifier":null}"#,
        ] {
            assert_eq!(parse(body).target(), LoginTarget::Discoverable, "{body}");
        }
    }

    #[test]
    fn identifier_wins_over_the_discoverable_flag() {
        let request = parse(r#"{"identifier":"user@example.com","discoverable":true}"#);
        assert_eq!(
            request.target(),
            LoginTarget::Identifier("user@example.com")
        );
    }

    #[test]
    fn stored_discoverable_state_is_tagged_and_round_trips() {
        let service =
            WebAuthnService::new("localhost", "http://localhost:3005", "Lullaby").expect("service");
        let (_challenge, discoverable) = service
            .start_discoverable_authentication()
            .expect("start discoverable");
        let json = tagged_discoverable_state(&discoverable).expect("serializes");
        assert!(json.contains(r#""kind":"discoverable""#), "{json}");
        match parse_login_state(&json).expect("parses") {
            LoginState::Discoverable(back) => assert_eq!(back.expires_at, discoverable.expires_at),
            LoginState::Identifier(_) => panic!("tagged state parsed as identifier flow"),
        }
    }

    #[test]
    fn untagged_state_is_never_read_as_discoverable() {
        // An identifier-flow state has no `kind`; one that is not a valid AuthenticationState is
        // an error rather than being taken for a discoverable ceremony.
        assert!(parse_login_state(r#"{"expires_at":1}"#).is_err());
        assert!(parse_login_state("not json").is_err());
    }

    /// Needs a database: ceremony state lives in `temp_data`. Skipped (returns early) when
    /// `LULLABY_TEST_DATABASE_URL` is unset.
    #[tokio::test(flavor = "multi_thread")]
    async fn discoverable_start_returns_an_empty_allow_list_and_a_tagged_session() {
        let Some(_) = test_database_url() else {
            return;
        };
        let state = test_state().await;
        let app = app_for(state.clone()).await;

        for body in [
            json!({}),
            json!({"discoverable": true}),
            json!({"email": ""}),
        ] {
            let resp = request_json(&app, Method::POST, "/login/passkey/start", &body).await;
            assert_eq!(resp.status, StatusCode::OK, "{body}");
            let out = resp.json();
            let session_id = out["session_id"].as_str().expect("session_id");
            assert!(!session_id.is_empty());
            let allow = &out["challenge"]["publicKey"]["allowCredentials"];
            assert!(
                allow.is_null() || allow.as_array().is_some_and(Vec::is_empty),
                "allowCredentials must be empty: {allow}"
            );
            assert!(out["challenge"]["publicKey"]["challenge"].is_string());

            let key = format!("{WEBAUTHN_LOGIN_PREFIX}{session_id}");
            let stored = state
                .storage
                .sessions()
                .get_temp(&key)
                .await
                .expect("read state")
                .expect("state stored");
            assert!(matches!(
                parse_login_state(&stored).expect("parses"),
                LoginState::Discoverable(_)
            ));

            // A malformed credential is a 400 and does not leak anything about accounts.
            let finish = request_json(
                &app,
                Method::POST,
                "/login/passkey/finish",
                &json!({"session_id": session_id, "credential": {"id": "x"}}),
            )
            .await;
            assert_eq!(finish.status, StatusCode::BAD_REQUEST);

            state
                .storage
                .sessions()
                .delete_temp(&key)
                .await
                .expect("cleanup");
        }
    }

    /// A completed passkey sign-in clears the lockout book; today it cleared only the
    /// legacy columns. Needs the test database.
    #[tokio::test(flavor = "multi_thread")]
    async fn passkey_sign_in_clears_the_lockout_book() {
        use axum::extract::State;
        use axum::{Extension, Json};
        use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
        let Some(_) = test_database_url() else {
            return;
        };
        let state = test_state().await;
        state.jwt_service.add_expected_audience("test-native");
        let app = app_for(state.clone()).await;
        let user = lullaby_common::User::new(
            format!("passkey-book-{}@example.invalid", uuid::Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();
        for _ in 0..3 {
            state
                .storage
                .lockout()
                .record_failure(user.id, 5)
                .await
                .unwrap();
        }
        let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
        let Json(reg) = super::super::passkey::passkey_register_start(
            State(state.clone()),
            Extension(user.id),
            axum::http::HeaderMap::new(),
            None,
            None,
        )
        .await
        .unwrap();
        let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
        let created = authenticator
            .do_registration(
                origin.clone(),
                serde_json::from_value(reg.challenge).unwrap(),
            )
            .unwrap();
        let _added = super::super::passkey::passkey_register_finish(
            State(state.clone()),
            Extension(user.id),
            None,
            None,
            Json(super::super::passkey::PasskeyFinishRequest {
                session_id: reg.session_id,
                name: "Soft key".into(),
                credential: serde_json::to_value(&created).unwrap(),
            }),
        )
        .await
        .unwrap();
        let start = request_json(
            &app,
            Method::POST,
            "/login/passkey/start",
            &json!({"identifier": user.email}),
        )
        .await;
        assert_eq!(start.status, StatusCode::OK, "{}", start.text());
        let start = start.json();
        let assertion = authenticator
            .do_authentication(
                origin,
                serde_json::from_value(start["challenge"].clone()).unwrap(),
            )
            .unwrap();
        let finish = request_json(
            &app,
            Method::POST,
            "/login/passkey/finish",
            &json!({
                "session_id": start["session_id"],
                "credential": serde_json::to_value(&assertion).unwrap(),
                "client_id": "test-native",
            }),
        )
        .await;
        assert_eq!(finish.status, StatusCode::OK, "{}", finish.text());
        assert!(
            state
                .storage
                .lockout()
                .get(user.id)
                .await
                .unwrap()
                .is_none(),
            "a completed passkey sign-in starts the book over"
        );
        state.storage.users().delete(user.id).await.unwrap();
    }

    /// A full passkey sign-in with a software authenticator: register through the real
    /// handlers, sign in by identifier, use the session, and replay the answer. Needs the test
    /// database.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_registered_passkey_signs_in_once_per_challenge() {
        use axum::extract::State;
        use axum::{Extension, Json};
        use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
        let Some(_) = test_database_url() else {
            return;
        };
        let state = test_state().await;
        // Boot registers every client's audience; the test state has none of them.
        state.jwt_service.add_expected_audience("test-native");
        let app = app_for(state.clone()).await;
        let user = lullaby_common::User::new(
            format!("passkey-login-{}@example.invalid", uuid::Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();
        let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();

        let Json(reg) = super::super::passkey::passkey_register_start(
            State(state.clone()),
            Extension(user.id),
            axum::http::HeaderMap::new(),
            None,
            None,
        )
        .await
        .unwrap();
        let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
        let created = authenticator
            .do_registration(
                origin.clone(),
                serde_json::from_value(reg.challenge).unwrap(),
            )
            .unwrap();
        let _added = super::super::passkey::passkey_register_finish(
            State(state.clone()),
            Extension(user.id),
            None,
            None,
            Json(super::super::passkey::PasskeyFinishRequest {
                session_id: reg.session_id,
                name: "Soft key".into(),
                credential: serde_json::to_value(&created).unwrap(),
            }),
        )
        .await
        .unwrap();

        let start = request_json(
            &app,
            Method::POST,
            "/login/passkey/start",
            &json!({"identifier": user.email}),
        )
        .await;
        assert_eq!(start.status, StatusCode::OK, "{}", start.text());
        let start = start.json();
        let assertion = authenticator
            .do_authentication(
                origin,
                serde_json::from_value(start["challenge"].clone()).unwrap(),
            )
            .unwrap();
        let body = json!({
            "session_id": start["session_id"],
            "credential": serde_json::to_value(&assertion).unwrap(),
            "client_id": "test-native",
        });
        let finish = request_json(&app, Method::POST, "/login/passkey/finish", &body).await;
        assert_eq!(finish.status, StatusCode::OK, "{}", finish.text());
        let tokens = finish.json();
        for field in [
            "access_token",
            "refresh_token",
            "token_type",
            "expires_in",
            "session_id",
        ] {
            assert!(!tokens[field].is_null(), "missing {field}");
        }
        // The session works: the session list answers and marks this one current.
        let list = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/sessions")
            .header(
                "authorization",
                format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let list = crate::test_support::send(&app, list).await;
        assert_eq!(list.status, StatusCode::OK, "{}", list.text());
        let current: Vec<_> = list.json()["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["is_current"] == true)
            .map(|s| s["id"].clone())
            .collect();
        assert_eq!(current, vec![tokens["session_id"].clone()]);

        // The same answer to the same challenge is refused.
        let replay = request_json(&app, Method::POST, "/login/passkey/finish", &body).await;
        assert!(
            replay.status.is_client_error(),
            "replay got {}",
            replay.status
        );
        let _ = state.storage.users().delete(user.id).await;
    }

    /// Needs a database (state lookup). Skipped when `LULLABY_TEST_DATABASE_URL` is unset.
    #[tokio::test(flavor = "multi_thread")]
    async fn finish_with_an_unknown_session_is_401() {
        let Some(_) = test_database_url() else {
            return;
        };
        let app = app_for(test_state().await).await;
        let resp = request_json(
            &app,
            Method::POST,
            "/login/passkey/finish",
            &json!({"session_id": "does-not-exist", "credential": {}}),
        )
        .await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert_eq!(resp.json()["error"], "invalid_passkey_session");
    }
}
