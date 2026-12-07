use super::org_sign_in::{
    finish_break_glass, require_org_sign_in, require_org_sign_in_by_password, BreakGlass,
    SignInError, SignInMethod,
};
use crate::protection::{self, Ctx, Pre, Who};
use axum::{extract::State, http::HeaderMap, Json};
use chrono::Utc;
use lullaby_common::protection::Surface;
use lullaby_common::Session;
use lullaby_core::{verify_backup_code_async, AuthenticationState, JwtService, PasswordService};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

use super::adaptive_mfa::AdaptiveReason;

/// The client address resolved once per request by
/// [`crate::client_ip::client_ip_middleware`] (Cloudflare, proxy chain and BFF
/// forwarder rules live there). Empty when the middleware did not run.
pub fn extract_ip(headers: &HeaderMap) -> String {
    crate::client_ip::from_headers(headers)
}

/// Extract User-Agent from headers
pub fn extract_ua(headers: &HeaderMap) -> String {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Extract optional X-Device-Name header (sent by mobile apps for richer device identification).
pub fn extract_device_name(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-device-name")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// Extract optional X-Device-OS header (sent by mobile apps).
pub fn extract_device_os(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-device-os")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    /// Optional device fingerprint for trusted device check
    #[serde(default)]
    pub device_fingerprint: Option<String>,
    /// Which app is making this request (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id (for BFF apps)
    #[serde(default)]
    pub client_id: Option<String>,
    /// Turnstile token; required when the sign-in experience enables captcha. A registered
    /// native `client_id` skips it.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// What the caller can show beyond the basics: `"password_change"` says it can show the
    /// change-password step that follows the second factor when the password is in a known
    /// breach (`sign_in_breach`). A caller that omits it gets tokens after the second factor.
    #[serde(default)]
    pub supports: Vec<String>,
}

/// Unified login response — either full tokens or an MFA challenge.
/// The client checks `requires_mfa`: if true, it must call `/login/mfa`
/// with the `mfa_token` + a TOTP/backup code to get real tokens.
#[derive(Debug, Default, Serialize, utoipa::ToSchema)]
pub struct LoginResponse {
    /// Only present when MFA is NOT required (login complete).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    /// UUID of the created session (for X-Session-Id / session management).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,

    /// MFA challenge fields — present when `requires_mfa` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_mfa: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_methods: Option<Vec<String>>,
    /// With `requires_mfa`: the user has no second factor and the MFA policy is `mandatory`.
    /// `mfa_token` then only authorizes enrolling one (`/2fa/totp/setup|enable`,
    /// `/2fa/passkey/register/*`); after that, `/login/mfa` with the same token finishes the login.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_required: Option<bool>,
    /// Login is complete but the user has no second factor and the MFA policy asks clients to
    /// offer enrollment (`prompt_only_at_sign_in`, `prompt_at_sign_in_and_sign_up`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_prompt: Option<bool>,
    /// With `requires_mfa` on a password sign-in: the adaptive MFA signal that forced the step
    /// (`new_country`, `untrusted_device`, `inactivity`, `geo_velocity`, `recent_failures`,
    /// `password_breached`; an open set: clients treat an unknown value as "a step is required").
    /// Absent when none fired, and always absent on the passwordless sign-ins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The password was right but is a starting password an administrator set
    /// (`must_reset_password`): no tokens; set a new one with `POST /login/password-change`
    /// and [`Self::password_change_token`], then sign in again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_change_required: Option<bool>,
    /// With `password_change_required`: single use, 5 minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_change_token: Option<String>,
}

// ── MFA verification types ──────────────────────────────────────────

pub(crate) const MFA_CHALLENGE_PREFIX: &str = "mfa_challenge:";

/// Marks an MFA challenge that only the authenticator app may finish: the second step of an
/// owner's break-glass sign-in. The value is the organization's id.
const BREAK_GLASS_PREFIX: &str = "mfa_break_glass:";

async fn mark_break_glass(
    state: &AppState,
    mfa_token: &str,
    grant: BreakGlass,
) -> Result<(), ApiError> {
    state
        .storage
        .sessions()
        .store_temp(
            &format!("{BREAK_GLASS_PREFIX}{mfa_token}"),
            &grant.org_id.to_string(),
            state.config.security.mfa_challenge_ttl_secs,
        )
        .await
        .map_err(|e| {
            // Without the mark a backup code could finish the sign-in: refuse, fail closed.
            tracing::error!("Failed to mark a break-glass MFA challenge: {}", e);
            ApiError::internal()
        })
}

/// The break-glass mark of a challenge. A failed read refuses the request.
async fn break_glass_of(state: &AppState, mfa_token: &str) -> Result<Option<BreakGlass>, ApiError> {
    let mark = state
        .storage
        .sessions()
        .get_temp(&format!("{BREAK_GLASS_PREFIX}{mfa_token}"))
        .await
        .map_err(|e| {
            tracing::error!("Failed to read a break-glass mark: {}", e);
            ApiError::internal()
        })?;
    Ok(mark
        .and_then(|org| Uuid::parse_str(&org).ok())
        .map(|org_id| BreakGlass { org_id }))
}

/// `403 {"error":"sso_required"}`: the second factor offered cannot finish a break-glass sign-in.
fn break_glass_needs_the_app() -> ApiError {
    ApiError::from_code(
        ErrorCode::SsoRequired,
        "This organization requires single sign-on",
    )
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct MfaVerifyRequest {
    pub mfa_token: String,
    pub code: String,
    /// "totp" or "backup" — defaults to "totp" if omitted.
    #[serde(default = "default_mfa_method")]
    pub method: String,
    /// If true, trust this device for 30 days (skip MFA next time)
    #[serde(default)]
    pub trust_device: bool,
    /// Device fingerprint to remember
    #[serde(default)]
    pub device_fingerprint: Option<String>,
    /// Which app is making this request (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id (for BFF apps)
    #[serde(default)]
    pub client_id: Option<String>,
}

fn default_mfa_method() -> String {
    "totp".to_string()
}

/// Store an MFA challenge for `user` and build the `mfa_required` response. `reason` is the
/// adaptive MFA signal that forced the step, if one did: it goes into the response and is kept
/// with the challenge for the audit event the completed sign-in writes.
pub(crate) async fn create_mfa_challenge(
    state: &AppState,
    user: &lullaby_common::User,
    reason: Option<AdaptiveReason>,
    first_factor: &str,
) -> Result<LoginResponse, ApiError> {
    create_mfa_challenge_with(state, user, reason, reason, first_factor).await
}

/// [`create_mfa_challenge`] with the reason shown in the response (`shown`) apart from the one
/// kept for the audit event (`remembered`). The passwordless sign-ins keep the reason and show
/// none, so their response stays what it was before adaptive MFA reached them.
pub(crate) async fn create_mfa_challenge_with(
    state: &AppState,
    user: &lullaby_common::User,
    shown: Option<AdaptiveReason>,
    remembered: Option<AdaptiveReason>,
    first_factor: &str,
) -> Result<LoginResponse, ApiError> {
    let reason = shown;
    let mfa_id = Uuid::new_v4().to_string();
    let challenge_key = format!("{}{}", MFA_CHALLENGE_PREFIX, mfa_id);

    state
        .storage
        .sessions()
        .store_temp(
            &challenge_key,
            &user.id.to_string(),
            state.config.security.mfa_challenge_ttl_secs,
        )
        .await
        .map_err(|e| {
            tracing::error!("Failed to store MFA challenge: {}", e);
            ApiError::internal()
        })?;

    super::mfa_policy::remember_first_factor(state, &mfa_id, first_factor).await?;
    if let Some(reason) = remembered {
        super::adaptive_mfa::remember_reason(state, &mfa_id, reason).await;
    }

    let mut methods = Vec::new();
    if user.has_totp() {
        methods.push("totp".to_string());
    }
    // After a passkey sign-in a second passkey prompt would be no second step: offer the others.
    if user.has_passkeys() && first_factor != lullaby_common::amr::method::PASSKEY {
        methods.push("passkey".to_string());
    }
    if !user.backup_codes.is_empty() {
        methods.push("backup".to_string());
    }

    crate::sign_in_counters::note_mfa_required();
    Ok(LoginResponse {
        access_token: None,
        refresh_token: None,
        token_type: None,
        expires_in: None,
        session_id: None,
        requires_mfa: Some(true),
        mfa_token: Some(mfa_id),
        mfa_methods: Some(methods),
        enrollment_required: None,
        mfa_prompt: None,
        reason: reason.map(|r| r.as_str().to_string()),
        password_change_required: None,
        password_change_token: None,
    })
}

// ── Lockout gate ────────────────────────────────────────────────────

/// Which route asks the lockout gate; each keeps the status it always had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GateRoute {
    /// `/login`, `/login/ldap` and a password-first `/login/mfa`: 403, 503 when unreadable.
    Password,
    /// `/login/phone`: 429, 500 when unreadable (as before).
    Phone,
}

/// Why the gate refused: the code, its message and, for a lock, the seconds until it ends
/// (sent as `retry_after` and `Retry-After`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GateRefusal {
    pub code: ErrorCode,
    pub message: &'static str,
    pub retry_after: Option<u64>,
}

impl From<GateRefusal> for ApiError {
    fn from(r: GateRefusal) -> Self {
        let err = ApiError::from_code(r.code, r.message);
        match r.retry_after {
            Some(seconds) => err.with_retry_after(seconds),
            None => err,
        }
    }
}

impl From<GateRefusal> for SignInError {
    fn from(r: GateRefusal) -> Self {
        SignInError::Api(r.into())
    }
}

/// The message of a lockout refusal. The wait is in `retry_after`, so the sentence has no count.
pub(super) const LOCKED_MESSAGE: &str =
    "This account is temporarily locked after too many failed attempts.";

/// The decision of the lockout gate from what the book said. Pure, so it is tested without a
/// database: a read error fails closed, a locked row refuses with `Retry-After`, and with
/// `progressive_lockout` off nothing is refused (the book still records failures).
pub(super) fn gate_from(
    read: lullaby_common::Result<Option<lullaby_common::AccountLockout>>,
    progressive_lockout: bool,
    route: GateRoute,
) -> Result<(), GateRefusal> {
    if !progressive_lockout {
        return Ok(());
    }
    match read {
        Err(e) => {
            tracing::error!("Failed to check lockout: {}", e);
            Err(match route {
                GateRoute::Password => GateRefusal {
                    code: ErrorCode::ProtectionUnavailable,
                    message: "Sign-in is temporarily unavailable. Try again shortly.",
                    retry_after: None,
                },
                GateRoute::Phone => GateRefusal {
                    code: ErrorCode::InternalError,
                    message: crate::error::INTERNAL_MESSAGE,
                    retry_after: None,
                },
            })
        }
        Ok(Some(lockout)) if lockout.is_locked() => {
            let remaining = lockout.seconds_until_unlock();
            // A password sign-in answers `account_locked` (403); the phone route keeps the 429 it
            // always sent, as `rate_limited`.
            let code = match route {
                GateRoute::Password => ErrorCode::AccountLocked,
                GateRoute::Phone => ErrorCode::RateLimited,
            };
            Err(GateRefusal {
                code,
                message: LOCKED_MESSAGE,
                retry_after: Some(remaining.max(1)),
            })
        }
        Ok(_) => Ok(()),
    }
}

/// The one lockout gate for the password routes. With `progressive_lockout` off it does not
/// even read the book.
pub(super) async fn lockout_gate(
    state: &AppState,
    user_id: Uuid,
    route: GateRoute,
) -> Result<(), GateRefusal> {
    if !state.config.security.progressive_lockout {
        return Ok(());
    }
    let gate = gate_from(state.storage.lockout().get(user_id).await, true, route);
    if let Err(refusal) = &gate {
        tracing::warn!(
            user_id = %user_id,
            code = refusal.code.as_str(),
            retry_after_secs = refusal.retry_after,
            "Sign-in refused by the lockout gate"
        );
    }
    gate
}

/// Whether the challenge `mfa_token` began with a password (`/login`, `/login/phone`,
/// `/login/ldap`). Only then do its second-factor failures count toward the lockout: a
/// stranger can start one with a guessed password, but a challenge a phone code, a link or a
/// social sign-in started needs the phone, the mailbox or the account first.
async fn begins_with_a_password(state: &AppState, mfa_token: &str) -> bool {
    super::mfa_policy::peek_first_factor(state, mfa_token)
        .await
        .is_some_and(|first| first == lullaby_common::amr::method::PASSWORD || first == "ldap")
}

/// A fixed Argon2id hash with the parameters real hashes use, of a password nobody has. An
/// identifier no account answers to is checked against it, so the refusal costs one hash like
/// a wrong password does and the response time does not tell the two apart.
const UNKNOWN_IDENTIFIER_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$24spD1HiAgZ3pcGlKHbMng$9KV7BoFoP9o+1XRhuO+F45siqmffz2UPY3MP0/xXTRA";

/// The passwords [`spend_a_verify`] was called with, so a test can count the extra hashes one
/// request cost. Tests use a unique password per request.
#[cfg(test)]
pub(super) static SPENT_VERIFIES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// One Argon2 verify of `password` against a fixed hash, result ignored: the work a wrong
/// password costs, spent when the identifier is unknown (or its account is gone).
pub(super) async fn spend_a_verify(password: &str) {
    #[cfg(test)]
    {
        if let Ok(mut spent) = SPENT_VERIFIES.lock() {
            spent.push(password.to_string());
        }
    }
    let _ =
        PasswordService::verify_async(password.to_string(), UNKNOWN_IDENTIFIER_HASH.to_string())
            .await;
}

/// The refusal for an identifier no live account answers to: the same 401 "Invalid
/// credentials" as a wrong password, after the same hashing work.
pub(super) async fn unknown_identifier(password: &str) -> SignInError {
    spend_a_verify(password).await;
    ApiError::from_code(ErrorCode::InvalidCredentials, "Invalid credentials").into()
}

/// Records one failed password (or second-factor) check in the lockout book and, when that
/// failure began a new lockout level, writes the `Identifier.Lockout` audit event (which fires
/// its hook). The book is written whether or not `progressive_lockout` is on: off only
/// stops the gate refusing. A failed write is logged and the sign-in is still refused.
pub(super) async fn record_credential_failure(
    state: &AppState,
    user_id: Uuid,
    source: &str,
    ip: &str,
    ua: &str,
) {
    let max = state.config.security.max_login_attempts;
    match state.storage.lockout().record_failure(user_id, max).await {
        Ok(recorded) if recorded.began_lockout => {
            tracing::warn!(
                user_id = %user_id,
                consecutive_lockouts = recorded.lockout.consecutive_lockouts,
                "Account locked due to failed attempts"
            );
            let event = lullaby_common::audit::AuditEvent::new(
                lullaby_common::audit::key::IDENTIFIER_LOCKOUT,
            )
            .actor(lullaby_common::audit::AuditActor::system(source))
            .target(lullaby_common::audit::AuditTarget::new("user", user_id))
            .context_from(Some(ip), Some(ua), None);
            let _ = state.storage.audit().record_event(&event).await;
            // The holder hears of it: an e-mail where there is an address, and a push through
            // the `Security.Alert` hook.
            super::security_alert::raise_account(
                state,
                None,
                super::security_alert::AlertKind::AccountLocked,
                user_id,
                true,
            )
            .await;
        }
        Ok(_) => {}
        Err(e) => tracing::error!(user_id = %user_id, "Failed to record lockout failure: {}", e),
    }
}

/// Clears the lockout book: a sign-in completed, or the secret changed. A failed delete is
/// logged and never blocks the sign-in, whose credentials were already proven.
pub(crate) async fn reset_lockout(state: &AppState, user_id: Uuid) {
    if let Err(e) = state.storage.lockout().reset(user_id).await {
        tracing::error!(user_id = %user_id, "Failed to reset lockout: {}", e);
    }
}

/// The refusal of a failing credential check at the hard level of a protection signal: 429 with
/// `Retry-After` (the seconds left in the window). Only ever sent in place of a failure body.
pub(super) fn throttled(wait: u64) -> SignInError {
    ApiError::from_code(
        ErrorCode::RateLimited,
        "Too many attempts. Try again later.",
    )
    .with_retry_after(wait)
    .into()
}

/// The refusal for an identifier no live account answers to (see [`unknown_identifier`]), after
/// counting the failure like a known account's. At the hard level it is the 429 a failing
/// known account gets, so the two cannot be told apart.
pub(super) async fn unknown_identifier_counted(
    state: &AppState,
    ctx: &Ctx,
    pre: &Pre,
    identifier: &str,
    password: &str,
) -> SignInError {
    let refusal = unknown_identifier(password).await;
    protection::password_failed(state, ctx, Who::Identifier(identifier)).await;
    match pre.refusal(false) {
        Some(wait) => throttled(wait),
        None => refusal,
    }
}

/// Counts a failed second factor: the lockout book for a password-first challenge, and the
/// protection counters for every one (S1 only for password-first, S2 always).
pub(super) async fn second_factor_failed(
    state: &AppState,
    ctx: &Ctx,
    user_id: Uuid,
    password_first: bool,
    source: &str,
    ip: &str,
    ua: &str,
) {
    if password_first {
        record_credential_failure(state, user_id, source, ip, ua).await;
    }
    protection::second_factor_failed(state, ctx, Who::Account(user_id), password_first).await;
}

// ── Login handler ───────────────────────────────────────────────────

#[utoipa::path(
    post,
    path = "/login",
    tag = "Sign in",
    operation_id = "login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Success", body = LoginResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    super::sign_in_experience::require_captcha(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await?;
    super::sign_in_experience::require_method(
        &state,
        super::sign_in_experience::Method::Password(super::sign_in_experience::Identifier::Email),
    )
    .await?;
    let client_ip = extract_ip(&headers);
    let user_agent = extract_ua(&headers);
    let device_name_hdr = extract_device_name(&headers);
    let device_os_hdr = extract_device_os(&headers);

    // The stuffing and device signals, read before the password is checked: a tripped client
    // waits, and at the hard level a *failing* check is answered 429 (never a correct one).
    let ctx = Ctx::new(&state, &headers, req.device_fingerprint.as_deref());
    let pre = protection::precheck(&state, &ctx, Surface::Password).await;

    // Resolve identity via credential store (Section 18: Account Integrity)
    let email_normalized = req.email.to_lowercase().trim().to_string();
    // Whether the account proved this address (a verified credential, or the legacy column with
    // `email_verified`). A password alone never signs in by an address nobody proved: anyone
    // could have registered it (security audit 30 Oct 2026).
    let mut email_proven = true;
    let mut user = match state
        .storage
        .credentials()
        .find_by_identifier(lullaby_common::CredentialType::Email, &email_normalized)
        .await
    {
        Ok(Some(cred)) if cred.is_verified => {
            let found = state.storage.users().get(cred.user_id).await.map_err(|e| {
                tracing::error!("Database error: {}", e);
                ApiError::internal()
            })?;
            match found {
                Some(user) => user,
                None => {
                    return Err(unknown_identifier_counted(
                        &state,
                        &ctx,
                        &pre,
                        &email_normalized,
                        &req.password,
                    )
                    .await)
                }
            }
        }
        _ => {
            // Fallback: check legacy users.email column for backward compatibility
            let found = state
                .storage
                .users()
                .get_by_email(&req.email)
                .await
                .map_err(|e| {
                    tracing::error!("Database error: {}", e);
                    ApiError::internal()
                })?;
            let Some(found) = found else {
                return Err(unknown_identifier_counted(
                    &state,
                    &ctx,
                    &pre,
                    &email_normalized,
                    &req.password,
                )
                .await);
            };
            // A retired account (a merged donor keeps its old `users.email`) is refused below,
            // and must not grow a credential row for an address that now belongs to someone else.
            email_proven = !found.status.is_retired()
                && found.email_verified
                && found.email.trim().eq_ignore_ascii_case(&email_normalized);
            if !email_proven {
                // No credential row for an address nobody proved: it would sit beside, and be
                // found before, the real owner's verified one.
                found
            } else {
                // Migrate: create email credential for existing user
                let cred = lullaby_common::Credential {
                    id: uuid::Uuid::new_v4(),
                    user_id: found.id,
                    credential_type: lullaby_common::CredentialType::Email,
                    identifier: req.email.clone(),
                    identifier_normalized: email_normalized.clone(),
                    is_verified: found.email_verified,
                    verified_at: if found.email_verified {
                        Some(Utc::now())
                    } else {
                        None
                    },
                    is_primary: true,
                    metadata: serde_json::json!({}),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    detached_at: None,
                };
                let _ = state.storage.credentials().create(&cred).await;
                tracing::info!(user_id = %found.id, "Migrated email credential from legacy column");
                found
            }
        }
    };

    // A deleted account and a merged donor (its sign-in methods now belong to the survivor) are
    // answered as an identifier nobody holds.
    if user.status.is_retired() {
        return Err(unknown_identifier_counted(
            &state,
            &ctx,
            &pre,
            &email_normalized,
            &req.password,
        )
        .await);
    }

    // Check if account is locked (progressive lockout)
    lockout_gate(&state, user.id, GateRoute::Password).await?;

    // Check if user has a password (email users must have password)
    if !user.has_password() {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::NoPassword,
            "This account does not have a password set",
        )));
    }

    // Verify password
    let valid = PasswordService::verify_async(req.password.clone(), user.password_hash.clone())
        .await
        .map_err(|e| {
            tracing::error!("Password verification error: {}", e);
            ApiError::internal()
        })?;

    if !valid {
        // Record the failure in the lockout book (the only one; the legacy `users` counters are
        // no longer written)
        record_credential_failure(&state, user.id, "login", &client_ip, &user_agent).await;
        protection::password_failed(&state, &ctx, Who::Account(user.id)).await;

        // Record failed login attempt
        fire_login_failure(
            &state,
            &user.email,
            Some(user.id),
            lullaby_common::LoginFailureReason::InvalidCredentials,
            &client_ip,
            &user_agent,
            lullaby_common::LoginMethod::Password,
            req.client_id.as_deref(),
            req.app_source.as_deref(),
            ctx.device_key(),
        )
        .await;

        // At the hard level a failing check is the 429 (the failure above is still recorded).
        if let Some(wait) = pre.refusal(false) {
            return Err(throttled(wait));
        }
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::InvalidCredentials,
            "Invalid credentials",
        )));
    }
    // A correct password: the success the hard level's failure-to-success ratio counts.
    protection::password_correct(&state, &ctx).await;

    // A suspended account gets no tokens: a fresh access token would be accepted by any service
    // that checks tokens against the JWKS alone until it expires. Checked after the password, so
    // the status tells nothing to someone without it.
    if user.status == lullaby_common::UserStatus::Suspended {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::AccountSuspended,
            "This account is suspended",
        )));
    }

    // The address must be the account's proven one. Checked after the password, so the refusal
    // tells nothing to someone without it; the person signs in with an email code instead, which
    // proves the address.
    if !email_proven {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::EmailNotVerified,
            "Verify your email address before signing in",
        )));
    }

    // Organization sign-in policy (enforce_sso / allow_password_login), now that the password
    // is proven: the refusal says nothing about the account to someone without it. An owner of
    // an organization that requires SSO may go on to the authenticator app (break-glass, design
    // §A.12); only that app finishes it, so no trusted device and no other second factor.
    let break_glass = require_org_sign_in_by_password(&state, &user).await?;

    // Check password expiry
    if let Some(changed_at) = user.password_changed_at {
        if super::sign_in_experience::password_policy(&state)
            .await
            .is_expired(changed_at)
        {
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::PasswordExpired,
                "Password has expired. Please reset your password.",
            )));
        }
    }

    // A starting password an administrator set (console-created account): the right password
    // gets no tokens, only a single-use token to choose a new one (`POST
    // /login/password-change`), after which the person signs in again and the MFA policy applies
    // as usual.
    // This is not a completed sign-in, so the lockout book is left alone: the right password
    // here proves nothing the second factor needs.
    if user.must_reset_password {
        return super::password_change::challenge(&state, &user)
            .await
            .map(Json)
            .map_err(Into::into);
    }

    // The lockout book is not reset here: a correct password that still owes a second factor has
    // not completed a sign-in, and the failures are the evidence the second factor needs. It is
    // cleared when the sign-in completes (`fire_login_events_with`).

    // ── MFA gate ────────────────────────────────────────────────────
    // An adaptive MFA signal (new country, untrusted device, inactivity, geo-velocity), when
    // one is switched on and fires, overrides a trusted device below. Without a second factor
    // it never blocks: it only adds an alert (see `adaptive_mfa`).
    // The password is right: is it in a known breach? A finding is an adaptive reason (a person
    // with an authenticator app is challenged even on a trusted device) and an alert; it never
    // refuses the sign-in, and the change step waits for the second factor.
    let breach = super::sign_in_breach::check_at_sign_in(&state, &user, &req.password).await;
    if breach.is_some() {
        super::sign_in_breach::raise_alert(&state, &headers, user.id).await;
    }
    let adaptive = super::adaptive_mfa::adaptive_reason(
        &state,
        &user,
        &super::adaptive_mfa::SignInContext {
            password_breached: breach.is_some(),
            ..super::adaptive_mfa::SignInContext::for_password(
                &headers,
                req.device_fingerprint.as_deref(),
            )
        },
    )
    .await;

    // If the user has any 2FA method enabled, don't issue tokens yet.
    // Store a short-lived challenge and tell the client to verify.
    if user.has_2fa_enabled() {
        // Check if device is trusted — skip MFA if so (not when an adaptive signal fired, and
        // never for a break-glass sign-in)
        if let Some(fingerprint) = req
            .device_fingerprint
            .as_deref()
            .filter(|_| adaptive.is_none() && break_glass.is_none())
        {
            if super::devices::is_device_trusted(&state, user.id, fingerprint).await {
                // Trusted device — skip MFA, update last_used
                super::devices::touch_trusted_device(&state, user.id, fingerprint).await;
                user.last_login = Some(Utc::now());
                let _ = state.storage.users().update(&user).await;

                let (access_token, refresh_token, expires_in, session_id) = issue_tokens_with_app(
                    &state,
                    &user,
                    &user_agent,
                    &client_ip,
                    req.app_source.as_deref(),
                    req.client_id.as_deref(),
                    device_name_hdr.as_deref(),
                    device_os_hdr.as_deref(),
                    None,
                    None,
                )
                .await?;

                // Fire webhook + notification email (async, non-blocking)
                fire_login_events(
                    &state,
                    &user,
                    &client_ip,
                    &user_agent,
                    lullaby_common::LoginMethod::Password,
                    req.client_id.as_deref(),
                    req.app_source.as_deref(),
                )
                .await;

                tracing::info!(user_id = %user.id, "Login via trusted device (MFA skipped)");

                return Ok(Json(LoginResponse {
                    access_token: Some(access_token),
                    refresh_token: Some(refresh_token),
                    token_type: Some("Bearer".to_string()),
                    expires_in: Some(expires_in),
                    session_id: Some(session_id),
                    requires_mfa: None,
                    mfa_token: None,
                    mfa_methods: None,
                    enrollment_required: None,
                    mfa_prompt: None,
                    reason: None,
                    password_change_required: None,
                    password_change_token: None,
                }));
            }
        }

        // Don't set last_login yet — that happens after MFA passes
        let _ = state.storage.users().update(&user).await;

        tracing::info!(
            user_id = %user.id,
            adaptive_reason = adaptive.map(AdaptiveReason::as_str),
            "MFA required — challenge issued"
        );
        let challenge = create_mfa_challenge(
            &state,
            &user,
            adaptive,
            lullaby_common::amr::method::PASSWORD,
        )
        .await?;
        if let (Some(grant), Some(mfa_token)) = (break_glass, challenge.mfa_token.as_deref()) {
            mark_break_glass(&state, mfa_token, grant).await?;
        }
        // Armed only for a caller that can show the step, and never on a break-glass sign-in,
        // which the owner's authenticator app must finish untouched.
        if breach.is_some_and(|b| b.enforce)
            && break_glass.is_none()
            && super::sign_in_breach::supports_password_change(&req.supports)
        {
            if let Some(mfa_token) = challenge.mfa_token.as_deref() {
                super::sign_in_breach::arm_change_step(&state, mfa_token).await;
            }
        }
        return Ok(Json(challenge));
    }

    // ── No second factor — the MFA policy decides ───────────────────
    let mfa_gate = super::mfa_policy::first_factor_policy(&state, &user).await?;
    if mfa_gate == super::mfa_policy::FirstFactorMfa::EnrollmentRequired {
        // Like the challenge above: no tokens, and last_login waits for the finished login.
        let _ = state.storage.users().update(&user).await;
        return super::mfa_policy::create_enrollment_challenge(
            &state,
            &user,
            lullaby_common::amr::method::PASSWORD,
        )
        .await
        .map(Json)
        .map_err(Into::into);
    }

    // ── Issue tokens directly ───────────────────────────────────────
    user.last_login = Some(Utc::now());
    let _ = state.storage.users().update(&user).await;

    let (access_token, refresh_token, expires_in, session_id) = issue_tokens_with_app(
        &state,
        &user,
        &user_agent,
        &client_ip,
        req.app_source.as_deref(),
        req.client_id.as_deref(),
        device_name_hdr.as_deref(),
        device_os_hdr.as_deref(),
        None,
        None,
    )
    .await?;

    // Fire webhook + notification email (async, non-blocking). An adaptive signal on an account
    // with no second factor does not block; it forces the alert and is written to the audit event.
    fire_login_events_with(
        &state,
        &user,
        LoginEvent {
            ip: &client_ip,
            ua: &user_agent,
            method: lullaby_common::LoginMethod::Password,
            client_id: req.client_id.as_deref(),
            app_source: req.app_source.as_deref(),
            metadata: None,
            new_account: false,
            adaptive_reason: adaptive,
            unchallenged: true,
        },
    )
    .await;

    tracing::info!(user_id = %user.id, "User logged in (no MFA)");

    Ok(Json(LoginResponse {
        access_token: Some(access_token),
        refresh_token: Some(refresh_token),
        token_type: Some("Bearer".to_string()),
        expires_in: Some(expires_in),
        session_id: Some(session_id),
        requires_mfa: None,
        mfa_token: None,
        mfa_methods: None,
        enrollment_required: None,
        mfa_prompt: (mfa_gate == super::mfa_policy::FirstFactorMfa::Prompt).then_some(true),
        reason: None,
        password_change_required: None,
        password_change_token: None,
    }))
}

// ── POST /login/mfa — complete login with TOTP or backup code ───────

#[utoipa::path(
    post,
    path = "/login/mfa",
    tag = "Sign in",
    operation_id = "login_mfa",
    request_body = MfaVerifyRequest,
    responses(
        (status = 200, description = "Success", body = LoginResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal)
    )
)]
pub async fn login_mfa(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MfaVerifyRequest>,
) -> Result<Json<LoginResponse>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    let client_ip = extract_ip(&headers);
    let user_agent = extract_ua(&headers);
    let device_name_hdr = extract_device_name(&headers);
    let device_os_hdr = extract_device_os(&headers);

    // Look up the challenge
    let challenge_key = format!("{}{}", MFA_CHALLENGE_PREFIX, req.mfa_token);
    let user_id_str = state
        .storage
        .sessions()
        .get_temp(&challenge_key)
        .await
        .map_err(|e| {
            tracing::error!("Failed to read MFA challenge: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::MfaExpired, "Invalid or expired MFA token")
        })?;

    let user_id = Uuid::parse_str(&user_id_str).map_err(|_| ApiError::internal())?;

    // A challenge that began with a password refuses while the account is locked (as `/login`
    // does) and counts its wrong codes toward the lock.
    let password_first = begins_with_a_password(&state, &req.mfa_token).await;
    // The method the sign-in began with, for its login-history row (a failed second factor and a
    // finished sign-in are both recorded under it, not always as a password sign-in).
    let first_method = super::mfa_policy::login_method_of(
        super::mfa_policy::peek_first_factor(&state, &req.mfa_token)
            .await
            .as_deref(),
    );
    if password_first {
        lockout_gate(&state, user_id, GateRoute::Password).await?;
    }
    // A device that is cycling accounts waits before it may guess a code (S3, delay only).
    let ctx = Ctx::new(&state, &headers, None);
    protection::precheck(&state, &ctx, Surface::SecondFactor).await;

    // MFA brute-force attempt limiting: at most 5 attempts per challenge, counted
    // atomically in the cache. Without a cache the count cannot be kept, so it fails closed.
    // The counter is left to expire when the challenge is burned: a request that already read
    // the challenge must still find the count above the cap.
    let mfa_attempt_key = format!("mfa_attempts:{}", req.mfa_token);
    let attempt_count = match state
        .cache
        .incr_with_ttl(
            &mfa_attempt_key,
            state.config.security.mfa_challenge_ttl_secs,
        )
        .await
    {
        Ok(Some(count)) => count,
        Ok(None) | Err(_) => {
            tracing::error!("MFA attempt counter unavailable; refusing the second factor");
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::ProtectionUnavailable,
                "Service unavailable",
            )));
        }
    };
    if attempt_count > 5 {
        // Burn the challenge: too many attempts
        let _ = state.storage.sessions().delete_temp(&challenge_key).await;
        tracing::warn!(user_id = %user_id, attempts = attempt_count, "MFA challenge burned — too many failed attempts");
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::MfaAttemptsExceeded,
            "Too many attempts. Sign in again.",
        )));
    }

    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "User not found"))?;

    // A break-glass sign-in is finished by the authenticator app and nothing else.
    let break_glass = break_glass_of(&state, &req.mfa_token).await?;
    if break_glass.is_some() && req.method != "totp" {
        return Err(break_glass_needs_the_app().into());
    }

    // Verify the code based on method
    match req.method.as_str() {
        "totp" => {
            // A secret from `/2fa/totp/setup` that was never confirmed (`totp_enabled` false) is
            // not a factor. Without this check, the enrollment token of a `mandatory` MFA login
            // could finish the login with a secret it had just generated and never enabled.
            let secret = user
                .totp_secret
                .as_ref()
                .filter(|_| user.totp_enabled)
                .ok_or_else(|| {
                    ApiError::from_code(ErrorCode::TotpNotEnabled, "TOTP not configured")
                })?;

            let valid = super::totp::accept_totp_code(&state, &user, secret, &req.code)
                .await
                .map_err(|e| {
                    tracing::error!("TOTP verification error: {}", e);
                    ApiError::internal()
                })?;

            if !valid {
                second_factor_failed(
                    &state,
                    &ctx,
                    user_id,
                    password_first,
                    "login_mfa",
                    &client_ip,
                    &user_agent,
                )
                .await;
                fire_login_failure(
                    &state,
                    &user.email,
                    Some(user.id),
                    lullaby_common::LoginFailureReason::TwoFactorFailed,
                    &client_ip,
                    &user_agent,
                    first_method,
                    req.client_id.as_deref(),
                    req.app_source.as_deref(),
                    ctx.device_key(),
                )
                .await;
                return Err(SignInError::from(ApiError::from_code(
                    ErrorCode::InvalidCode,
                    "Invalid TOTP code",
                )));
            }
        }
        "backup" => {
            // Consume the backup code so it can't be reused: one locked rewrite in the store, so
            // of two sign-ins presenting it at once only one gets through.
            let spent = match verify_backup_code_async(&req.code, &user.backup_codes)
                .await
                .map_err(ApiError::internal_from)?
            {
                Some(idx) => {
                    let stored_hash = user.backup_codes.remove(idx);
                    state
                        .storage
                        .users()
                        .consume_backup_code(user.id, &stored_hash)
                        .await
                        .map_err(|e| {
                            tracing::error!(user_id = %user.id, error = %e, "Backup code not spent");
                            ApiError::internal()
                        })?
                }
                None => false,
            };

            if !spent {
                second_factor_failed(
                    &state,
                    &ctx,
                    user_id,
                    password_first,
                    "login_mfa",
                    &client_ip,
                    &user_agent,
                )
                .await;
                fire_login_failure(
                    &state,
                    &user.email,
                    Some(user.id),
                    lullaby_common::LoginFailureReason::TwoFactorFailed,
                    &client_ip,
                    &user_agent,
                    first_method,
                    req.client_id.as_deref(),
                    req.app_source.as_deref(),
                    ctx.device_key(),
                )
                .await;
                return Err(SignInError::from(ApiError::from_code(
                    ErrorCode::InvalidCode,
                    "Invalid backup code",
                )));
            }
        }
        _ => {
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::UnsupportedMfaMethod,
                "Unsupported MFA method. Use \"totp\" or \"backup\".",
            )));
        }
    }

    // MFA passed — burn the challenge so it can't be replayed
    let _ = state.storage.sessions().delete_temp(&challenge_key).await;
    let _ = state
        .storage
        .sessions()
        .delete_temp(&format!("{BREAK_GLASS_PREFIX}{}", req.mfa_token))
        .await;
    super::mfa_policy::burn_enrollment(&state, &req.mfa_token).await;
    let first_factor = super::mfa_policy::take_first_factor(&state, &req.mfa_token).await;
    let adaptive = super::adaptive_mfa::take_reason(&state, &req.mfa_token).await;

    // A correct password in a known breach, and a caller that can show the step: the second
    // factor is proven, so now (and not before) the person gets the token to choose a new
    // password. No tokens yet; they sign in again with the new password.
    if super::sign_in_breach::take_change_step(&state, &req.mfa_token).await
        && break_glass.is_none()
    {
        return super::password_change::challenge_for_breach(&state, &user)
            .await
            .map(Json)
            .map_err(Into::into);
    }

    // Trust device if requested
    if req.trust_device {
        if let Some(ref fingerprint) = req.device_fingerprint {
            super::devices::trust_device(&state, user.id, fingerprint, "", "").await;
        }
    }

    // Finish login
    user.last_login = Some(Utc::now());
    let _ = state.storage.users().update(&user).await;

    // The first factor the challenge followed, as taken above: the method of this sign-in.
    let method = super::mfa_policy::login_method_of(first_factor.as_deref());
    let (access_token, refresh_token, expires_in, session_id) = issue_tokens_with_app(
        &state,
        &user,
        &user_agent,
        &client_ip,
        req.app_source.as_deref(),
        req.client_id.as_deref(),
        device_name_hdr.as_deref(),
        device_os_hdr.as_deref(),
        Some(
            first_factor
                .into_iter()
                .chain([req.method.clone()])
                .collect(),
        ),
        // A backup code is never a factor for anchoring.
        (req.method == "totp").then_some(lullaby_common::factor::FactorRef::Totp),
    )
    .await?;

    // Fire webhook + notification email (async, non-blocking)
    fire_login_events_with(
        &state,
        &user,
        LoginEvent {
            ip: &client_ip,
            ua: &user_agent,
            method,
            client_id: req.client_id.as_deref(),
            app_source: req.app_source.as_deref(),
            metadata: None,
            new_account: false,
            adaptive_reason: adaptive,
            unchallenged: false,
        },
    )
    .await;

    if let Some(grant) = break_glass {
        finish_break_glass(&state, &headers, &user, grant).await;
    }

    tracing::info!(user_id = %user.id, method = %req.method, "MFA verified — login complete");

    Ok(Json(LoginResponse {
        access_token: Some(access_token),
        refresh_token: Some(refresh_token),
        token_type: Some("Bearer".to_string()),
        expires_in: Some(expires_in),
        session_id: Some(session_id),
        requires_mfa: None,
        mfa_token: None,
        mfa_methods: None,
        enrollment_required: None,
        mfa_prompt: None,
        reason: None,
        password_change_required: None,
        password_change_token: None,
    }))
}

// ── Shared helper: create access + refresh tokens and a session ─────

/// Enforce per-app session limits (FIFO eviction) before creating a new session.
/// If the user already has [`session_cap`] active sessions in this bucket, the oldest
/// session(s) are revoked to make room.
pub async fn enforce_session_limit_for_app(
    state: &AppState,
    user_id: uuid::Uuid,
    app_source: &str,
) {
    let max = session_cap(state, app_source).await;

    let active_count = state
        .storage
        .sessions()
        .count_active_for_user_app(user_id, app_source)
        .await
        .unwrap_or(0);

    if active_count >= max {
        let to_revoke = active_count - max + 1; // +1 to make room for the new session
        let revoked = state
            .storage
            .sessions()
            .revoke_oldest_for_user_app(user_id, app_source, to_revoke)
            .await
            .unwrap_or(0);
        if revoked > 0 {
            tracing::info!(
                user_id = %user_id,
                app_source = %app_source,
                revoked = revoked,
                "FIFO session eviction: revoked oldest sessions to enforce per-app limit"
            );
        }
    }
}

/// The most live sessions a person may hold in one bucket: the `max_sessions_per_user` of the
/// OAuth client the bucket names, else [`lullaby_common::oauth::DEFAULT_MAX_SESSIONS_PER_USER`]
/// (a bucket that is not a client id, an unknown client, a failed lookup). Never below one.
async fn session_cap(state: &AppState, bucket: &str) -> i64 {
    let cap = match state.storage.clients().get(bucket).await {
        Ok(Some(client)) => client.max_sessions_per_user,
        Ok(None) => lullaby_common::oauth::DEFAULT_MAX_SESSIONS_PER_USER,
        Err(e) => {
            tracing::warn!(error = %e, "Client lookup for the session cap failed; using the default");
            lullaby_common::oauth::DEFAULT_MAX_SESSIONS_PER_USER
        }
    };
    i64::from(cap.max(1))
}

/// The bucket a new session counts against: the app's own `app_source`, else
/// its `client_id`, else "other". Every login path uses this, so no session
/// escapes the per-app cap (web logins send only a client_id and used to pile
/// up without limit).
pub fn effective_app_source<'a>(
    app_source: Option<&'a str>,
    client_id: Option<&'a str>,
) -> &'a str {
    app_source
        .filter(|s| !s.trim().is_empty())
        .or(client_id.filter(|s| !s.trim().is_empty()))
        .unwrap_or("other")
}

async fn enforce_session_limit(state: &AppState, user_id: uuid::Uuid, app_source: &str) {
    enforce_session_limit_for_app(state, user_id, app_source).await;
}

/// Whether sessions created for `client_id` are native-class: the client's `native` setting.
/// No client, an unknown client or a failed lookup gives a browser-class session (the shorter
/// lifetime).
pub async fn native_client(state: &AppState, client_id: Option<&str>) -> bool {
    let Some(client_id) = client_id.filter(|c| !c.is_empty()) else {
        return false;
    };
    match state.storage.clients().get(client_id).await {
        Ok(client) => client.is_some_and(|c| c.native),
        Err(e) => {
            tracing::warn!(error = %e, "Client lookup for the session class failed; using browser class");
            false
        }
    }
}

/// A new session for a sign-in through `client_id`, of the client's class ([`native_client`]):
/// it expires one idle lifetime from now, and each refresh moves that up to the absolute
/// lifetime.
pub async fn new_session(
    state: &AppState,
    user_id: uuid::Uuid,
    refresh_token_hash: String,
    client_id: Option<&str>,
) -> Session {
    let native = native_client(state, client_id).await;
    Session::new(
        user_id,
        refresh_token_hash,
        chrono::Utc::now() + lullaby_common::SessionLifetime::of(native).idle,
    )
    .with_native(native)
}

/// The account created the first time a directory user signs in. It is always an ordinary user:
/// the directory is trusted for identity, not for console power, so a group such as `admin`
/// (`identity.role`) never sets `users.role`. Only an Owner grants a console role
/// (`PUT /admin/users/:id/role`).
fn new_ldap_user(identity: &lullaby_core::LdapIdentity) -> lullaby_common::User {
    let display_name = identity.display_name.clone().or_else(|| {
        match (&identity.first_name, &identity.last_name) {
            (Some(f), Some(l)) => Some(format!("{} {}", f, l)),
            (Some(f), None) => Some(f.clone()),
            _ => None,
        }
    });
    let mut user = lullaby_common::User::new(
        identity.email.clone(),
        String::new(), // No local password: LDAP-only auth
    );
    user.name = display_name;
    // M4: LDAP directory is trusted for identity but NOT for email ownership.
    // Email should be verified separately to prevent account takeover if LDAP
    // email attribute is misconfigured or the directory is compromised.
    user.email_verified = false;
    user.last_login = Some(chrono::Utc::now());
    user
}

#[cfg(test)]
mod tests {
    use super::{effective_app_source, new_ldap_user, should_send_login_alert};

    #[test]
    fn a_directory_group_never_makes_a_new_account_a_console_admin() {
        for group_role in ["admin", "super_admin", "superadmin", "owner"] {
            let identity = lullaby_core::LdapIdentity {
                dn: "CN=Ada,OU=Users,DC=corp,DC=example,DC=invalid".into(),
                email: "ada@example.invalid".into(),
                display_name: None,
                first_name: Some("Ada".into()),
                last_name: Some("Lovelace".into()),
                employee_id: None,
                groups: vec!["lullaby-admins".into()],
                role: Some(group_role.into()),
            };
            let user = new_ldap_user(&identity);
            assert_eq!(user.role, lullaby_common::UserRole::User, "{group_role}");
            assert_eq!(user.console_role(), None, "{group_role}");
            assert_eq!(user.name.as_deref(), Some("Ada Lovelace"));
            assert!(!user.email_verified);
        }
    }

    #[test]
    fn sign_in_alerts_are_for_new_places_and_flagged_sign_ins_only() {
        assert!(!should_send_login_alert(false, false), "known address");
        assert!(should_send_login_alert(true, false), "new address");
        assert!(
            should_send_login_alert(false, true),
            "flagged by adaptive MFA"
        );
        assert!(should_send_login_alert(true, true));
    }

    #[test]
    fn every_session_lands_in_a_capped_bucket() {
        assert_eq!(
            effective_app_source(Some("mobile"), Some("test-native")),
            "mobile"
        );
        // The website's password login sends only a client_id.
        assert_eq!(effective_app_source(None, Some("test-web")), "test-web");
        assert_eq!(
            effective_app_source(Some("  "), Some("test-web")),
            "test-web"
        );
        assert_eq!(effective_app_source(None, None), "other");
    }
}

#[allow(clippy::too_many_arguments)]
async fn issue_tokens_with_app(
    state: &AppState,
    user: &lullaby_common::User,
    user_agent: &str,
    ip_address: &str,
    app_source: Option<&str>,
    client_id: Option<&str>,
    device_name_header: Option<&str>,
    device_os_header: Option<&str>,
    strong_methods: Option<Vec<String>>,
    auth_factor: Option<lullaby_common::factor::FactorRef>,
) -> Result<(String, String, u64, String), ApiError> {
    // Only this argument, the methods a ceremony verified, can establish assurance; `mfa` is
    // added only when they are two factor classes (lullaby_common::amr). The session and the
    // token record the same assurance from one clock read, so a code minted from the session
    // and every refresh carry exactly what this token carries.
    let assurance =
        lullaby_common::SessionAssurance::verified(strong_methods.as_deref(), Utc::now());
    // Resolve RBAC claims for direct login
    let lullaby_claims = super::claims::with_mfa_enabled(
        super::claims::build_lullaby_claims_for_session(
            state,
            &crate::handlers::claims::ClaimsRequest::new(
                user.id,
                &crate::sso_binding::SessionBinding::fresh_sign_in(),
            )
            .client(client_id),
        )
        .await,
        user.has_2fa_enabled(),
    );

    // Generate the session ID before issuing the JWT so the access token can
    // carry the exact persisted sid used by recent-auth checks.
    let session_id = Uuid::new_v4();

    let audience = state.sign_in_audience(client_id).await;
    let access_token = state
        .jwt_service
        .create_access_token_with_rbac_for_session_and_assurance(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            user.phone.as_deref(),
            if user.phone.is_some() {
                Some(user.phone_verified)
            } else {
                None
            },
            lullaby_claims,
            audience.as_deref(),
            session_id,
            assurance.acr.as_deref(),
            &assurance.amr,
            assurance.auth_time_secs(),
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            ApiError::internal()
        })?;

    let refresh_token = state.jwt_service.create_refresh_token();
    let refresh_token_hash = JwtService::hash_refresh_token(&refresh_token);

    // Parse device info — prefer explicit headers from mobile apps, fall back to UA parsing
    let device =
        lullaby_storage::device_info_from_headers(user_agent, device_name_header, device_os_header);
    // Resolve geographic info from IP
    let geo = state.geoip.lookup(ip_address);

    let family_id = Uuid::new_v4();

    // Enforce per-app session limits (FIFO eviction) before creating new session
    let app_source = effective_app_source(app_source, client_id);
    enforce_session_limit(state, user.id, app_source).await;

    let session = new_session(state, user.id, refresh_token_hash, client_id)
        .await
        .with_family(family_id)
        .with_metadata(
            if user_agent.is_empty() {
                None
            } else {
                Some(user_agent.to_string())
            },
            if ip_address.is_empty() {
                None
            } else {
                Some(ip_address.to_string())
            },
        )
        .with_app_source(
            Some(app_source.to_string()),
            client_id.map(|s| s.to_string()),
        )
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
        );
    let mut session = session
        .with_assurance(assurance)
        .with_auth_factor_ref(auth_factor);
    session.id = session_id;

    state
        .storage
        .sessions()
        .create(&session)
        .await
        .map_err(|e| {
            tracing::error!("Failed to create session: {}", e);
            ApiError::internal()
        })?;

    Ok((
        access_token,
        refresh_token,
        state.config.jwt.access_token_ttl_secs,
        session.id.to_string(),
    ))
}

// ── Passkey MFA types ───────────────────────────────────────────────

const WEBAUTHN_AUTH_PREFIX: &str = "webauthn_auth:";

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PasskeyMfaStartRequest {
    pub mfa_token: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasskeyMfaStartResponse {
    pub challenge: serde_json::Value,
    pub session_id: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PasskeyMfaFinishRequest {
    pub mfa_token: String,
    pub session_id: String,
    pub credential: serde_json::Value,
    /// Which app is making this request (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id (for BFF apps)
    #[serde(default)]
    pub client_id: Option<String>,
}

// ── POST /login/mfa/passkey/start ───────────────────────────────────

#[utoipa::path(
    post,
    path = "/login/mfa/passkey/start",
    tag = "Sign in",
    operation_id = "login_mfa_passkey_start",
    request_body = PasskeyMfaStartRequest,
    responses(
        (status = 200, description = "Success", body = PasskeyMfaStartResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn login_mfa_passkey_start(
    State(state): State<AppState>,
    Json(req): Json<PasskeyMfaStartRequest>,
) -> Result<Json<PasskeyMfaStartResponse>, ApiError> {
    // Look up the MFA challenge to get user ID
    let challenge_key = format!("{}{}", MFA_CHALLENGE_PREFIX, req.mfa_token);
    let user_id_str = state
        .storage
        .sessions()
        .get_temp(&challenge_key)
        .await
        .map_err(|e| {
            tracing::error!("Failed to read MFA challenge: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::MfaExpired, "Invalid or expired MFA token")
        })?;

    let user_id = Uuid::parse_str(&user_id_str).map_err(|_| ApiError::internal())?;

    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "User not found"))?;

    let credentials = super::passkey::load_stored_passkeys(&state, user.id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to load passkeys: {}", e);
            ApiError::internal()
        })?;

    if credentials.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::NoPasskeys,
            "No passkeys registered",
        ));
    }

    // Start WebAuthn authentication
    let (challenge, auth_state) = state
        .webauthn
        .start_authentication(&user_id_str, &credentials)
        .map_err(|e| {
            tracing::error!("WebAuthn start_authentication failed: {}", e);
            ApiError::internal()
        })?;

    // Store authentication state temporarily
    let session_id = Uuid::new_v4().to_string();
    let state_json = serde_json::to_string(&auth_state).map_err(|e| {
        tracing::error!("Failed to serialize auth state: {}", e);
        ApiError::internal()
    })?;

    let session_key = format!("{}{}", WEBAUTHN_AUTH_PREFIX, session_id);
    state
        .storage
        .sessions()
        .store_temp(&session_key, &state_json, 300)
        .await
        .map_err(|e| {
            tracing::error!("Failed to store auth state: {}", e);
            ApiError::internal()
        })?;

    let challenge_json = serde_json::to_value(&challenge).map_err(|e| {
        tracing::error!("Failed to serialize challenge: {}", e);
        ApiError::internal()
    })?;

    tracing::info!(user_id = %user_id, "Passkey MFA challenge issued");

    Ok(Json(PasskeyMfaStartResponse {
        challenge: challenge_json,
        session_id,
    }))
}

// ── POST /login/mfa/passkey/finish ──────────────────────────────────

#[utoipa::path(
    post,
    path = "/login/mfa/passkey/finish",
    tag = "Sign in",
    operation_id = "login_mfa_passkey_finish",
    request_body = PasskeyMfaFinishRequest,
    responses(
        (status = 200, description = "Success", body = LoginResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn login_mfa_passkey_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyMfaFinishRequest>,
) -> Result<Json<LoginResponse>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    let client_ip = extract_ip(&headers);
    let user_agent = extract_ua(&headers);
    let device_name_hdr = extract_device_name(&headers);
    let device_os_hdr = extract_device_os(&headers);

    // Look up the MFA challenge
    let challenge_key = format!("{}{}", MFA_CHALLENGE_PREFIX, req.mfa_token);
    let user_id_str = state
        .storage
        .sessions()
        .get_temp(&challenge_key)
        .await
        .map_err(|e| {
            tracing::error!("Failed to read MFA challenge: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::MfaExpired, "Invalid or expired MFA token")
        })?;

    let user_id = Uuid::parse_str(&user_id_str).map_err(|_| ApiError::internal())?;

    // A break-glass sign-in is finished by the authenticator app and nothing else.
    if break_glass_of(&state, &req.mfa_token).await?.is_some() {
        return Err(break_glass_needs_the_app().into());
    }

    // As at `/login/mfa`: a challenge that began with a password refuses while the account is
    // locked and counts a failed passkey check toward the lock.
    let password_first = begins_with_a_password(&state, &req.mfa_token).await;
    if password_first {
        lockout_gate(&state, user_id, GateRoute::Password).await?;
    }
    // As at `/login/mfa`: a device cycling accounts waits (S3, delay only).
    let ctx = Ctx::new(&state, &headers, None);
    protection::precheck(&state, &ctx, Surface::SecondFactor).await;

    // Load the authentication state
    let session_key = format!("{}{}", WEBAUTHN_AUTH_PREFIX, req.session_id);
    let state_json = state
        .storage
        .sessions()
        .get_temp(&session_key)
        .await
        .map_err(|e| {
            tracing::error!("Failed to read auth state: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::InvalidPasskeySession,
                "Invalid or expired session",
            )
        })?;

    let auth_state: AuthenticationState = serde_json::from_str(&state_json).map_err(|e| {
        tracing::error!("Failed to parse auth state: {}", e);
        ApiError::internal()
    })?;

    // Verify user matches
    if auth_state.user_id != user_id_str {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::UserMismatch,
            "User mismatch",
        )));
    }

    // Check expiry
    if auth_state.expires_at < Utc::now().timestamp() {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::SessionExpired,
            "Session expired",
        )));
    }

    // Parse the credential from the client
    let credential: webauthn_rs::prelude::PublicKeyCredential =
        serde_json::from_value(req.credential).map_err(|e| {
            tracing::warn!("Failed to parse credential: {}", e);
            ApiError::from_code(ErrorCode::InvalidCredential, "Invalid credential")
        })?;

    // Load user and their passkeys
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "User not found"))?;

    let mut credentials = super::passkey::load_stored_passkeys(&state, user.id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to load passkeys: {}", e);
            ApiError::internal()
        })?;

    // Finish authentication (verifies signature, updates counter)
    let outcome = state
        .webauthn
        .finish_authentication(&auth_state, &credential, &credentials);
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::error!("WebAuthn finish_authentication failed: {}", e);
            second_factor_failed(
                &state,
                &ctx,
                user_id,
                password_first,
                "login_mfa",
                &client_ip,
                &user_agent,
            )
            .await;
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::PasskeyVerificationFailed,
                "Passkey verification failed",
            )));
        }
    };
    let matched_id = outcome.passkey_id;
    let user_verified = outcome.user_verified;
    let passkey_factor = credentials
        .iter()
        .find(|s| s.id == matched_id)
        .map(|s| lullaby_common::factor::FactorRef::Passkey(hex::encode(s.credential.cred_id())));
    if let Some(stored) = credentials.iter_mut().find(|s| s.id == matched_id) {
        if let Some(updated) = outcome.updated_credential {
            stored.credential = updated;
        }
        stored.last_used_at = Some(Utc::now().timestamp());
    }

    // Save the new counter, backup state and last-used time
    if let Some(stored) = credentials.iter().find(|s| s.id == matched_id) {
        super::passkey::persist_authenticated_passkey(&state, stored)
            .await
            .map_err(|e| {
                tracing::error!("Failed to save passkey after sign-in: {}", e);
                ApiError::internal()
            })?;
    }

    // Burn both the MFA challenge and the auth session
    let _ = state.storage.sessions().delete_temp(&challenge_key).await;
    let _ = state.storage.sessions().delete_temp(&session_key).await;
    super::mfa_policy::burn_enrollment(&state, &req.mfa_token).await;
    let first_factor = super::mfa_policy::take_first_factor(&state, &req.mfa_token).await;
    let adaptive = super::adaptive_mfa::take_reason(&state, &req.mfa_token).await;

    // As at `/login/mfa`: the passkey is proven, so a breached password's change step comes now.
    if super::sign_in_breach::take_change_step(&state, &req.mfa_token).await {
        return super::password_change::challenge_for_breach(&state, &user)
            .await
            .map(Json)
            .map_err(Into::into);
    }

    // Finish login
    user.last_login = Some(Utc::now());
    let _ = state.storage.users().update(&user).await;

    let (access_token, refresh_token, expires_in, session_id) = issue_tokens_with_app(
        &state,
        &user,
        &user_agent,
        &client_ip,
        req.app_source.as_deref(),
        req.client_id.as_deref(),
        device_name_hdr.as_deref(),
        device_os_hdr.as_deref(),
        // The first factor, then the passkey, with `uv` only when the server saw the UV flag.
        Some(
            first_factor
                .into_iter()
                .chain(lullaby_common::amr::passkey_methods(user_verified))
                .collect(),
        ),
        passkey_factor,
    )
    .await?;

    // Fire webhook + notification email (async, non-blocking)
    fire_login_events_with(
        &state,
        &user,
        LoginEvent {
            ip: &client_ip,
            ua: &user_agent,
            method: lullaby_common::LoginMethod::Passkey,
            client_id: req.client_id.as_deref(),
            app_source: req.app_source.as_deref(),
            metadata: None,
            new_account: false,
            adaptive_reason: adaptive,
            unchallenged: false,
        },
    )
    .await;

    tracing::info!(user_id = %user.id, passkey_id = %matched_id, "Passkey MFA verified — login complete");

    Ok(Json(LoginResponse {
        access_token: Some(access_token),
        refresh_token: Some(refresh_token),
        token_type: Some("Bearer".to_string()),
        expires_in: Some(expires_in),
        session_id: Some(session_id),
        requires_mfa: None,
        mfa_token: None,
        mfa_methods: None,
        enrollment_required: None,
        mfa_prompt: None,
        reason: None,
        password_change_required: None,
        password_change_token: None,
    }))
}

/// What a finished sign-in knows about itself, for [`fire_login_events_with`].
pub(crate) struct LoginEvent<'a> {
    pub ip: &'a str,
    pub ua: &'a str,
    pub method: lullaby_common::LoginMethod,
    pub client_id: Option<&'a str>,
    pub app_source: Option<&'a str>,
    /// Extra fields for the `Interaction.SignIn.Submit` event (for example the upstream
    /// provider). `None` for every sign-in that has nothing to add.
    pub metadata: Option<serde_json::Map<String, serde_json::Value>>,
    /// This sign-in created the account. Its IP is remembered as known, but no new-IP or
    /// new-device alert goes out: there is no earlier device to differ from. `false` for every
    /// sign-in into an account that already existed.
    pub new_account: bool,
    /// The adaptive MFA signal this sign-in tripped, if any. It is written to the audit event as
    /// `metadata.adaptive_reason` and forces the new-device alert email.
    pub adaptive_reason: Option<AdaptiveReason>,
    /// The sign-in completed with no second-factor challenge although an adaptive rule fired (the
    /// person has no factor to ask for): it raises the `adaptive_signal` alert. `false` for a
    /// sign-in that finished a challenge, where the challenge was the answer.
    pub unchallenged: bool,
}

impl<'a> LoginEvent<'a> {
    /// A sign-in with nothing to add: no metadata, an existing account, no adaptive signal.
    pub(crate) fn new(
        ip: &'a str,
        ua: &'a str,
        method: lullaby_common::LoginMethod,
        client_id: Option<&'a str>,
        app_source: Option<&'a str>,
    ) -> Self {
        Self {
            ip,
            ua,
            method,
            client_id,
            app_source,
            metadata: None,
            new_account: false,
            adaptive_reason: None,
            unchallenged: false,
        }
    }

    /// The same sign-in with the adaptive rule that fired on it, if one did, and no challenge
    /// to answer it with (a passwordless sign-in that got past `passwordless_second_factor`).
    pub(crate) fn flagged(mut self, reason: Option<AdaptiveReason>) -> Self {
        self.adaptive_reason = reason;
        self.unchallenged = reason.is_some();
        self
    }
}

/// Record the login audit row (which fires the `PostSignIn` hook) and send the notification email (non-blocking).
/// Also records the login attempt in the audit store for login history.
/// Detects suspicious logins from new/unknown IP addresses.
pub(crate) async fn fire_login_events(
    state: &AppState,
    user: &lullaby_common::User,
    ip: &str,
    ua: &str,
    method: lullaby_common::LoginMethod,
    client_id: Option<&str>,
    app_source: Option<&str>,
) {
    fire_login_events_with(
        state,
        user,
        LoginEvent {
            ip,
            ua,
            method,
            client_id,
            app_source,
            metadata: None,
            new_account: false,
            adaptive_reason: None,
            unchallenged: false,
        },
    )
    .await;
}

/// [`fire_login_events`] with the optional event metadata. It writes one login-history row and
/// one `Interaction.SignIn.Submit` event, and sends the new-device and new-IP alert emails.
/// Returns whether an alert email was queued.
pub(crate) async fn fire_login_events_with(
    state: &AppState,
    user: &lullaby_common::User,
    event: LoginEvent<'_>,
) -> bool {
    let LoginEvent {
        ip,
        ua,
        method,
        client_id,
        app_source,
        metadata,
        new_account,
        adaptive_reason,
        unchallenged,
    } = event;
    // Every completed sign-in clears the lockout book: password, code, link, social,
    // upstream and passkey sign-ins that owe no second factor, and the `/login/mfa` completions.
    // A sign-in that still owes a factor has not reached here.
    reset_lockout(state, user.id).await;
    // GeoIP once: the country goes into the history row (adaptive MFA reads it back) and the
    // location into the alert email below.
    let geo = state.geoip.lookup(ip);
    // Record login attempt in audit store (for login history)
    let mut attempt = lullaby_common::LoginAttempt::success(user.id, &user.email, ip, ua)
        .with_login_method(method)
        .with_country_code(geo.as_ref().and_then(|g| g.country_code.clone()));
    if let Some(cid) = client_id {
        attempt = attempt.with_client_id(cid);
    }
    if let Some(src) = app_source {
        attempt = attempt.with_app_source(src);
    }
    let _ = state.storage.audit().record_login(&attempt).await;

    // Also record an audit log entry
    let audit = lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::Login)
        .with_request_info(ip, ua);
    let mut audit_event = lullaby_common::audit::AuditEvent::from(&audit);
    let mut metadata = metadata;
    if let Some(reason) = adaptive_reason {
        metadata
            .get_or_insert_with(serde_json::Map::new)
            .insert("adaptive_reason".to_string(), reason.as_str().into());
    }
    if let Some(metadata) = metadata {
        audit_event = audit_event.metadata(serde_json::Value::Object(metadata));
    }
    let _ = state.storage.audit().record_event(&audit_event).await;

    // Suspicious IP detection: track known IPs and flag new ones
    let is_new_ip = if state.config.security.detect_suspicious_logins && !ip.is_empty() {
        state
            .storage
            .lockout()
            .record_ip_login(user.id, ip, Some(ua))
            .await
            .unwrap_or(false)
    } else {
        false
    };

    // The first sign-in of a new account has nothing to be new against.
    let is_new_ip = is_new_ip && !new_account;
    if is_new_ip {
        // Log suspicious login audit entry
        let suspicious_audit =
            lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::SuspiciousLogin)
                .with_request_info(ip, ua)
                .with_details(&format!("Login from new IP address: {}", ip));
        let _ = state.storage.audit().record_audit(&suspicious_audit).await;
        tracing::warn!(user_id = %user.id, "Suspicious login: new IP address detected");
    }

    let es = state.email_service.clone();
    let email = user.email.clone();
    let name = user.name.clone();
    let alert = should_send_login_alert(is_new_ip, adaptive_reason.is_some());
    let ip_owned = ip.to_string();

    // A sign-in that follows failures from several addresses is told to the holder, and an
    // adaptive rule that fired with no challenge to answer it is an alert of its own. The holder
    // already gets the new-sign-in e-mail above when a rule fired, so this one adds only the
    // event (and so the push), never a second e-mail.
    if protection::account_level(state, user.id).await >= lullaby_common::protection::Level::Soft {
        super::security_alert::raise_account(
            state,
            None,
            super::security_alert::AlertKind::SignedInAfterFailures,
            user.id,
            true,
        )
        .await;
    }
    if let (true, Some(reason)) = (unchallenged, adaptive_reason) {
        super::adaptive_mfa::raise_unchallenged(state, user.id, reason, false).await;
    }

    // Parse UA for the login notification email
    let device_info = lullaby_storage::parse_user_agent(ua);
    let location_str = geo.as_ref().and_then(|g| {
        let parts: Vec<&str> = [g.city.as_deref(), g.country.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    });
    let device_str = {
        let browser = if device_info.browser.is_empty() {
            "Unknown browser"
        } else {
            &device_info.browser
        };
        let os = if device_info.os.is_empty() {
            "Unknown OS"
        } else {
            &device_info.os
        };
        format!("{} on {}", browser, os)
    };

    tokio::spawn(async move {
        // (The Login audit row recorded above fires the `PostSignIn` hook.)
        // Notification email for new IP (always send for suspicious logins)
        if alert {
            let _ = es
                .send_login_notification(
                    &email,
                    name.as_deref(),
                    &ip_owned,
                    &device_str,
                    location_str.as_deref(),
                )
                .await;
        }
    });
    alert
}

/// Whether a successful sign-in gets the "new sign-in" email: a sign-in from an address this
/// account has not used before, or one adaptive MFA flagged. Both are security alerts and are
/// sent whatever the preference says, as new-address alerts always were. A known address is
/// never reported: with `new_device_login` on (the default) every sign-in used to be emailed,
/// which buried the alerts that mattered.
fn should_send_login_alert(is_new_ip: bool, adaptive_flagged: bool) -> bool {
    is_new_ip || adaptive_flagged
}

/// Record a failed login attempt in the audit store.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fire_login_failure(
    state: &AppState,
    email: &str,
    user_id: Option<uuid::Uuid>,
    reason: lullaby_common::LoginFailureReason,
    ip: &str,
    ua: &str,
    method: lullaby_common::LoginMethod,
    client_id: Option<&str>,
    app_source: Option<&str>,
    device_key: Option<&str>,
) {
    let mut attempt = lullaby_common::LoginAttempt::failure(email, reason, ip, ua)
        .with_login_method(method)
        .with_device_key(device_key.map(str::to_string));
    if let Some(uid) = user_id {
        attempt = attempt.with_user(uid);
    }
    if let Some(cid) = client_id {
        attempt = attempt.with_client_id(cid);
    }
    if let Some(src) = app_source {
        attempt = attempt.with_app_source(src);
    }
    let _ = state.storage.audit().record_login(&attempt).await;

    // Also record an audit log for failed login (if we have a user_id)
    if let Some(uid) = user_id {
        let audit = lullaby_common::AuditLog::new(uid, lullaby_common::AuditAction::LoginFailed)
            .with_request_info(ip, ua)
            .with_details(&format!("reason: {:?}", reason));
        let _ = state.storage.audit().record_audit(&audit).await;
    }
}

// ── POST /login/ldap — authenticate via corporate LDAP directory ────────────

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LdapLoginRequest {
    /// Corporate email or sAMAccountName
    pub login: String,
    /// LDAP password
    pub password: String,
    /// Which app is making this request (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id (for BFF apps)
    #[serde(default)]
    pub client_id: Option<String>,
}

/// Authenticate a user against the configured LDAP directory.
///
/// Flow:
/// 1. Bind to LDAP with service account, search for user, bind with user creds
/// 2. If user doesn't exist in lullaby yet, auto-provision from LDAP attributes
/// 3. Issue normal lullaby tokens (access + refresh)
///
/// This is used by example-admin for internal staff login.
#[utoipa::path(
    post,
    path = "/login/ldap",
    tag = "Sign in",
    operation_id = "login_ldap",
    request_body = LdapLoginRequest,
    responses(
        (status = 200, description = "Success", body = LoginResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn login_ldap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LdapLoginRequest>,
) -> Result<Json<LoginResponse>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    use lullaby_core::{LdapConfig, LdapPoolConfig, LdapService, LdapTlsConfig};

    // Check LDAP is configured and enabled
    let ldap_cfg_embed = state.config.ldap.as_ref().ok_or_else(|| {
        ApiError::from_code(
            ErrorCode::LdapNotConfigured,
            "LDAP authentication is not configured",
        )
    })?;

    if !ldap_cfg_embed.enabled {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::LdapNotConfigured,
            "LDAP authentication is disabled",
        )));
    }

    // Build LdapConfig from the embedded config
    let ldap_config = LdapConfig {
        enabled: ldap_cfg_embed.enabled,
        url: ldap_cfg_embed.url.clone(),
        base_dn: ldap_cfg_embed.base_dn.clone(),
        bind_dn: ldap_cfg_embed.bind_dn.clone(),
        bind_password: ldap_cfg_embed.bind_password.clone(),
        user_search_base: ldap_cfg_embed.user_search_base.clone(),
        user_search_filter: ldap_cfg_embed.user_search_filter.clone(),
        attr_email: ldap_cfg_embed.attr_email.clone(),
        attr_display_name: ldap_cfg_embed.attr_display_name.clone(),
        attr_first_name: ldap_cfg_embed.attr_first_name.clone(),
        attr_last_name: ldap_cfg_embed.attr_last_name.clone(),
        attr_employee_id: ldap_cfg_embed.attr_employee_id.clone(),
        group_search_base: ldap_cfg_embed.group_search_base.clone(),
        group_search_filter: ldap_cfg_embed.group_search_filter.clone(),
        attr_group_name: ldap_cfg_embed.attr_group_name.clone(),
        role_mappings: ldap_cfg_embed.role_mappings.clone(),
        pool: LdapPoolConfig {
            min_connections: ldap_cfg_embed.pool.min_connections,
            max_connections: ldap_cfg_embed.pool.max_connections,
            connection_timeout_secs: ldap_cfg_embed.pool.connection_timeout_secs,
            idle_timeout_secs: ldap_cfg_embed.pool.idle_timeout_secs,
        },
        tls: LdapTlsConfig {
            danger_accept_invalid_certs: ldap_cfg_embed.tls.danger_accept_invalid_certs,
            ca_cert_path: ldap_cfg_embed.tls.ca_cert_path.clone(),
            starttls: ldap_cfg_embed.tls.starttls,
            allow_plaintext: ldap_cfg_embed.tls.allow_plaintext,
        },
    };

    // L3: Warn if LDAP TLS certificate validation is disabled
    if ldap_cfg_embed.tls.danger_accept_invalid_certs {
        tracing::warn!(
            "LDAP TLS certificate validation is DISABLED (danger_accept_invalid_certs=true). \
             This is a security risk in production — MITM attacks are possible. \
             Configure a valid CA certificate via ldap.tls.ca_cert_path instead."
        );
    }

    let ldap_service = LdapService::new(ldap_config).map_err(|e| {
        tracing::error!("LDAP service init failed: {}", e);
        ApiError::internal()
    })?;

    // A login that is an email address names the account before the bind, so the lockout gate
    // can refuse a locked account without a directory round trip and a wrong password can be
    // counted. A login that is only a directory name is gated after the bind, in
    // `complete_ldap_sign_in`.
    let named_account = if req.login.contains('@') {
        state
            .storage
            .users()
            .get_by_email(req.login.trim())
            .await
            .ok()
            .flatten()
            .map(|u| u.id)
    } else {
        None
    };
    if let Some(user_id) = named_account {
        lockout_gate(&state, user_id, GateRoute::Password).await?;
    }

    // The stuffing and device signals, read before the directory is asked (as at `/login`).
    let ctx = Ctx::new(&state, &headers, None);
    let pre = protection::precheck(&state, &ctx, Surface::Password).await;

    // Authenticate against LDAP
    let identity = match ldap_service.authenticate(&req.login, &req.password).await {
        Ok(identity) => identity,
        Err(lullaby_core::LdapError::InvalidCredentials) => {
            let who = match named_account {
                Some(user_id) => Who::Account(user_id),
                None => Who::Identifier(&req.login),
            };
            if let Some(user_id) = named_account {
                record_credential_failure(
                    &state,
                    user_id,
                    "login_ldap",
                    &extract_ip(&headers),
                    &extract_ua(&headers),
                )
                .await;
            }
            protection::password_failed(&state, &ctx, who).await;
            if let Some(wait) = pre.refusal(false) {
                return Err(throttled(wait));
            }
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::InvalidCredentials,
                "Invalid credentials",
            )));
        }
        Err(lullaby_core::LdapError::UserNotFound) => {
            protection::password_failed(&state, &ctx, Who::Identifier(&req.login)).await;
            if let Some(wait) = pre.refusal(false) {
                return Err(throttled(wait));
            }
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::InvalidCredentials,
                "Invalid credentials",
            )));
        }
        Err(other) => {
            tracing::error!("LDAP auth error: {}", other);
            return Err(SignInError::from(ApiError::internal()));
        }
    };
    protection::password_correct(&state, &ctx).await;

    // Look up or auto-provision the user in lullaby
    let user = match state.storage.users().get_by_email(&identity.email).await {
        Ok(Some(existing)) => existing,
        Ok(None) => {
            // Auto-provision: create a new user from LDAP attributes
            let new_user = new_ldap_user(&identity);

            state.storage.users().create(&new_user).await.map_err(|e| {
                tracing::error!("Failed to provision LDAP user: {}", e);
                ApiError::internal()
            })?;

            tracing::info!(user_id = %new_user.id, "Auto-provisioned LDAP user");

            new_user
        }
        Err(e) => {
            tracing::error!("DB error looking up LDAP user: {}", e);
            return Err(SignInError::from(ApiError::internal()));
        }
    };

    complete_ldap_sign_in(&state, &headers, user, &req).await
}

/// After the directory bind: the account rules, the MFA policy, then the session. Split from
/// [`login_ldap`] so it can be tested without a directory.
pub(super) async fn complete_ldap_sign_in(
    state: &AppState,
    headers: &HeaderMap,
    user: lullaby_common::User,
    req: &LdapLoginRequest,
) -> Result<Json<LoginResponse>, SignInError> {
    let client_ip = extract_ip(headers);
    let user_agent = extract_ua(headers);
    let device_name_hdr = extract_device_name(headers);
    let device_os_hdr = extract_device_os(headers);

    // The directory proved the password; the account rules still apply, as after `/login`: a
    // suspended or deleted account gets nothing, the organization's sign-in policy is a password
    // policy, and the MFA policy decides whether a second factor is owed first.
    let user = super::ensure_user_active(user)?;
    lockout_gate(state, user.id, GateRoute::Password).await?;
    require_org_sign_in(state, &user, SignInMethod::Ldap).await?;
    if user.has_2fa_enabled() {
        tracing::info!(user_id = %user.id, "MFA required after LDAP sign-in — challenge issued");
        return create_mfa_challenge(state, &user, None, "ldap")
            .await
            .map(Json)
            .map_err(Into::into);
    }
    let mfa_gate = super::mfa_policy::first_factor_policy(state, &user).await?;
    if mfa_gate == super::mfa_policy::FirstFactorMfa::EnrollmentRequired {
        return super::mfa_policy::create_enrollment_challenge(state, &user, "ldap")
            .await
            .map(Json)
            .map_err(Into::into);
    }

    // Issue tokens (reuse the shared helper)
    let (access_token, refresh_token, expires_in, session_id) = issue_tokens_with_app(
        state,
        &user,
        &user_agent,
        &client_ip,
        req.app_source.as_deref(),
        req.client_id.as_deref(),
        device_name_hdr.as_deref(),
        device_os_hdr.as_deref(),
        None,
        None,
    )
    .await?;

    fire_login_events(
        state,
        &user,
        &client_ip,
        &user_agent,
        lullaby_common::LoginMethod::Ldap,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
    )
    .await;

    // No DN in the log: it usually holds the person's name.
    tracing::info!(user_id = %user.id, "LDAP login successful");

    Ok(Json(LoginResponse {
        access_token: Some(access_token),
        refresh_token: Some(refresh_token),
        token_type: Some("Bearer".to_string()),
        expires_in: Some(expires_in),
        session_id: Some(session_id),
        requires_mfa: None,
        mfa_token: None,
        mfa_methods: None,
        enrollment_required: None,
        mfa_prompt: (mfa_gate == super::mfa_policy::FirstFactorMfa::Prompt).then_some(true),
        reason: None,
        password_change_required: None,
        password_change_token: None,
    }))
}
