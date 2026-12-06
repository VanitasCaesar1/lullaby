//! Email OTP handlers
//!
//! POST /email/otp/send   — Send OTP to email (an account must have that email, unless the
//!                           request's client allows passwordless sign-up)
//! POST /email/otp/verify  — Verify OTP and return tokens (creating the account for such a client)

use super::org_sign_in::{require_org_sign_in, SignInError, SignInMethod};
use axum::http::HeaderMap;
use axum::{extract::State, Json};
use chrono::Utc;
use lullaby_common::{CredentialType, User};
use lullaby_core::email_otp::OTP_STORAGE_UNAVAILABLE;
use lullaby_core::EmailOtpPurpose;
use lullaby_core::JwtService;
use lullaby_storage::parse_user_agent;
use serde::{Deserialize, Serialize};

use super::adaptive_mfa::SignInContext;
use super::mfa_policy::{passwordless_second_factor, SignInOutcome};
use crate::error::{ApiError, ErrorCode};
use crate::protection::{self, Ctx, Who};
use crate::AppState;

// ============================================================================
// POST /email/otp/send
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EmailOtpSendRequest {
    /// Email address
    pub email: String,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered client id: lets first-party native apps skip the captcha, and when the client
    /// has `passwordless_sign_up` an unknown address is sent a code too (the answer is the same
    /// either way).
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailOtpSendResponse {
    pub request_id: String,
    pub message: String,
}

/// Send OTP to an email address. The email must be linked to an existing account, unless
/// `client_id` names a client with `passwordless_sign_up`: then an unknown address gets a code
/// too and the answer is the same.
///
/// POST /email/otp/send
#[utoipa::path(
    post,
    path = "/email/otp/send",
    tag = "Sign in",
    operation_id = "email_otp_send",
    request_body = EmailOtpSendRequest,
    responses(
        (status = 200, description = "Success", body = EmailOtpSendResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody)
    )
)]
pub async fn email_otp_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmailOtpSendRequest>,
) -> Result<Json<EmailOtpSendResponse>, ApiError> {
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
        super::sign_in_experience::Method::Code(super::sign_in_experience::Identifier::Email),
    )
    .await?;
    let email = req.email.trim().to_lowercase();

    if !is_valid_email(&email) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidEmail,
            "Invalid email address",
        ));
    }

    // Many wrong codes for this address make the next send wait (S4); a send is never refused.
    protection::precheck_send(&state, Who::Identifier(&email)).await;

    let test_code = state
        .email_otp_service
        .test_mode_code(&email, EmailOtpPurpose::SignIn);
    if !state.email_otp_service.is_enabled() && test_code.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::EmailNotConfigured,
            "Email authentication is not configured",
        ));
    }

    // Per-email rate limiting (3 OTPs per 5 minutes)
    {
        let email_key = format!("otp_email:{}", email);
        let (allowed, _) = state
            .storage
            .audit()
            .check_email_rate_limit(&email_key, 300, 3)
            .await
            .map_err(|e| {
                tracing::error!("Email rate limit check failed: {}", e);
                ApiError::internal()
            })?;

        if !allowed {
            super::phone::audit_message_rate_limited(&state, "email").await;
            return Err(ApiError::from_code(
                ErrorCode::RateLimited,
                "Too many OTP requests. Please wait a few minutes.",
            )
            .with_retry_after(300));
        }
    }

    // Look up user by email: the verified credential, then legacy users.email. Another
    // account's unproven row is no account here, as at verify (`proven_identifier`).
    let user = match state
        .storage
        .credentials()
        .find_verified(CredentialType::Email, &email)
        .await
    {
        Ok(Some(cred)) => state.storage.users().get(cred.user_id).await.ok().flatten(),
        _ => None,
    };

    // Fallback: check legacy users.email column
    let user = match user {
        Some(u) => Some(u),
        None => state
            .storage
            .users()
            .get_by_email(&email)
            .await
            .ok()
            .flatten(),
    };

    // No account with this email: refused, unless the client lets a code create the account.
    // Then the answer is the one a known address gets, so it says nothing about who exists.
    if user.is_none() && !passwordless_sign_up(&state, req.client_id.as_deref()).await {
        return Err(ApiError::from_code(
            ErrorCode::NoAccount,
            "No account is linked to this email address.",
        ));
    }
    let name = user.as_ref().and_then(|u| u.name.clone());

    // Send OTP
    protection::count_send(&state, protection::Send::Email).await;
    match state
        .email_otp_service
        .send_otp_in(
            &email,
            name.as_deref(),
            EmailOtpPurpose::SignIn,
            crate::brand_page::request_locale(&state, &headers),
        )
        .await
    {
        Ok(request_id) => {
            if test_code.is_some() {
                super::test_mode::audit_use(
                    &state,
                    &headers,
                    &email,
                    EmailOtpPurpose::SignIn,
                    "send",
                )
                .await;
            }
            Ok(Json(EmailOtpSendResponse {
                request_id: request_id.to_string(),
                message: "Verification code sent to your email.".to_string(),
            }))
        }
        Err(e) => {
            tracing::error!("Failed to send email OTP: {}", e);
            Err(map_send_error(&e))
        }
    }
}

/// Whether `client_id` names a client with `passwordless_sign_up` on. Unknown or absent: no.
pub(super) async fn passwordless_sign_up(state: &AppState, client_id: Option<&str>) -> bool {
    let Some(id) = client_id
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.len() <= 255)
    else {
        return false;
    };
    match state.storage.clients().get(id).await {
        Ok(Some(client)) => client.passwordless_sign_up,
        Ok(None) => false,
        Err(e) => {
            tracing::error!(error = %e, "Client lookup for passwordless sign-up failed; refusing");
            false
        }
    }
}

/// The name a passwordless sign-up gives the new account: trimmed, 1 to 100 characters, no
/// control characters or markup. `Ok(None)` when absent or blank.
fn sign_up_name(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(name) = raw.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if name.chars().count() > 100 || name.chars().any(|c| c.is_control() || c == '<' || c == '>') {
        return Err(ApiError::from_code(
            ErrorCode::InvalidName,
            "name must be 1 to 100 characters of plain text",
        ));
    }
    Ok(Some(name.to_string()))
}

/// Create the account a passwordless sign-up stands for: the address verified by the code,
/// `name` set, no password. Returns it and whether it was created now (false when it appeared
/// in the meantime: the code proved the address, so they sign in to it).
async fn create_passwordless_account(
    state: &AppState,
    email: &str,
    name: Option<String>,
) -> Result<(User, bool), ApiError> {
    let internal = || ApiError::internal();
    let mut user = User::new(email.to_string(), String::new());
    user.email_verified = true;
    user.name = name;
    match state.storage.users().create(&user).await {
        Ok(()) => {
            let audit =
                lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::AccountCreated)
                    .with_details("Registered via email code (passwordless sign-up)");
            let _ = state.storage.audit().record_audit(&audit).await;
            Ok((user, true))
        }
        Err(lullaby_common::Error::UserAlreadyExists) => state
            .storage
            .users()
            .get_by_email(email)
            .await
            .map_err(|_| internal())?
            .map(|u| (u, false))
            .ok_or_else(internal),
        Err(e) => {
            tracing::error!(error = %e, "Failed to create an account from an email code");
            Err(internal())
        }
    }
}

/// Map a `send_otp` error to an API error. A pending-OTP storage outage is
/// a 503 `otp_unavailable` (retryable); anything else stays a generic 500.
pub(super) fn map_send_error(e: &str) -> ApiError {
    if e == OTP_STORAGE_UNAVAILABLE {
        ApiError::from_code(
            ErrorCode::OtpUnavailable,
            "Verification codes are temporarily unavailable. Try again shortly.",
        )
    } else {
        ApiError::internal()
    }
}

/// Map a `find_pending_by_email` / `verify_otp` error to an API error. A
/// pending-OTP storage outage is a 503 `otp_unavailable` so clients retry
/// instead of telling the user the code was wrong; a wrong code is `invalid_code`,
/// a missing or expired one `code_expired`, a burned one `code_attempts_exceeded`.
pub(super) fn map_verify_error(e: String) -> ApiError {
    match e.as_str() {
        OTP_STORAGE_UNAVAILABLE => map_send_error(&e),
        "Invalid OTP code" | "Email mismatch" => {
            ApiError::from_code(ErrorCode::InvalidCode, "Invalid verification code")
        }
        "OTP request not found or expired" | "OTP has expired" => ApiError::from_code(
            ErrorCode::CodeExpired,
            "That code has expired. Request a new one.",
        ),
        "Too many attempts. Request a new code." => ApiError::from_code(
            ErrorCode::CodeAttemptsExceeded,
            "Too many attempts. Request a new code.",
        ),
        _ => ApiError::from_code(
            ErrorCode::OtpUnavailable,
            "Verification codes are temporarily unavailable. Try again shortly.",
        ),
    }
}

// ============================================================================
// POST /email/otp/verify
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EmailOtpVerifyRequest {
    /// Email address
    pub email: String,
    /// The OTP code
    pub code: String,
    /// OAuth client_id (for session tracking)
    #[serde(default)]
    pub client_id: Option<String>,
    /// App source (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// The new account's name, used only when this code creates the account (a client with
    /// `passwordless_sign_up`). 1 to 100 characters of plain text.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailOtpVerifyResponse {
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    /// True when this sign-in created the account (passwordless sign-up, or a sign-up link).
    pub is_new_user: bool,
    pub session_id: String,
}

/// Verify email OTP and return tokens.
///
/// POST /email/otp/verify
#[utoipa::path(
    post,
    path = "/email/otp/verify",
    tag = "Sign in",
    operation_id = "email_otp_verify",
    request_body = EmailOtpVerifyRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<EmailOtpVerifyResponse>),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn email_otp_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmailOtpVerifyRequest>,
) -> Result<Json<SignInOutcome<EmailOtpVerifyResponse>>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    let email = req.email.trim().to_lowercase();

    if !is_valid_email(&email) {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::InvalidEmail,
            "Invalid email address",
        )));
    }
    let name = sign_up_name(req.name.as_deref())?;

    // Find the pending OTP for this email
    let pending = state
        .email_otp_service
        .find_pending_by_email(&email, EmailOtpPurpose::SignIn)
        .await
        .map_err(|e| {
            tracing::error!("Email OTP lookup failed: {}", e);
            map_verify_error(e)
        })?;
    let request_id = match pending {
        Some(p) => p.request_id.to_string(),
        None => {
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::CodeExpired,
                "No pending OTP for this email. Request a new code.",
            )));
        }
    };

    // Verify the code
    let ctx = Ctx::new(&state, &headers, None);
    let verified = match state
        .email_otp_service
        .verify_otp(&request_id, &email, &req.code, EmailOtpPurpose::SignIn)
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            tracing::warn!("Email OTP verification failed: {}", e);
            if super::otp::is_wrong_code(&e) {
                protection::code_failed(&state, &ctx, Who::Identifier(&email)).await;
            }
            return Err(map_verify_error(e).into());
        }
    };

    if !verified {
        protection::code_failed(&state, &ctx, Who::Identifier(&email)).await;
        let client_ip = super::login::extract_ip(&headers);
        let user_agent = super::login::extract_ua(&headers);
        let attempt = lullaby_common::LoginAttempt::failure(
            &email,
            lullaby_common::LoginFailureReason::InvalidCredentials,
            &client_ip,
            &user_agent,
        )
        .with_login_method(lullaby_common::LoginMethod::EmailOtp);
        let _ = state.storage.audit().record_login(&attempt).await;

        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::InvalidCode,
            "Invalid verification code",
        )));
    }

    if state
        .email_otp_service
        .test_mode_code(&email, EmailOtpPurpose::SignIn)
        .is_some()
    {
        super::test_mode::audit_use(&state, &headers, &email, EmailOtpPurpose::SignIn, "verify")
            .await;
    }

    // Settle who owns the address before looking it up: no unproven claim may answer.
    super::proven_identifier::settle_proven(
        &state,
        &headers,
        CredentialType::Email,
        &email,
        &email,
    )
    .await
    .map_err(|e| {
        tracing::error!("settle proven email failed: {}", e);
        ApiError::internal()
    })?;

    // Resolve user by email: after settling, only a verified credential answers.
    let user = match state
        .storage
        .credentials()
        .find_verified(CredentialType::Email, &email)
        .await
    {
        Ok(Some(cred)) => state
            .storage
            .users()
            .get(cred.user_id)
            .await
            .map_err(|e| {
                tracing::error!("DB error: {}", e);
                ApiError::internal()
            })?
            .map(Some)
            .ok_or_else(ApiError::internal)?,
        _ => {
            // Fallback: legacy users.email.
            state
                .storage
                .users()
                .get_by_email(&email)
                .await
                .map_err(|e| {
                    tracing::error!("DB error: {}", e);
                    ApiError::internal()
                })?
        }
    };

    // No account: a client with passwordless sign-up creates it now; any other is refused.
    let (user, is_new_user) = match user {
        Some(user) => (user, false),
        None if passwordless_sign_up(&state, req.client_id.as_deref()).await => {
            create_passwordless_account(&state, &email, name).await?
        }
        None => {
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::NoAccount,
                "No account linked to this email",
            )))
        }
    };

    complete_email_login(
        &state,
        &headers,
        user,
        &email,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
        EmailProof::Code,
    )
    .await
    .map(|mut outcome| {
        if let SignInOutcome::Tokens(ref mut response) = outcome {
            response.is_new_user = is_new_user;
        }
        Json(outcome)
    })
}

/// How control of an email address was proved. It names the login method recorded in login
/// history and the channel recorded on the register event of a first login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EmailProof {
    /// A one-time code sent to the address.
    Code,
    /// A single-use link sent to the address.
    Link,
}

impl EmailProof {
    fn register_channel(self) -> &'static str {
        match self {
            Self::Code => "email",
            Self::Link => "magic_link",
        }
    }

    fn login_method(self) -> lullaby_common::LoginMethod {
        match self {
            Self::Code => lullaby_common::LoginMethod::EmailOtp,
            Self::Link => lullaby_common::LoginMethod::MagicLink,
        }
    }
}

/// Finish an email login for a user whose control of `email` is already proved (an OTP code or
/// a magic link): record the login, apply first-login organization auto-join, and issue the
/// session and tokens. Shared by `email_otp_verify` and `magic_link_verify`.
///
/// `proof` selects the login method written to login history and the channel recorded on the
/// `PostRegister` audit event when this is the account's first login. The login goes through
/// `fire_login_events` exactly once.
pub(super) async fn complete_email_login(
    state: &AppState,
    headers: &HeaderMap,
    user: User,
    email: &str,
    client_id: Option<&str>,
    app_source: Option<&str>,
    proof: EmailProof,
) -> Result<SignInOutcome<EmailOtpVerifyResponse>, SignInError> {
    // A suspended, deleted or merged account gets no session and no tokens, before anything
    // is recorded as a sign-in.
    let mut user = super::ensure_user_active(user).map_err(SignInError::from)?;
    // A user's first login is where organization auto-join by email domain applies.
    let first_login = user.last_login.is_none();
    // The code just proved control of the account's own email address.
    let proved_account_email = user.email.eq_ignore_ascii_case(email);
    if proved_account_email {
        user.email_verified = true;
    }

    // Organization sign-in policy: a code or a link is refused for an SSO-only domain.
    let method = match proof {
        EmailProof::Link => SignInMethod::MagicLink,
        EmailProof::Code => SignInMethod::EmailOtp,
    };
    require_org_sign_in(state, &user, method).await?;

    // A second factor, when one is owed, comes before the sign-in is recorded.
    let first_factor = match proof {
        EmailProof::Code => lullaby_common::amr::method::EMAIL_OTP,
        EmailProof::Link => lullaby_common::amr::method::MAGIC_LINK,
    };
    let step = passwordless_second_factor(
        state,
        &user,
        &SignInContext::from_headers(headers, first_factor),
    )
    .await?;
    if let Some(challenge) = step.challenge {
        if proved_account_email {
            let _ = state.storage.users().update(&user).await;
        }
        return Ok(SignInOutcome::MfaRequired(Box::new(challenge)));
    }
    let adaptive = step.adaptive;

    // Update last login
    user.last_login = Some(Utc::now());
    user.failed_login_attempts = 0;
    user.locked_until = None;
    let _ = state.storage.users().update(&user).await;
    if first_login {
        super::phone::audit_registered(state, user.id, proof.register_channel()).await;
    }
    if first_login && proved_account_email {
        super::jit::apply_jit_membership(state, &user).await;
    }

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let resolved_ip = super::login::extract_ip(headers);
    let ip = if resolved_ip.is_empty() {
        "unknown"
    } else {
        resolved_ip.as_str()
    };

    // Create tokens with RBAC claims
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::fresh_sign_in(),
        )
        .client(client_id),
    )
    .await;

    let session_id = uuid::Uuid::new_v4();
    let audience = state.sign_in_audience(client_id).await;
    let access_token = state
        .jwt_service
        .create_access_token_with_session(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            user.phone.as_deref(),
            Some(true), // email verified via OTP
            lullaby_claims,
            audience.as_deref(),
            session_id,
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            ApiError::internal()
        })?;

    let refresh_token = state.jwt_service.create_refresh_token();
    let refresh_token_hash = JwtService::hash_refresh_token(&refresh_token);

    let device = parse_user_agent(ua);
    let geo = state.geoip.lookup(ip);

    // Enforce per-app session limits
    let effective_source = super::login::effective_app_source(app_source, client_id).to_string();
    super::login::enforce_session_limit_for_app(state, user.id, &effective_source).await;

    let mut session = super::login::new_session(state, user.id, refresh_token_hash, client_id)
        .await
        .with_metadata(Some(ua.to_string()), Some(ip.to_string()))
        .with_app_source(
            Some(effective_source.clone()),
            client_id.map(str::to_string),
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

    tracing::info!(user_id = %user.id, session_id = %session.id, "User logged in via email");

    super::login::fire_login_events_with(
        state,
        &user,
        super::login::LoginEvent::new(ip, ua, proof.login_method(), client_id, app_source)
            .flagged(adaptive),
    )
    .await;

    Ok(SignInOutcome::Tokens(EmailOtpVerifyResponse {
        user_id: user.id.to_string(),
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        is_new_user: false,
        session_id: session.id.to_string(),
    }))
}

// ============================================================================
// Helpers
// ============================================================================

fn is_valid_email(email: &str) -> bool {
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 {
        return false;
    }
    let local = parts[0];
    let domain = parts[1];
    !local.is_empty() && domain.contains('.') && domain.len() >= 3
}

#[cfg(test)]
mod tests {
    use super::{map_send_error, map_verify_error};
    use crate::test_support::{app_for, request_json, test_state_with_cache};
    use crate::AppState;
    use axum::http::{Method, StatusCode};
    use lullaby_common::{CacheConfig, User};
    use lullaby_core::email_otp::OTP_STORAGE_UNAVAILABLE;
    use lullaby_storage::CacheStore;

    /// State whose OTP cache is disconnected (an outage) and whose email
    /// provider is configured, so routes reach the OTP service.
    async fn outage_state() -> AppState {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        test_state_with_cache(cache, |c| c.email.api_key = "test-key".to_string()).await
    }

    #[test]
    fn verify_storage_outage_maps_to_503_and_other_errors_map_to_codes() {
        let e = map_verify_error(OTP_STORAGE_UNAVAILABLE.to_string());
        assert_eq!(e.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.code(), "otp_unavailable");

        // The substring is not what matters: only the exact constant is an outage.
        for (other, code) in [
            (
                "Too many attempts. Request a new code.",
                "code_attempts_exceeded",
            ),
            ("OTP has expired", "code_expired"),
            ("Invalid OTP code", "invalid_code"),
            ("OTP storage unavailable (retry)", "otp_unavailable"),
        ] {
            let e = map_verify_error(other.to_string());
            assert_eq!(e.code(), code, "{other}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn verify_route_is_503_otp_unavailable_when_storage_is_down() {
        let app = app_for(outage_state().await).await;
        let resp = request_json(
            &app,
            Method::POST,
            "/email/otp/verify",
            &serde_json::json!({"email": "outage@example.invalid", "code": "123456"}),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            resp.text()
        );
        assert_eq!(resp.json()["error"], "otp_unavailable");
    }

    /// Skipped (returns early) unless `LULLABY_TEST_DATABASE_URL` is set: the
    /// send route rate-limits and looks the account up in Postgres first.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_route_is_503_otp_unavailable_when_storage_is_down() {
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        let state = outage_state().await;
        let user = User::new(
            format!("otp-outage-{}@example.invalid", uuid::Uuid::new_v4()),
            "not-a-real-hash".to_string(),
        );
        state
            .storage
            .users()
            .create(&user)
            .await
            .expect("create user");
        let app = app_for(state.clone()).await;

        let resp = request_json(
            &app,
            Method::POST,
            "/email/otp/send",
            &serde_json::json!({"email": user.email}),
        )
        .await;
        let _ = state.storage.users().delete(user.id).await;

        assert_eq!(
            resp.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            resp.text()
        );
        assert_eq!(resp.json()["error"], "otp_unavailable");
    }

    #[test]
    fn storage_outage_maps_to_503_otp_unavailable() {
        let e = map_send_error(OTP_STORAGE_UNAVAILABLE);
        assert_eq!(e.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.code(), "otp_unavailable");
    }

    #[test]
    fn other_send_errors_stay_500() {
        let e = map_send_error("Failed to send verification code");
        assert_eq!(e.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
