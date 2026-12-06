//! Unified OTP handlers
//!
//! POST /otp/send  — Send OTP to phone via SMS
//! POST /otp/verify — Verify OTP and return tokens
//!
//! These are the "v2" endpoints used by example-mobile. The older
//! `/phone/otp/request` and `/phone/otp/verify` remain for backward
//! compatibility (older native apps use them).

use super::org_sign_in::{require_org_sign_in_by_phone, SignInError};
use axum::http::HeaderMap;
use axum::{extract::State, Json};
use chrono::Utc;
use lullaby_common::OtpAction;
use lullaby_core::JwtService;
use lullaby_storage::device_info_from_headers;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::adaptive_mfa::SignInContext;
use super::mfa_policy::{passwordless_second_factor, SignInOutcome};
use crate::error::{ApiError, ErrorCode};
use crate::protection::{self, Ctx, Who};
use crate::AppState;

// ============================================================================
// POST /otp/send
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct OtpSendRequest {
    /// Phone number in E.164 format (e.g. +14155552671)
    pub identifier: String,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered native client id; lets first-party native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OtpSendResponse {
    pub request_id: String,
    pub message: String,
}

/// Send OTP to a phone number.
///
/// POST /otp/send
/// One SMS budget per phone number, shared by every route that texts a code to a number the
/// caller typed (`/otp/send`, `/reset-password/initiate`): 10 per 5 minutes.
pub(crate) const SMS_BUDGET_WINDOW_SECS: u64 = 300;
pub(crate) const SMS_BUDGET_PER_WINDOW: u32 = 10;

pub(crate) fn sms_budget_key(phone: &str) -> String {
    format!("otp_phone:{phone}")
}

#[utoipa::path(
    post,
    path = "/otp/send",
    tag = "Sign in",
    operation_id = "otp_send",
    request_body = OtpSendRequest,
    responses(
        (status = 200, description = "Success", body = OtpSendResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody)
    )
)]
pub async fn otp_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<OtpSendRequest>,
) -> Result<Json<OtpSendResponse>, ApiError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    req.identifier = phone_input(&req.identifier);
    super::sign_in_experience::require_captcha(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await?;
    super::sign_in_experience::require_method(
        &state,
        super::sign_in_experience::Method::Code(super::sign_in_experience::Identifier::Phone),
    )
    .await?;
    let phone = req.identifier.trim().to_string();

    // Must be a phone number (starts with +)
    if !phone.starts_with('+') {
        return Err(ApiError::from_code(
            ErrorCode::InvalidPhoneNumber,
            "Identifier must be a phone number in E.164 format (+14155552671)",
        ));
    }

    if !is_valid_phone(&phone) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidPhoneNumber,
            "Invalid phone number format",
        ));
    }

    // A destination the policy refuses is turned away before any limit is spent on it.
    protection::check_sms_destination(&state, &phone)?;

    // Many wrong codes for this number make the next send wait (S4); a send is never refused.
    protection::precheck_send(&state, Who::Identifier(&phone)).await;

    // A number in test mode works with SMS off: its code is never sent.
    if !state.sms_service.is_enabled() && !super::test_mode::phone_in_test_mode(&state, &phone) {
        return Err(ApiError::from_code(
            ErrorCode::PhoneNotConfigured,
            "Phone authentication is not configured",
        ));
    }

    // Per-phone rate limiting
    {
        let phone_key = sms_budget_key(&phone);
        let (allowed, _) = state
            .storage
            .audit()
            .check_email_rate_limit(&phone_key, SMS_BUDGET_WINDOW_SECS, SMS_BUDGET_PER_WINDOW)
            .await
            .map_err(|e| {
                tracing::error!("Phone rate limit check failed: {}", e);
                ApiError::internal()
            })?;

        if !allowed {
            super::phone::audit_message_rate_limited(&state, "sms").await;
            return Err(ApiError::from_code(
                ErrorCode::RateLimited,
                "Too many OTP requests. Please wait a few minutes.",
            )
            .with_retry_after(SMS_BUDGET_WINDOW_SECS));
        }
    }

    // Determine action (login vs register) — never reveal to caller
    let action = match state.storage.users().get_by_phone(&phone).await {
        Ok(Some(_)) => OtpAction::Login,
        _ => OtpAction::Register,
    };

    // Phone OTP is SMS-only. Legacy clients' channel fields are ignored. The destination policy
    // and the SMS budgets (refused at the ceiling, and when the cache cannot count) come first.
    protection::admit_sms(&state, &phone).await?;
    match state
        .sms_service
        .send_otp(&phone, action, state.config.security.otp_ttl_secs)
        .await
    {
        Ok(pending) => {
            if pending.test_mode {
                super::test_mode::audit_phone_use(&state, &headers, &phone, "send").await;
            }
            Ok(Json(OtpSendResponse {
                request_id: pending.request_id.to_string(),
                message: "If this phone number is valid, an OTP has been sent.".to_string(),
            }))
        }
        // Send failures don't depend on whether an account exists, so the
        // real outcome is safe to return. Pretending success strands the
        // user on a code screen with nothing to verify.
        Err(e) if e == lullaby_core::sms::OTP_STORAGE_UNAVAILABLE => {
            tracing::error!(phone = %phone_tail(&phone), "OTP send aborted: pending-OTP storage unavailable");
            Err(ApiError::from_code(
                ErrorCode::OtpUnavailable,
                "Verification codes are temporarily unavailable. Try again shortly.",
            ))
        }
        Err(e) if e.contains("(code: 4") => {
            tracing::error!(phone = %phone_tail(&phone), "OTP send rejected by provider: {}", e);
            Err(ApiError::from_code(
                ErrorCode::PhoneNumberRejected,
                "We couldn't send a code to this number. Check it and try again.",
            ))
        }
        Err(e) => {
            tracing::error!(phone = %phone_tail(&phone), "Failed to send OTP: {}", e);
            Err(ApiError::from_code(
                ErrorCode::CodeSendFailed,
                "Could not send code right now. Please try again shortly.",
            ))
        }
    }
}

// ============================================================================
// POST /otp/verify
// ============================================================================

#[derive(Deserialize, utoipa::ToSchema)]
pub struct OtpVerifyRequest {
    /// Phone number in E.164 format
    pub identifier: String,
    /// The OTP code.
    #[serde(default)]
    pub code: Option<String>,
    /// OAuth client_id (for session tracking)
    #[serde(default)]
    pub client_id: Option<String>,
    /// Which app is making this request (for per-app session limits)
    /// Falls back to client_id if not provided (backward compat)
    #[serde(default)]
    pub app_source: Option<String>,
}

const REDACTED: &str = "<redacted>";

// Hand-written `Debug`: a phone or an OTP code never reaches a log through `{:?}`.
impl std::fmt::Debug for OtpVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpVerifyRequest")
            .field("identifier", &REDACTED)
            .field("code", &self.code.as_ref().map(|_| REDACTED))
            .field("client_id", &self.client_id)
            .field("app_source", &self.app_source)
            .finish()
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OtpVerifyResponse {
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub is_new_user: bool,
    pub session_id: String,
}

/// Verify OTP and return tokens.
///
/// POST /otp/verify
///
/// This endpoint looks up the most recent pending OTP for the given phone
/// number so the caller doesn't need to track `request_id`.
#[utoipa::path(
    post,
    path = "/otp/verify",
    tag = "Sign in",
    operation_id = "otp_verify",
    request_body = OtpVerifyRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<OtpVerifyResponse>),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn otp_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<OtpVerifyRequest>,
) -> Result<Json<SignInOutcome<OtpVerifyResponse>>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    req.identifier = phone_input(&req.identifier);
    let phone = req.identifier.trim().to_string();

    if !phone.starts_with('+') || !is_valid_phone(&phone) {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::InvalidPhoneNumber,
            "Invalid phone number",
        )));
    }

    let Some(code) = req.code.as_deref() else {
        return Err(ApiError::from_code(ErrorCode::InvalidCode, "Invalid OTP code").into());
    };
    check_code(&state, &headers, &phone, code).await?;

    sign_in_proven(&state, &headers, &req, &phone).await
}

/// The rest of `/otp/verify` once a right code proved the phone: settle and resolve the account,
/// then the organization, second-factor and session steps.
pub(super) async fn sign_in_proven(
    state: &AppState,
    headers: &HeaderMap,
    req: &OtpVerifyRequest,
    phone: &str,
) -> Result<Json<SignInOutcome<OtpVerifyResponse>>, SignInError> {
    // A code to a number unused for a long time doesn't reach its login on its own. Checked
    // before the login is resolved, which marks it used (`super::stale_phone`).
    super::stale_phone::check_sign_in(state, headers, phone)
        .await
        .map_err(|refusal| SignInError::from(ApiError::from(refusal)))?;

    // Resolve user (same logic as phone.rs verify_otp)
    let phone_normalized = phone.to_string();
    let (user, is_new) = resolve_or_create_user(state, phone, &phone_normalized, headers).await?;
    require_org_sign_in_by_phone(state, &user, phone).await?;
    let step = passwordless_second_factor(
        state,
        &user,
        &SignInContext::from_headers(headers, lullaby_common::amr::method::SMS),
    )
    .await?;
    if let Some(challenge) = step.challenge {
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }
    let adaptive = step.adaptive;

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = super::login::extract_ip(headers);
    let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
    let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());

    // Create tokens
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::fresh_sign_in(),
        )
        .client(req.client_id.as_deref()),
    )
    .await;

    let session_id = uuid::Uuid::new_v4();
    let audience = state.sign_in_audience(req.client_id.as_deref()).await;
    let access_token = state
        .jwt_service
        .create_access_token_with_session(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            Some(phone),
            Some(true),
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

    let device = device_info_from_headers(ua, dn, dos);
    let geo = state.geoip.lookup(&ip);

    // Enforce per-app session limits
    // Use app_source if provided, fall back to client_id for backward compat
    let app_source =
        super::login::effective_app_source(req.app_source.as_deref(), req.client_id.as_deref())
            .to_string();
    super::login::enforce_session_limit_for_app(state, user.id, &app_source).await;

    let mut session =
        super::login::new_session(state, user.id, refresh_token_hash, req.client_id.as_deref())
            .await
            .with_metadata(Some(ua.to_string()), Some(ip.to_string()))
            .with_app_source(Some(app_source.clone()), req.client_id.clone())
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
            // The phone that received the code is the factor that signed this session in.
            .with_auth_factor_ref(
                super::factor_anchor::phone_factor_ref(state, phone, user.id).await,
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

    tracing::info!(user_id = %user.id, session_id = %session.id, "User logged in via unified OTP");

    super::login::fire_login_events_with(
        state,
        &user,
        super::login::LoginEvent::new(
            &ip,
            ua,
            lullaby_common::LoginMethod::PhoneOtp,
            req.client_id.as_deref(),
            req.app_source.as_deref().or(req.client_id.as_deref()),
        )
        .flagged(adaptive),
    )
    .await;

    Ok(Json(SignInOutcome::Tokens(OtpVerifyResponse {
        user_id: user.id.to_string(),
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        is_new_user: is_new,
        session_id: session.id.to_string(),
    })))
}

// ============================================================================
// Helpers
// ============================================================================

/// Check the 6-digit code against the pending SMS code for `phone`: `Ok` when it is right.
async fn check_code(
    state: &AppState,
    headers: &HeaderMap,
    phone: &str,
    code: &str,
) -> Result<(), SignInError> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::InvalidCode,
            "Invalid OTP code",
        )));
    }

    // Find the pending OTP for this phone by scanning pending map.
    // The unified endpoint doesn't require request_id — it finds the latest
    // pending OTP for the phone number.
    let pending = state.sms_service.find_pending_by_phone(phone).await;

    let request_id = match pending {
        Some(p) => p.request_id.to_string(),
        None => {
            tracing::warn!(phone = %phone_tail(phone), "OTP verify: no pending OTP (expired, never stored, or phone mismatch)");
            return Err(SignInError::from(ApiError::from_code(
                ErrorCode::CodeExpired,
                "No active code for this number. Request a new one.",
            )));
        }
    };

    // Verify via SmsService
    let ctx = Ctx::new(state, headers, None);
    let verified = match state
        .sms_service
        .verify_otp(
            &request_id,
            phone,
            code,
            &[OtpAction::Login, OtpAction::Register],
        )
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            tracing::warn!(phone = %phone_tail(phone), "OTP verification failed: {}", e);
            if is_wrong_code(&e) {
                protection::code_failed(state, &ctx, Who::Identifier(phone)).await;
            }
            return Err(client_safe_verify_error(&e).into());
        }
    };

    if !verified {
        protection::code_failed(state, &ctx, Who::Identifier(phone)).await;
        let client_ip = super::login::extract_ip(headers);
        let user_agent = super::login::extract_ua(headers);
        let attempt = lullaby_common::LoginAttempt::failure(
            phone,
            lullaby_common::LoginFailureReason::InvalidCredentials,
            &client_ip,
            &user_agent,
        )
        .with_login_method(lullaby_common::LoginMethod::PhoneOtp);
        let _ = state.storage.audit().record_login(&attempt).await;

        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::InvalidCode,
            "Invalid OTP code",
        )));
    }

    if super::test_mode::phone_in_test_mode(state, phone) {
        super::test_mode::audit_phone_use(state, headers, phone, "verify").await;
    }
    Ok(())
}

/// A phone number as typed, in the form it is stored and looked up in: `+` and digits, with
/// spaces, dashes, dots and brackets dropped, so "+91 98765-43210" and "+919876543210" are one
/// account. Anything else is returned trimmed for [`is_valid_phone`] to refuse.
pub(crate) fn phone_input(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix('+') else {
        return trimmed.to_string();
    };
    if !rest
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | '.' | '(' | ')'))
    {
        return trimmed.to_string();
    }
    let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
    format!("+{digits}")
}

/// An E.164 number: `+` then 10 to 15 digits and nothing else (run [`phone_input`] first).
pub(crate) fn is_valid_phone(phone: &str) -> bool {
    let Some(digits) = phone.strip_prefix('+') else {
        return false;
    };
    // Every country is checked the same way: no national numbering plan is built in.
    digits.bytes().all(|b| b.is_ascii_digit()) && (10..=15).contains(&digits.len())
}

/// Resolve an existing user by phone or create a new one (a code proved the phone).
pub(super) async fn resolve_or_create_user(
    state: &AppState,
    phone: &str,
    phone_normalized: &str,
    headers: &HeaderMap,
) -> Result<(lullaby_common::User, bool), ApiError> {
    // 0. Settle who owns the number before looking it up: no unproven claim may answer.
    super::proven_identifier::settle_proven(
        state,
        headers,
        lullaby_common::CredentialType::Phone,
        phone,
        phone_normalized,
    )
    .await
    .map_err(|e| {
        tracing::error!("settle proven phone failed: {}", e);
        ApiError::internal()
    })?;

    // 1. Check credential store
    match state
        .storage
        .credentials()
        .find_verified(lullaby_common::CredentialType::Phone, phone_normalized)
        .await
    {
        Ok(Some(cred)) => {
            match state.storage.users().get(cred.user_id).await {
                Ok(Some(user)) => {
                    // A suspended or deleted account gets no session from a valid code.
                    let mut user = refuse_inactive(user)?;
                    user.last_login = Some(Utc::now());
                    user.failed_login_attempts = 0;
                    user.locked_until = None;
                    let _ = state.storage.users().update(&user).await;
                    return Ok((user, false));
                }
                _ => {
                    return Err(ApiError::internal());
                }
            }
        }
        Ok(None) => { /* fall through to legacy + new user */ }
        Err(e) => {
            tracing::error!("Credential store error: {}", e);
            return Err(ApiError::internal());
        }
    }

    // 2. Legacy: check users.phone column
    match state.storage.users().get_by_phone(phone).await {
        Ok(Some(user)) => {
            let mut user = refuse_inactive(user)?;
            // Migrate credential
            let cred = lullaby_common::Credential {
                id: Uuid::new_v4(),
                user_id: user.id,
                credential_type: lullaby_common::CredentialType::Phone,
                identifier: phone.to_string(),
                identifier_normalized: phone_normalized.to_string(),
                is_verified: true,
                verified_at: Some(Utc::now()),
                is_primary: true,
                metadata: serde_json::json!({}),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                detached_at: None,
            };
            let _ = state.storage.credentials().create(&cred).await;
            user.last_login = Some(Utc::now());
            user.failed_login_attempts = 0;
            user.locked_until = None;
            let _ = state.storage.users().update(&user).await;
            Ok((user, false))
        }
        Ok(None) => {
            // 3. New user — rate limit account creation per IP.
            check_account_creation_limit(state, headers).await?;

            let user = lullaby_common::User::new_with_phone(phone.to_string());
            state.storage.users().create(&user).await.map_err(|e| {
                tracing::error!("Failed to create user: {}", e);
                ApiError::internal()
            })?;

            let cred = lullaby_common::Credential {
                id: Uuid::new_v4(),
                user_id: user.id,
                credential_type: lullaby_common::CredentialType::Phone,
                identifier: phone.to_string(),
                identifier_normalized: phone_normalized.to_string(),
                is_verified: true,
                verified_at: Some(Utc::now()),
                is_primary: true,
                metadata: serde_json::json!({}),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                detached_at: None,
            };
            let _ = state
                .storage
                .credentials()
                .create_phone(&cred, &super::factor_anchor::sms_signup_attachment())
                .await;
            tracing::info!(user_id = %user.id, "New user registered via unified OTP");
            super::phone::audit_registered(state, user.id, "sms").await;
            Ok((user, true))
        }
        Err(e) => {
            tracing::error!("Database error: {}", e);
            Err(ApiError::internal())
        }
    }
}

/// Five new accounts an hour per client address (a code sign-up of an unknown number).
async fn check_account_creation_limit(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let client_ip = super::login::extract_ip(headers);

    let creation_key = format!("account_create_ip:{}", client_ip);
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&creation_key, 3600, 5)
        .await
        .map_err(|e| {
            tracing::error!("Account creation rate limit check failed: {}", e);
            ApiError::internal()
        })?;

    if !allowed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many new accounts created. Please try again later.",
        )
        .with_retry_after(3600));
    }
    Ok(())
}

/// Refuse a suspended (`403 account_suspended`) or deleted (`401`) account the way the auth
/// middleware does, in the one error shape.
pub(super) fn refuse_inactive(
    user: lullaby_common::User,
) -> Result<lullaby_common::User, ApiError> {
    super::ensure_user_active(user)
}

/// `SmsService::verify_otp` returns plain strings. A few are written for the
/// caller; the rest wrap cache, serde or provider errors ("Cache error: ...",
/// "OTP validation failed: ..."). Only the known caller-facing texts are
/// returned as is; everything else becomes a fixed message.
pub(super) fn client_safe_verify_error(raw: &str) -> ApiError {
    match raw {
        "Invalid OTP code" => ApiError::from_code(ErrorCode::InvalidCode, "Invalid OTP code"),
        "OTP request not found or expired" => {
            ApiError::from_code(ErrorCode::CodeExpired, "OTP request not found or expired")
        }
        "OTP has expired" => ApiError::from_code(ErrorCode::CodeExpired, "OTP has expired"),
        "Phone number mismatch" => {
            ApiError::from_code(ErrorCode::PhoneMismatch, "Phone number mismatch")
        }
        "Too many attempts. Request a new code." => ApiError::from_code(
            ErrorCode::CodeAttemptsExceeded,
            "Too many attempts. Request a new code.",
        ),
        _ => ApiError::from_code(
            ErrorCode::OtpUnavailable,
            "Could not verify the code right now. Please try again shortly.",
        ),
    }
}

/// Whether a failed OTP check was a wrong code (or the guess that burned the code), as opposed to
/// a missing or expired request or an outage. Only a wrong code is counted by the protection
/// signals (`protection::code_failed`).
pub(super) fn is_wrong_code(raw: &str) -> bool {
    matches!(
        raw,
        "Invalid OTP code" | "Too many attempts. Request a new code."
    )
}

/// Last 4 digits only, for logs.
pub(crate) fn phone_tail(phone: &str) -> &str {
    &phone[phone.len().saturating_sub(4)..]
}

#[cfg(test)]
mod tests {
    use crate::test_support::{app_for, request_json, test_redis, test_state_with_cache};
    use axum::http::{Method, StatusCode};
    use lullaby_common::{OtpAction, PendingOtp};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_sent_for_a_password_reset_does_not_sign_in() {
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
            return;
        };
        let state = test_state_with_cache(redis.cache.clone(), |c| {
            c.sms.enabled = true;
            c.sms.provider = Some(lullaby_common::SmsProviderKind::Log);
        })
        .await;
        let app = app_for(state).await;

        // A reset code is pending for this number, stored the way `send_otp` stores it.
        let phone = format!("+9198{:08}", rand::random::<u32>() % 100_000_000);
        let pending = PendingOtp::new(
            phone.clone(),
            OtpAction::PasswordReset,
            "mc-verification-id".into(),
            300,
        );
        let id = pending.request_id;
        let json = serde_json::to_string(&pending).unwrap();
        redis
            .cache
            .set(&format!("sms_otp:{id}"), &json, 300)
            .await
            .unwrap();
        redis
            .cache
            .set(&format!("sms_otp_phone:{phone}"), &id.to_string(), 300)
            .await
            .unwrap();

        let res = request_json(
            &app,
            Method::POST,
            "/otp/verify",
            &serde_json::json!({ "identifier": phone, "code": "123456" }),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(res.json()["error"], "code_expired");
        assert_eq!(res.json()["message"], "OTP request not found or expired");
        // Refused before the provider and before the guess counter.
        assert_eq!(
            redis
                .cache
                .get(&format!("sms_otp_attempts:{id}"))
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_number_typed_with_spaces_is_the_same_number() {
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
            return;
        };
        let state = test_state_with_cache(redis.cache.clone(), |c| {
            c.sms.enabled = true;
            c.sms.provider = Some(lullaby_common::SmsProviderKind::Log);
        })
        .await;
        let app = app_for(state).await;

        // A sign-in code is pending for +9198XXXXXXXX, stored the way `send_otp` stores it.
        let local = rand::random::<u32>() % 100_000_000;
        let phone = format!("+9198{local:08}");
        let typed = format!("+91 98{:04}-{:04}", local / 10_000, local % 10_000);
        let pending = PendingOtp::new(
            phone.clone(),
            OtpAction::Login,
            "mc-verification-id".into(),
            300,
        );
        let id = pending.request_id;
        let json = serde_json::to_string(&pending).unwrap();
        redis
            .cache
            .set(&format!("sms_otp:{id}"), &json, 300)
            .await
            .unwrap();
        redis
            .cache
            .set(&format!("sms_otp_phone:{phone}"), &id.to_string(), 300)
            .await
            .unwrap();

        // The code check reaches that pending code: the guess is counted against it.
        let _ = request_json(
            &app,
            Method::POST,
            "/otp/verify",
            &serde_json::json!({ "identifier": typed, "code": "123456" }),
        )
        .await;
        assert_eq!(
            redis
                .cache
                .get(&format!("sms_otp_attempts:{id}"))
                .await
                .unwrap()
                .as_deref(),
            Some("1")
        );
    }

    #[test]
    fn typed_numbers_become_one_form() {
        use super::{is_valid_phone, phone_input};
        assert_eq!(phone_input(" +91 98765-43210 "), "+919876543210");
        assert_eq!(phone_input("+91 (98765) 43.210"), "+919876543210");
        assert!(is_valid_phone(&phone_input("+91 98765 43210")));
        assert!(!is_valid_phone(&phone_input("+91 98765 4321x")));
        assert!(!is_valid_phone(&phone_input("919876543210")));
        assert!(!is_valid_phone("+91 98765 43210"), "unformatted only");
    }

    #[test]
    fn verify_errors_from_internals_are_replaced() {
        for known in [
            "Invalid OTP code",
            "OTP has expired",
            "Too many attempts. Request a new code.",
        ] {
            assert_eq!(super::client_safe_verify_error(known).message(), known);
        }
        for raw in [
            "Cache error: connection refused 10.0.0.4:6379",
            "Failed to deserialize OTP: expected value at line 1",
            "OTP validation failed: HTTP 500 from cpaas.messagecentral.com",
            "OTP storage not available",
        ] {
            let got = super::client_safe_verify_error(raw);
            assert_eq!(got.error_code(), crate::error::ErrorCode::OtpUnavailable);
            assert_eq!(
                got.message(),
                "Could not verify the code right now. Please try again shortly."
            );
        }
        for code_problem in [
            "Invalid OTP code",
            "OTP request not found or expired",
            "OTP has expired",
            "Phone number mismatch",
            "Too many attempts. Request a new code.",
        ] {
            // A problem with the code is the caller's, never Lullaby's outage (503).
            assert_ne!(
                super::client_safe_verify_error(code_problem).error_code(),
                crate::error::ErrorCode::OtpUnavailable,
                "{code_problem}"
            );
        }
    }

    #[test]
    fn no_country_has_its_own_rule() {
        for ok in [
            "+919876543210",
            "+913034153267",
            "+14155552671",
            "+447911123456",
        ] {
            assert!(super::is_valid_phone(ok), "{ok}");
        }
        for bad in [
            "+123456789",
            "+1234567890123456",
            "14155552671",
            "+1415555267x",
        ] {
            assert!(!super::is_valid_phone(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod hook_tests {
    //! DB-backed: skipped (returns at once) without `LULLABY_TEST_DATABASE_URL`.

    use axum::http::{HeaderMap, HeaderValue};
    use lullaby_common::webhook::HookEvent;
    use uuid::Uuid;

    use super::resolve_or_create_user;
    use crate::handlers::phone::hook_tests::{fired_by, subscribe};
    use crate::test_support::{test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_phone_otp_sign_up_queues_post_register_and_a_sign_in_does_not() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let hook = subscribe(&state, &[HookEvent::PostRegister]).await;
        // A client address of its own, so the per-IP account limit never trips.
        let mut headers = HeaderMap::new();
        let ip = format!("198.51.100.{}", Uuid::new_v4().as_u128() % 250 + 1);
        headers.insert(
            crate::client_ip::CLIENT_IP_HEADER,
            HeaderValue::from_str(&ip).unwrap(),
        );
        let phone = format!(
            "+91{}",
            6_000_000_000 + Uuid::new_v4().as_u128() % 3_999_999_999
        );

        let (user, is_new) = resolve_or_create_user(&state, &phone, &phone, &headers)
            .await
            .unwrap();
        assert!(is_new);
        let audit_ids = |state: &crate::AppState, user_id: Uuid| {
            let audit = state.storage.audit();
            async move {
                audit
                    .list_events(&lullaby_storage::audit::AuditEventFilter {
                        target_id: Some(user_id.to_string()),
                        key_prefix: Some("Interaction.Register".to_string()),
                        limit: 100,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .events
            }
        };
        let events = audit_ids(&state, user.id).await;
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].metadata,
            Some(serde_json::json!({ "channel": "sms" }))
        );
        assert!(!serde_json::to_string(&events[0]).unwrap().contains(&phone));
        let ids: Vec<Uuid> = events.iter().map(|e| e.id).collect();
        assert_eq!(fired_by(&state, hook, &ids).await, vec!["PostRegister"]);

        // The same phone again is a sign-in: no second registration.
        let (again, is_new) = resolve_or_create_user(&state, &phone, &phone, &headers)
            .await
            .unwrap();
        assert!(!is_new);
        assert_eq!(again.id, user.id);
        assert_eq!(audit_ids(&state, user.id).await.len(), 1);

        let _ = state.storage.webhooks().delete(hook).await;
        let _ = state.storage.users().delete(user.id).await;
    }
}
