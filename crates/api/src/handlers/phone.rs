//! Phone authentication handlers
//!
//! Supports:
//! - Phone + OTP login/register
//! - Phone + password login (if user has password set)

use super::org_sign_in::{
    require_org_sign_in, require_org_sign_in_by_phone, SignInError, SignInMethod,
};
use axum::http::HeaderMap;
use axum::{extract::State, Extension, Json};
use chrono::Utc;
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{AuditAction, AuditLog, OtpAction, User};
use lullaby_core::JwtService;
use lullaby_storage::device_info_from_headers;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::adaptive_mfa::SignInContext;
use super::mfa_policy::{passwordless_second_factor, SignInOutcome};
use crate::error::{ApiError, ErrorCode};
use crate::protection::{self, Ctx, Who};
use crate::AppState;
use lullaby_common::protection::Surface;

// ============================================================================
// Hook events shared by the sign-up and OTP handlers
// ============================================================================

/// Fires the `PostRegister` hook (audit key `Interaction.Register.Submit`) for an account
/// created through a passwordless flow. `channel` is `sms`, `email` or `social`; the event
/// carries the user id and the channel, never the phone number or email address. A failed
/// audit write is logged and does not fail the sign-up.
pub(super) async fn audit_registered(state: &AppState, user_id: Uuid, channel: &str) {
    let event = AuditEvent::new(audit_key::INTERACTION_REGISTER_SUBMIT)
        .actor(AuditActor::user(user_id))
        .target(AuditTarget::new("user", user_id))
        .metadata(serde_json::json!({ "channel": channel }));
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(user_id = %user_id, error = %e, "Failed to audit sign-up");
    }
}

/// Fires the `Message.RateLimited` hook (audit key `Message.RateLimited`) when an OTP send is
/// refused by a rate limiter. The row is an error result, which is what exception events
/// need. `channel` is `sms` or `email`; the limited phone or email address is not recorded.
pub(super) async fn audit_message_rate_limited(state: &AppState, channel: &str) {
    let event = AuditEvent::new(audit_key::MESSAGE_RATE_LIMITED)
        .actor(AuditActor::system("otp"))
        .error("rate_limited")
        .metadata(serde_json::json!({ "channel": channel }));
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, "Failed to audit rate-limited message");
    }
}

// ============================================================================
// Request OTP
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RequestOtpRequest {
    /// Phone number in E.164 format (+14155552671)
    pub phone: String,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered native client id; lets first-party native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RequestOtpResponse {
    /// Request ID to use when verifying
    pub request_id: String,
    /// Message for user
    pub message: String,
}

/// Request OTP to be sent to phone number
/// POST /phone/otp/request
#[utoipa::path(
    post,
    path = "/phone/otp/request",
    tag = "Sign in",
    operation_id = "request_otp",
    request_body = RequestOtpRequest,
    responses(
        (status = 200, description = "Success", body = RequestOtpResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody)
    )
)]
pub async fn request_otp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<RequestOtpRequest>,
) -> Result<Json<RequestOtpResponse>, ApiError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    req.phone = super::otp::phone_input(&req.phone);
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
    // Validate phone format (basic check)
    if !is_valid_phone(&req.phone) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidPhoneNumber,
            "Invalid phone number format. Use E.164 format (+14155552671)",
        ));
    }

    // A destination the policy refuses is turned away before any limit is spent on it.
    protection::check_sms_destination(&state, &req.phone)?;

    // Many wrong codes for this number make the next send wait (S4); a send is never refused.
    protection::precheck_send(&state, Who::Identifier(&req.phone)).await;

    // Check if SMS is enabled
    // A number in test mode works with SMS off: its code is never sent.
    if !state.sms_service.is_enabled() && !super::test_mode::phone_in_test_mode(&state, &req.phone)
    {
        return Err(ApiError::from_code(
            ErrorCode::PhoneNotConfigured,
            "Phone authentication is not configured",
        ));
    }

    // Per-phone rate limiting — prevent OTP flood to a single number
    // This is separate from IP-based rate limiting in the middleware layer
    {
        let phone_key = format!("otp_phone:{}", req.phone);
        let (allowed, _count) = state
            .storage
            .audit()
            .check_email_rate_limit(&phone_key, 300, 10) // 10 OTPs per 5 minutes per phone
            .await
            .map_err(|e| {
                tracing::error!("Phone rate limit check failed: {}", e);
                ApiError::internal()
            })?;

        if !allowed {
            tracing::warn!(phone = %lullaby_common::redact::redact(&req.phone), "Per-phone OTP rate limit exceeded");
            audit_message_rate_limited(&state, "sms").await;
            return Err(ApiError::from_code(
                ErrorCode::RateLimited,
                "Too many OTP requests for this phone number. Please wait a few minutes.",
            )
            .with_retry_after(300));
        }
    }

    // L4: Determine action internally but never expose whether the phone exists.
    // Always return the same success response shape to prevent phone enumeration.
    let action = match state.storage.users().get_by_phone(&req.phone).await {
        Ok(Some(_)) => OtpAction::Login,
        Ok(None) => OtpAction::Register,
        Err(e) => {
            tracing::error!("Database error checking phone: {}", e);
            // Don't fail visibly — fall back to Register action so the response
            // is indistinguishable from a normal request.
            OtpAction::Register
        }
    };

    // Request OTP via SMS provider.
    // On failure, log the error but still return a success-shaped response
    // so attackers cannot distinguish "phone exists" from "phone doesn't exist"
    // based on error vs success.
    // The destination policy and the SMS budgets come before the provider.
    protection::admit_sms(&state, &req.phone).await?;
    match state
        .sms_service
        .send_otp(&req.phone, action, state.config.security.otp_ttl_secs)
        .await
    {
        Ok(pending) => {
            if pending.test_mode {
                super::test_mode::audit_phone_use(&state, &headers, &req.phone, "send").await;
            }
            Ok(Json(RequestOtpResponse {
                request_id: pending.request_id.to_string(),
                message: "If this phone number is valid, an OTP has been sent.".to_string(),
            }))
        }
        Err(e) => {
            // Log the real error but return a generic success-like response
            // to prevent enumeration via error differentiation.
            tracing::error!(phone = %lullaby_common::redact::redact(&req.phone), "Failed to send OTP: {}", e);
            Ok(Json(RequestOtpResponse {
                request_id: Uuid::new_v4().to_string(),
                message: "If this phone number is valid, an OTP has been sent.".to_string(),
            }))
        }
    }
}

// ============================================================================
// Verify OTP (Login or Register)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct VerifyOtpRequest {
    /// Request ID from request_otp response
    pub request_id: String,
    /// Phone number
    pub phone: String,
    /// OTP code entered by user
    pub otp: String,
    /// Which app is making this request (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id (for BFF apps)
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VerifyOtpResponse {
    /// User ID
    pub user_id: String,
    /// Access token
    pub access_token: String,
    /// Refresh token
    pub refresh_token: String,
    /// Token type
    pub token_type: String,
    /// Expiry in seconds
    pub expires_in: u64,
    /// Whether this was a new registration
    pub is_new_user: bool,
    /// UUID of the created session
    pub session_id: String,
    /// Phone + password login only: the user has no second factor and the MFA policy asks
    /// clients to offer enrollment. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_prompt: Option<bool>,
}

/// The account a verified phone code signs in (or a new one): credential store first, then the
/// legacy `users.phone` column, else a new phone-only account. A suspended or deleted account is
/// refused (`403 account_suspended` / `401`) like the auth middleware does, before any session.
pub(crate) async fn resolve_phone_user(
    state: &AppState,
    headers: &HeaderMap,
    phone: &str,
) -> Result<(User, bool), ApiError> {
    // Resolve identity via credential store (Section 18: Account Integrity)
    let phone_normalized = phone.trim().to_string();
    // Settle who owns the number before looking it up: no unproven claim may answer.
    super::proven_identifier::settle_proven(
        state,
        headers,
        lullaby_common::CredentialType::Phone,
        phone,
        &phone_normalized,
    )
    .await
    .map_err(|e| {
        tracing::error!("settle proven phone failed: {}", e);
        ApiError::internal()
    })?;
    match state
        .storage
        .credentials()
        .find_verified(lullaby_common::CredentialType::Phone, &phone_normalized)
        .await
    {
        Ok(Some(cred)) => {
            // Existing verified phone credential → login to existing account
            match state.storage.users().get(cred.user_id).await {
                Ok(Some(user)) => {
                    // A suspended or deleted account gets no session from a valid code.
                    let mut user = super::otp::refuse_inactive(user)?;
                    user.last_login = Some(Utc::now());
                    user.failed_login_attempts = 0;
                    user.locked_until = None;
                    let _ = state.storage.users().update(&user).await;
                    Ok((user, false))
                }
                _ => {
                    tracing::error!("Credential references non-existent user {}", cred.user_id);
                    Err(ApiError::internal())
                }
            }
        }
        Ok(None) => {
            // Fallback: check legacy users.phone column for backward compatibility
            match state.storage.users().get_by_phone(phone).await {
                Ok(Some(user)) => {
                    let mut user = super::otp::refuse_inactive(user)?;
                    // Migrate: create credential for existing user
                    let cred = lullaby_common::Credential {
                        id: Uuid::new_v4(),
                        user_id: user.id,
                        credential_type: lullaby_common::CredentialType::Phone,
                        identifier: phone.to_string(),
                        identifier_normalized: phone_normalized.clone(),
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
                    tracing::info!(user_id = %user.id, "Migrated phone credential from legacy column");
                    Ok((user, false))
                }
                Ok(None) => {
                    // Truly new user — create account + credential
                    // M6: Rate limit account creation per IP to prevent mass registration
                    // Proxy-set headers only (cf-connecting-ip, x-real-ip): a raw
                    // X-Forwarded-For is caller-controlled and would let one client
                    // create unlimited accounts by changing the header.
                    let client_ip = super::login::extract_ip(headers);
                    {
                        let creation_key = format!("account_create_ip:{}", client_ip);
                        let (allowed, _count) = state
                            .storage
                            .audit()
                            .check_email_rate_limit(&creation_key, 3600, 5) // 5 new accounts per hour per IP
                            .await
                            .map_err(|e| {
                                tracing::error!("Account creation rate limit check failed: {}", e);
                                ApiError::internal()
                            })?;

                        if !allowed {
                            tracing::warn!(ip = %client_ip, "Account creation rate limit exceeded");
                            return Err(ApiError::from_code(
                                ErrorCode::RateLimited,
                                "Too many new accounts created. Please try again later.",
                            )
                            .with_retry_after(3600));
                        }
                    }

                    let user = User::new_with_phone(phone.to_string());
                    state.storage.users().create(&user).await.map_err(|e| {
                        tracing::error!("Failed to create user: {}", e);
                        ApiError::internal()
                    })?;
                    // Create phone credential
                    let cred = lullaby_common::Credential {
                        id: Uuid::new_v4(),
                        user_id: user.id,
                        credential_type: lullaby_common::CredentialType::Phone,
                        identifier: phone.to_string(),
                        identifier_normalized: phone_normalized.clone(),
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
                    tracing::info!(user_id = %user.id, "New user registered via phone");
                    audit_registered(state, user.id, "sms").await;
                    Ok((user, true))
                }
                Err(e) => {
                    tracing::error!("Database error: {}", e);
                    Err(ApiError::internal())
                }
            }
        }
        Err(e) => {
            tracing::error!("Credential store error: {}", e);
            Err(ApiError::internal())
        }
    }
}

/// Verify OTP and login/register user
/// POST /phone/otp/verify
#[utoipa::path(
    post,
    path = "/phone/otp/verify",
    tag = "Sign in",
    operation_id = "verify_otp",
    request_body = VerifyOtpRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<VerifyOtpResponse>),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn verify_otp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<VerifyOtpRequest>,
) -> Result<Json<SignInOutcome<VerifyOtpResponse>>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    req.phone = super::otp::phone_input(&req.phone);
    // Verify OTP via webhook
    let ctx = Ctx::new(&state, &headers, None);
    let verified = match state
        .sms_service
        .verify_otp(
            &req.request_id,
            &req.phone,
            &req.otp,
            &[OtpAction::Login, OtpAction::Register],
        )
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            tracing::warn!(error = %e, "OTP verification failed");
            if super::otp::is_wrong_code(&e) {
                protection::code_failed(&state, &ctx, Who::Identifier(&req.phone)).await;
            }
            return Err(SignInError::from(super::otp::client_safe_verify_error(&e)));
        }
    };

    if !verified {
        protection::code_failed(&state, &ctx, Who::Identifier(&req.phone)).await;
        let client_ip = super::login::extract_ip(&headers);
        let user_agent = super::login::extract_ua(&headers);
        // Record OTP failure (no user_id since we don't know who yet)
        let attempt = lullaby_common::LoginAttempt::failure(
            &req.phone,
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

    if super::test_mode::phone_in_test_mode(&state, &req.phone) {
        super::test_mode::audit_phone_use(&state, &headers, &req.phone, "verify").await;
    }
    // A code to a number unused for a long time doesn't reach its login on its own. Checked
    // before the login is resolved, which marks it used (`super::stale_phone`).
    super::stale_phone::check_sign_in(&state, &headers, &req.phone)
        .await
        .map_err(|refusal| SignInError::from(ApiError::from(refusal)))?;
    let (user, is_new) = resolve_phone_user(&state, &headers, &req.phone).await?;
    require_org_sign_in_by_phone(&state, &user, &req.phone).await?;
    let step = passwordless_second_factor(
        &state,
        &user,
        &SignInContext::from_headers(&headers, lullaby_common::amr::method::SMS),
    )
    .await?;
    if let Some(challenge) = step.challenge {
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }
    let adaptive = step.adaptive;

    // Create tokens with full claims (phone, roles)

    // Resolve RBAC claims for direct login (no org context initially)
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        &state,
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
            Some(&req.phone),
            Some(true), // phone verified via OTP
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

    // Create session
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = super::login::extract_ip(&headers);
    let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
    let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());
    let device = device_info_from_headers(ua, dn, dos);
    let geo = state.geoip.lookup(&ip);

    // Enforce per-app session limits (FIFO eviction) before creating new session
    let app_source =
        super::login::effective_app_source(req.app_source.as_deref(), req.client_id.as_deref())
            .to_string();
    super::login::enforce_session_limit_for_app(&state, user.id, &app_source).await;

    let mut session = super::login::new_session(
        &state,
        user.id,
        refresh_token_hash,
        req.client_id.as_deref(),
    )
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
        super::factor_anchor::phone_factor_ref(&state, &req.phone, user.id).await,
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

    tracing::info!(user_id = %user.id, session_id = %session.id, "User logged in via phone OTP");

    // Audit: record successful phone OTP login
    super::login::fire_login_events_with(
        &state,
        &user,
        super::login::LoginEvent::new(
            &ip,
            ua,
            lullaby_common::LoginMethod::PhoneOtp,
            req.client_id.as_deref(),
            req.app_source.as_deref(),
        )
        .flagged(adaptive),
    )
    .await;

    Ok(Json(SignInOutcome::Tokens(VerifyOtpResponse {
        user_id: user.id.to_string(),
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        is_new_user: is_new,
        session_id: session.id.to_string(),
        mfa_prompt: None,
    })))
}

// ============================================================================
// Phone + Password Login
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PhonePasswordLoginRequest {
    /// Phone number
    pub phone: String,
    /// Password
    pub password: String,
    /// Which app is making this request (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id (for BFF apps)
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional device fingerprint for trusted-device MFA bypass.
    #[serde(default)]
    pub device_fingerprint: Option<String>,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// What the caller can show: `"password_change"` says it can show the change-password step
    /// that follows the second factor when the password is in a known breach.
    #[serde(default)]
    pub supports: Vec<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum PhonePasswordLoginResponse {
    Complete(VerifyOtpResponse),
    Mfa(super::login::LoginResponse),
}

/// Login with phone + password
/// POST /login/phone
#[utoipa::path(
    post,
    path = "/login/phone",
    tag = "Sign in",
    operation_id = "login_phone_password",
    request_body = PhonePasswordLoginRequest,
    responses(
        (status = 200, description = "Success", body = PhonePasswordLoginResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn login_phone_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<PhonePasswordLoginRequest>,
) -> Result<Json<PhonePasswordLoginResponse>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    req.phone = super::otp::phone_input(&req.phone);
    super::sign_in_experience::require_captcha(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await?;
    super::sign_in_experience::require_method(
        &state,
        super::sign_in_experience::Method::Password(super::sign_in_experience::Identifier::Phone),
    )
    .await?;
    // The stuffing and device signals, read before the password is checked (as at `/login`).
    let ctx = Ctx::new(&state, &headers, req.device_fingerprint.as_deref());
    let pre = protection::precheck(&state, &ctx, Surface::Password).await;
    // Find user by phone
    let found = state
        .storage
        .users()
        .get_by_phone(&req.phone)
        .await
        .map_err(|e| {
            tracing::error!("Database error: {}", e);
            ApiError::internal()
        })?;
    // No account for this number: the same refusal as a wrong password, after the same hash.
    let Some(mut user) = found else {
        return Err(super::login::unknown_identifier_counted(
            &state,
            &ctx,
            &pre,
            &req.phone,
            &req.password,
        )
        .await);
    };
    // An erased account and a merged donor (its sign-in methods now belong to the survivor) are
    // answered as a number nobody holds, as at `POST /login`.
    if user.status.is_retired() {
        return Err(super::login::unknown_identifier_counted(
            &state,
            &ctx,
            &pre,
            &req.phone,
            &req.password,
        )
        .await);
    }

    // Check if user has a password
    if !user.has_password() {
        return Err(SignInError::from(ApiError::from_code(
            ErrorCode::NoPassword,
            "This account uses OTP login only. No password is set.",
        )));
    }
    let password_hash = &user.password_hash;

    // Progressive lockout check (the same gate as `/login`)
    super::login::lockout_gate(&state, user.id, super::login::GateRoute::Phone).await?;

    // Verify password
    let valid = lullaby_core::PasswordService::verify_async(
        req.password.clone(),
        password_hash.to_string(),
    )
    .await
    .map_err(|e| {
        tracing::error!("Password verification error: {}", e);
        ApiError::internal()
    })?;

    if !valid {
        let client_ip = super::login::extract_ip(&headers);
        let user_agent = super::login::extract_ua(&headers);
        // Record the failure in the lockout book; the gate above refuses once a level is reached.
        super::login::record_credential_failure(
            &state,
            user.id,
            "login_phone",
            &client_ip,
            &user_agent,
        )
        .await;
        protection::password_failed(&state, &ctx, Who::Account(user.id)).await;
        super::login::fire_login_failure(
            &state,
            &req.phone,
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
            return Err(super::login::throttled(wait));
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

    // Organization sign-in policy, now that the password is proven.
    require_org_sign_in(&state, &user, SignInMethod::Password).await?;

    // A starting password an administrator set: no tokens, the change token instead, as at
    // `POST /login` (see `password_change`). Not a completed sign-in, so the lockout book is
    // left alone.
    if user.must_reset_password {
        return super::password_change::challenge(&state, &user)
            .await
            .map(PhonePasswordLoginResponse::Mfa)
            .map(Json)
            .map_err(Into::into);
    }

    // The lockout book is cleared when the sign-in completes (`fire_login_events_with`), not
    // here: a password that still owes a second factor has proven nothing the factor needs.

    // An adaptive MFA signal overrides a trusted device; without a second factor it only adds
    // an alert (see `adaptive_mfa`).
    // As at `/login`: a correct password in a known breach is an adaptive reason and an alert.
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

    if user.has_2fa_enabled() {
        let trusted = match req.device_fingerprint.as_deref() {
            Some(fingerprint) if adaptive.is_none() => {
                super::devices::is_device_trusted(&state, user.id, fingerprint).await
            }
            _ => false,
        };

        if !trusted {
            let _ = state.storage.users().update(&user).await;
            tracing::info!(
                user_id = %user.id,
                adaptive_reason = adaptive.map(super::adaptive_mfa::AdaptiveReason::as_str),
                "Phone password login requires MFA"
            );
            let challenge = super::login::create_mfa_challenge(
                &state,
                &user,
                adaptive,
                lullaby_common::amr::method::PASSWORD,
            )
            .await?;
            // Only a caller that can show the step gets it, after the second factor.
            if breach.is_some_and(|b| b.enforce)
                && super::sign_in_breach::supports_password_change(&req.supports)
            {
                if let Some(mfa_token) = challenge.mfa_token.as_deref() {
                    super::sign_in_breach::arm_change_step(&state, mfa_token).await;
                }
            }
            return Ok(Json(PhonePasswordLoginResponse::Mfa(challenge)));
        }

        if let Some(ref fingerprint) = req.device_fingerprint {
            super::devices::touch_trusted_device(&state, user.id, fingerprint).await;
        }
    }

    // No second factor (or a trusted device): the MFA policy decides.
    let mfa_gate = super::mfa_policy::first_factor_policy(&state, &user).await?;
    if mfa_gate == super::mfa_policy::FirstFactorMfa::EnrollmentRequired {
        let _ = state.storage.users().update(&user).await;
        tracing::info!(user_id = %user.id, "Phone password login requires MFA enrollment");
        return super::mfa_policy::create_enrollment_challenge(
            &state,
            &user,
            lullaby_common::amr::method::PASSWORD,
        )
        .await
        .map(PhonePasswordLoginResponse::Mfa)
        .map(Json)
        .map_err(Into::into);
    }

    user.last_login = Some(Utc::now());
    let _ = state.storage.users().update(&user).await;

    // Create tokens with full claims (phone, roles)

    // Resolve RBAC claims for direct login
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        &state,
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
            Some(&req.phone),
            Some(true), // phone verified (user has password set for this phone)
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

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = super::login::extract_ip(&headers);
    let ip = ip.as_str();

    let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
    let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());
    let device = device_info_from_headers(ua, dn, dos);
    let geo = state.geoip.lookup(ip);

    // Enforce per-app session limits (FIFO eviction) before creating new session
    let app_source =
        super::login::effective_app_source(req.app_source.as_deref(), req.client_id.as_deref())
            .to_string();
    super::login::enforce_session_limit_for_app(&state, user.id, &app_source).await;

    let mut session = super::login::new_session(
        &state,
        user.id,
        refresh_token_hash,
        req.client_id.as_deref(),
    )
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

    tracing::info!(user_id = %user.id, "User logged in via phone + password");

    // Audit: record successful phone+password login
    super::login::fire_login_events_with(
        &state,
        &user,
        super::login::LoginEvent {
            ip,
            ua,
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

    Ok(Json(PhonePasswordLoginResponse::Complete(
        VerifyOtpResponse {
            user_id: user.id.to_string(),
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in: state.config.jwt.access_token_ttl_secs,
            is_new_user: false,
            session_id: session.id.to_string(),
            mfa_prompt: (mfa_gate == super::mfa_policy::FirstFactorMfa::Prompt).then_some(true),
        },
    )))
}

// ============================================================================
// Set Password (for phone-only users)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SetPasswordRequest {
    /// New password
    pub password: String,
    /// From `POST /account/reauth/otp`: the phone OTP that proves the caller owns the account.
    #[serde(default)]
    pub request_id: Option<String>,
    /// The code sent to the account's verified phone.
    #[serde(default)]
    pub otp: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SetPasswordResponse {
    pub message: String,
    /// Present only in `warn` breach mode: `["password_breached"]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

/// Body text of the `409` for an account that already has a password.
pub(crate) const PASSWORD_ALREADY_SET: &str =
    "This account already has a password. Use change password instead.";

/// Set the first password of a passwordless account (requires auth).
/// POST /phone/password
///
/// An account that already has a password is refused (`409`): replacing it needs the current
/// one and goes through `PUT /password`. Setting the first one needs a phone OTP from
/// `POST /account/reauth/otp` or a `password_change` step-up proof (`X-Lullaby-Step-Up`), so a
/// stolen bearer token alone cannot add a password login. On
/// success every other session of the account is revoked, the change is audited and the
/// account's deliverable address is told.
#[utoipa::path(
    post,
    path = "/phone/password",
    tag = "Account",
    operation_id = "set_phone_password",
    request_body = SetPasswordRequest,
    responses(
        (status = 200, description = "Success", body = SetPasswordResponse),
        (status = 403, description = "An `X-Lullaby-Step-Up` proof was sent but cannot be spent: wrong, stale, spent or for another purpose (`error: step_up_required`, `purpose: password_change`)", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 409, description = "Conflict", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn set_phone_password(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<lullaby_core::Claims>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<SetPasswordRequest>,
) -> Result<Json<SetPasswordResponse>, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;
    let user = super::ensure_user_active(user)?;

    if user.has_password() {
        return Err(ApiError::from_code(
            ErrorCode::PasswordAlreadySet,
            PASSWORD_ALREADY_SET,
        ));
    }

    // Proof first: nothing about the password policy is revealed to an unproven caller. A
    // `password_change` step-up proof (a passkey, the app or a code, minted by `POST
    // /account/step-up`) serves in place of the code, for an account with no phone or inbox
    // to send one to; a proof that is sent is the answer, whether or not a code comes with it.
    if super::step_up::sends_proof(&headers) {
        super::step_up::spend_factor_change_proof(
            &state,
            &headers,
            user.id,
            claims.as_ref().map(|Extension(c)| c),
            "password_change",
        )
        .await?;
    } else {
        let proof = super::reauth::ReauthProof {
            password: None,
            request_id: req.request_id.clone(),
            otp: req.otp.clone(),
        };
        super::reauth::require_reauth(&state, &user, &proof).await?;
    }

    let keep = claims
        .as_ref()
        .and_then(|Extension(c)| c.sid.as_deref())
        .and_then(|sid| Uuid::parse_str(sid).ok());
    let warnings = commit_first_password(&state, user, &req.password, keep).await?;

    Ok(Json(SetPasswordResponse {
        message: "Password set successfully. You can now login with phone + password.".to_string(),
        warnings,
    }))
}

/// Validate and set the first password of `user` (who has none and has already proved
/// ownership): policy, breach check, hash, `password_changed_at`, `PasswordChanged` audit, end
/// every session but `keep_session`, notify a deliverable address. Returns the response
/// warnings (`password_breached` in `warn` mode).
pub(crate) async fn commit_first_password(
    state: &AppState,
    mut user: User,
    password: &str,
    keep_session: Option<Uuid>,
) -> Result<Vec<&'static str>, ApiError> {
    // Validate password against full policy
    let policy = super::sign_in_experience::password_policy(state).await;
    if let Err(violations) = policy.validate(password) {
        return Err(ApiError::from_code(
            ErrorCode::PasswordPolicy,
            violations.join("; "),
        ));
    }

    // Known-breach check (after the policy, before hashing)
    let breach_warning = super::check_breach(state, password).await?;

    let password_hash = lullaby_core::PasswordService::hash_async(password.to_string())
        .await
        .map_err(ApiError::internal_from)?;

    let now = Utc::now();
    // A password the person chose themself: a console starting password is no longer owed a change.
    user.must_reset_password = false;
    user.updated_at = now;
    state
        .storage
        .users()
        .update_and_set_password(&user, &password_hash, None, Some(now))
        .await?;

    let audit =
        AuditLog::new(user.id, AuditAction::PasswordChanged).with_details("first password set");
    if let Err(e) = state.storage.audit().record_audit(&audit).await {
        tracing::error!(user_id = %user.id, error = %e, "PasswordChanged audit write failed");
    }

    // Every other session signed in with the old credentials only: end them. The caller keeps
    // the session its token is bound to.
    let revoked = match keep_session {
        Some(keep) => state
            .storage
            .sessions()
            .revoke_all_except(user.id, keep)
            .await
            .map(|_| ()),
        None => state.storage.sessions().delete_all_for_user(user.id).await,
    };
    if let Err(e) = revoked {
        tracing::error!(user_id = %user.id, error = %e, "could not revoke other sessions after password set");
    }

    // Notify the account's real address, if it has one and wants this alert.
    if user.security_alerts.password_changed && !user.is_phone_only() && !user.email.is_empty() {
        let es = state.email_service.clone();
        let email = user.email.clone();
        let name = user.name.clone();
        tokio::spawn(async move {
            let _ = es.send_password_changed(&email, name.as_deref()).await;
        });
    }

    tracing::info!(user_id = %user.id, "First password set");
    Ok(super::warnings(breach_warning))
}

// ============================================================================
// Helpers
// ============================================================================

/// Basic phone number validation
fn is_valid_phone(phone: &str) -> bool {
    // Must start with + and have 10-15 digits
    if !phone.starts_with('+') {
        return false;
    }

    let digits: String = phone
        .chars()
        .skip(1)
        .filter(|c| c.is_ascii_digit())
        .collect();
    (10..=15).contains(&digits.len())
}

#[cfg(test)]
pub(crate) mod hook_tests {
    //! Helpers for the tests that check which hook deliveries a handler queued, and the
    //! `Message.RateLimited` test. DB-backed tests return at once when
    //! `LULLABY_TEST_DATABASE_URL` is unset.

    use axum::http::{Method, StatusCode};
    use lullaby_common::webhook::HookEvent;
    use lullaby_storage::webhooks::{NewWebhook, WebhookDelivery};
    use uuid::Uuid;

    use crate::test_support::{app_for, request_json, test_database_url, test_state_with};
    use crate::AppState;

    /// A subscription to `events` that no worker delivers (tests do not start one).
    /// Delete it with `state.storage.webhooks().delete(id)`.
    pub(crate) async fn subscribe(state: &AppState, events: &[HookEvent]) -> Uuid {
        let id = Uuid::new_v4();
        state
            .storage
            .webhooks()
            .create_hook(&NewWebhook {
                id,
                url: "https://hooks.example.invalid/lullaby",
                secret: "whsec_dGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQtMDEyMzQ1",
                events,
                include_pii: false,
                enabled: true,
                description: Some("api-hook-emitter-test"),
                created_by: Uuid::new_v4(),
            })
            .await
            .unwrap();
        id
    }

    /// Every delivery queued for `hook` so far.
    pub(crate) async fn deliveries(state: &AppState, hook: Uuid) -> Vec<WebhookDelivery> {
        state
            .storage
            .webhooks()
            .list_deliveries(hook, None, 200)
            .await
            .unwrap()
            .deliveries
    }

    /// The deliveries of `hook` fired by the audit rows in `audit_ids`, as event names.
    pub(crate) async fn fired_by(state: &AppState, hook: Uuid, audit_ids: &[Uuid]) -> Vec<String> {
        deliveries(state, hook)
            .await
            .into_iter()
            .filter(|d| d.audit_id.is_some_and(|a| audit_ids.contains(&a)))
            .map(|d| d.event_type)
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_rate_limited_otp_send_queues_message_rate_limited() {
        // DB-backed: skipped without LULLABY_TEST_DATABASE_URL.
        if test_database_url().is_none() {
            return;
        }
        // An email provider that is "configured" so the send route reaches the limiter.
        let state = test_state_with(|c| c.email.api_key = "test-key".to_string()).await;
        let app = app_for(state.clone()).await;
        let hook = subscribe(&state, &[HookEvent::MessageRateLimited]).await;
        let before = deliveries(&state, hook).await.len();

        // Three sends per five minutes are allowed per address; the fourth is refused.
        let email = format!("ratelimited-{}@example.invalid", Uuid::new_v4());
        let mut last = StatusCode::OK;
        for _ in 0..4 {
            last = request_json(
                &app,
                Method::POST,
                "/email/otp/send",
                &serde_json::json!({ "email": email }),
            )
            .await
            .status;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

        let queued = deliveries(&state, hook).await;
        let _ = state.storage.webhooks().delete(hook).await;
        assert!(queued.len() > before, "the refusal queued no delivery");
        let first = &queued[0];
        assert_eq!(first.event_type, "Message.RateLimited");
        let audit_id = first.audit_id.expect("delivery names its audit row");
        let page = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some("Message.RateLimited".to_string()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let row = page
            .events
            .iter()
            .find(|e| e.id == audit_id)
            .expect("the audit row exists");
        assert_eq!(row.result.as_deref(), Some("error"));
        assert_eq!(
            row.metadata,
            Some(serde_json::json!({ "channel": "email" }))
        );
        let text = serde_json::to_string(row).unwrap();
        assert!(
            !text.contains("example.invalid"),
            "the address was recorded"
        );
    }
}

#[cfg(test)]
mod first_password_tests {
    //! DB-backed: returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

    use lullaby_common::User;
    use uuid::Uuid;

    use crate::test_support::{test_database_url, test_state};

    /// A phone-only account sets its first password: the hash and the change time are stored
    /// (the password columns have their own writer) and a console starting-password flag clears.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_password_is_stored_with_its_change_time() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut user = User::new_with_phone(format!(
            "+9197{:08}",
            Uuid::new_v4().as_u128() % 100_000_000
        ));
        user.must_reset_password = true;
        state.storage.users().create(&user).await.unwrap();
        assert!(user.password_changed_at.is_none());

        let warnings =
            super::commit_first_password(&state, user.clone(), "Correct-Horse-Battery-9", None)
                .await
                .unwrap();
        assert!(warnings.is_empty());

        let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(stored.has_password());
        assert!(lullaby_core::PasswordService::verify(
            "Correct-Horse-Battery-9",
            &stored.password_hash
        )
        .unwrap());
        assert!(stored.password_changed_at.is_some());
        assert!(!stored.must_reset_password);
        state.storage.users().delete(user.id).await.unwrap();
    }
}
