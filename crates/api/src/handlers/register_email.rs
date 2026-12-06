//! Email-first signup — resumable, no orphan accounts.
//!
//! A `PendingRegistration` (Redis, 24h TTL) accumulates state across steps; the
//! real `User` is not created until `/complete`. The client keeps the
//! `signup_token` and can `/resume` to jump back to the current step after an
//! interruption. Abandoned signups leave only the TTL-bounded pending record.
//!
//!   POST /register/email/start    {email}                  → signup_token, sends OTP
//!   POST /register/email/verify   {signup_token, code}     → email_verified=true
//!   POST /register/email/password {signup_token, password} → stores password hash
//!   POST /register/email/complete {signup_token, name?}    → creates User + tokens
//!   POST /register/email/resume   {signup_token}           → current step (for UI restore)
//!
//! Collision: if the email already belongs to a real account, `start` and
//! `complete` return 409 so the client routes the user to sign-in instead.

use axum::{extract::State, http::HeaderMap, Json};
use chrono::{DateTime, Utc};
use lullaby_common::{CredentialType, LoginMethod, User};
use lullaby_core::{JwtService, PasswordService};
use lullaby_storage::parse_user_agent;
use serde::{Deserialize, Serialize};

use super::mfa_policy::SignInOutcome;
use super::org_sign_in::{require_org_sign_in_for_email, SignInError, SignInMethod};
use crate::error::{ApiError, ErrorCode};
use crate::protection::{self, Ctx, Who};
use crate::AppState;

// ============================================================================
// PendingRegistration — transient signup state (Redis, 24h TTL)
// ============================================================================

const PENDING_REG_PREFIX: &str = "pending_reg:";
const PENDING_REG_TTL_SECS: u64 = 86_400; // 24h

/// The signup step the client should render next. Derived from which fields of
/// the `PendingRegistration` are populated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SignupStep {
    /// Email OTP not yet verified.
    VerifyEmail,
    /// Email verified; password not yet set.
    SetPassword,
    /// Password set; ready to create the account.
    Complete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingRegistration {
    signup_token: String,
    email: String,
    email_verified: bool,
    password_hash: Option<String>,
    name: Option<String>,
    created_at: DateTime<Utc>,
}

impl PendingRegistration {
    fn step(&self) -> SignupStep {
        if !self.email_verified {
            SignupStep::VerifyEmail
        } else if self.password_hash.is_none() {
            SignupStep::SetPassword
        } else {
            SignupStep::Complete
        }
    }
}

fn pending_key(token: &str) -> String {
    format!("{PENDING_REG_PREFIX}{token}")
}

/// 256-bit random, URL-safe signup token.
fn generate_signup_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

async fn load_pending(state: &AppState, token: &str) -> Option<PendingRegistration> {
    let json = state.cache.get(&pending_key(token)).await.ok().flatten()?;
    serde_json::from_str(&json).ok()
}

/// Save the pending record, preserving whatever TTL remains (or a fresh 24h on
/// first write). We recompute against `created_at` so a slow multi-step signup
/// can't outlive the absolute 24h window.
async fn save_pending(state: &AppState, pending: &PendingRegistration) -> Result<(), ()> {
    let elapsed = (Utc::now() - pending.created_at).num_seconds().max(0) as u64;
    let ttl = PENDING_REG_TTL_SECS.saturating_sub(elapsed).max(1);
    let json = serde_json::to_string(pending).map_err(|_| ())?;
    state
        .cache
        .set(&pending_key(&pending.signup_token), &json, ttl)
        .await
        .map(|_| ())
        .map_err(|_| ())
}

async fn delete_pending(state: &AppState, token: &str) {
    let _ = state.cache.delete(&pending_key(token)).await;
}

// ============================================================================
// POST /register/email/start
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailStartRequest {
    pub email: String,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered native client id; lets first-party native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RegisterEmailStartResponse {
    pub signup_token: String,
    pub request_id: String,
    pub message: String,
}

/// Begin email-first signup: create the pending record and send a verification OTP.
///
/// # Errors
/// - `400` invalid email
/// - `409` email already registered (sign in instead)
/// - `429` rate limited
/// - `503` email not configured, or OTP storage unavailable (`otp_unavailable`)
#[utoipa::path(
    post,
    path = "/register/email/start",
    tag = "Sign up",
    operation_id = "register_email_start",
    request_body = RegisterEmailStartRequest,
    responses(
        (status = 200, description = "Success", body = RegisterEmailStartResponse),
        (status = 409, description = "Conflict", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    )
)]
pub async fn register_email_start(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RegisterEmailStartRequest>,
) -> Result<Json<RegisterEmailStartResponse>, ApiError> {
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
        super::sign_in_experience::Method::SignUp(super::sign_in_experience::Identifier::Email),
    )
    .await?;
    let email = req.email.trim().to_lowercase();
    if !is_valid_email(&email) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidEmail,
            "Enter a valid email address",
        ));
    }
    let test_code = state
        .email_otp_service
        .test_mode_code(&email, lullaby_core::EmailOtpPurpose::SignUp);
    if !state.email_otp_service.is_enabled() && test_code.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::EmailNotConfigured,
            "Email authentication is not configured",
        ));
    }
    if email_account_exists(&state, &email).await {
        return Err(ApiError::from_code(
            ErrorCode::EmailAlreadyRegistered,
            "An account with this email already exists. Please sign in instead.",
        ));
    }

    // Rate-limit per email (5 / 5 min).
    let key = format!("register_email:{}", email);
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&key, 300, 5)
        .await
        .map_err(|e| {
            tracing::error!("register-email rate-limit check failed: {}", e);
            ApiError::internal()
        })?;
    if !allowed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many requests. Please wait a few minutes.",
        )
        .with_retry_after(300));
    }

    let request_id = state
        .email_otp_service
        .send_otp_in(
            &email,
            None,
            lullaby_core::EmailOtpPurpose::SignUp,
            crate::brand_page::request_locale(&state, &headers),
        )
        .await
        .map_err(|e| {
            tracing::error!("register-email OTP send failed: {}", e);
            super::email_otp::map_send_error(&e)
        })?;
    if test_code.is_some() {
        super::test_mode::audit_use(
            &state,
            &headers,
            &email,
            lullaby_core::EmailOtpPurpose::SignUp,
            "send",
        )
        .await;
    }

    let pending = PendingRegistration {
        signup_token: generate_signup_token(),
        email: email.clone(),
        email_verified: false,
        password_hash: None,
        name: None,
        created_at: Utc::now(),
    };
    if save_pending(&state, &pending).await.is_err() {
        return Err(ApiError::internal());
    }

    Ok(Json(RegisterEmailStartResponse {
        signup_token: pending.signup_token,
        request_id: request_id.to_string(),
        message: "Verification code sent to your email.".into(),
    }))
}

// ============================================================================
// POST /register/email/verify — verify the email OTP (step 2)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailVerifyRequest {
    pub signup_token: String,
    pub code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StepResponse {
    pub signup_token: String,
    pub email: String,
    pub step: SignupStep,
    pub email_verified: bool,
    /// Present only in `warn` breach mode on the password step: `["password_breached"]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

/// Verify the emailed OTP and advance the pending registration.
///
/// # Errors
/// - `400` expired/unknown signup token
/// - `401` invalid or expired code
/// - `503` OTP storage unavailable (`otp_unavailable`); retry
#[utoipa::path(
    post,
    path = "/register/email/verify",
    tag = "Sign up",
    operation_id = "register_email_verify",
    request_body = RegisterEmailVerifyRequest,
    responses(
        (status = 200, description = "Success", body = StepResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    )
)]
pub async fn register_email_verify(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RegisterEmailVerifyRequest>,
) -> Result<Json<StepResponse>, ApiError> {
    let mut pending = load_pending(&state, &req.signup_token)
        .await
        .ok_or_else(expired_token)?;

    // Idempotent: if already verified, just report the current step.
    if !pending.email_verified {
        let ctx = Ctx::new(&state, &headers, None);
        verify_emailed_code(&state, &ctx, &pending.email, &req.code).await?;
        if state
            .email_otp_service
            .test_mode_code(&pending.email, lullaby_core::EmailOtpPurpose::SignUp)
            .is_some()
        {
            super::test_mode::audit_use(
                &state,
                &headers,
                &pending.email,
                lullaby_core::EmailOtpPurpose::SignUp,
                "verify",
            )
            .await;
        }
        pending.email_verified = true;
        if save_pending(&state, &pending).await.is_err() {
            return Err(ApiError::internal());
        }
    }

    Ok(Json(StepResponse {
        signup_token: pending.signup_token.clone(),
        email: pending.email.clone(),
        step: pending.step(),
        email_verified: pending.email_verified,
        warnings: Vec::new(),
    }))
}

/// Check `code` against the pending email OTP. A storage outage is `503
/// otp_unavailable`; every other failure is the same `401` as before.
async fn verify_emailed_code(
    state: &AppState,
    ctx: &Ctx,
    email: &str,
    code: &str,
) -> Result<(), ApiError> {
    let otp = state
        .email_otp_service
        .find_pending_by_email(email, lullaby_core::EmailOtpPurpose::SignUp)
        .await
        .map_err(super::email_otp::map_verify_error)?
        .ok_or(ApiError::from_code(
            ErrorCode::CodeExpired,
            "No pending code for this email. Request a new one.",
        ))?;
    let verified = match state
        .email_otp_service
        .verify_otp(
            &otp.request_id.to_string(),
            email,
            code,
            lullaby_core::EmailOtpPurpose::SignUp,
        )
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            if super::otp::is_wrong_code(&e) {
                protection::code_failed(state, ctx, Who::Identifier(email)).await;
            }
            return Err(super::email_otp::map_verify_error(e));
        }
    };
    if !verified {
        protection::code_failed(state, ctx, Who::Identifier(email)).await;
        return Err(ApiError::from_code(
            ErrorCode::InvalidCode,
            "Invalid verification code",
        ));
    }
    Ok(())
}

// ============================================================================
// POST /register/email/password — set the password (step 3)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailPasswordRequest {
    pub signup_token: String,
    pub password: String,
}

/// Store the password hash on the pending registration.
///
/// # Errors
/// - `400` expired token / email not yet verified / weak password
#[utoipa::path(
    post,
    path = "/register/email/password",
    tag = "Sign up",
    operation_id = "register_email_password",
    request_body = RegisterEmailPasswordRequest,
    responses(
        (status = 200, description = "Success", body = StepResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    )
)]
pub async fn register_email_password(
    State(state): State<AppState>,
    Json(req): Json<RegisterEmailPasswordRequest>,
) -> Result<Json<StepResponse>, ApiError> {
    let mut pending = load_pending(&state, &req.signup_token)
        .await
        .ok_or_else(expired_token)?;

    if !pending.email_verified {
        return Err(ApiError::from_code(
            ErrorCode::EmailVerificationRequired,
            "Verify your email before setting a password",
        ));
    }
    let policy = super::sign_in_experience::password_policy(&state).await;
    if let Err(violations) = policy.validate(&req.password) {
        return Err(ApiError::from_code(
            ErrorCode::PasswordPolicy,
            violations.join("; "),
        ));
    }
    let breach_warning = super::check_breach(&state, &req.password)
        .await
        .map_err(|e| ApiError::from_code(ErrorCode::PasswordPolicy, e.into_message()))?;

    let password_hash = PasswordService::hash_async(req.password.clone())
        .await
        .map_err(|e| {
            tracing::error!("Failed to hash password: {}", e);
            ApiError::internal()
        })?;
    pending.password_hash = Some(password_hash);
    if save_pending(&state, &pending).await.is_err() {
        return Err(ApiError::internal());
    }

    Ok(Json(StepResponse {
        signup_token: pending.signup_token.clone(),
        email: pending.email.clone(),
        step: pending.step(),
        email_verified: pending.email_verified,
        warnings: super::warnings(breach_warning),
    }))
}

// ============================================================================
// POST /register/email/complete — create the account (step 4)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailCompleteRequest {
    pub signup_token: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub app_source: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RegisterEmailCompleteResponse {
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub is_new_user: bool,
    pub session_id: String,
    /// The account has no second factor and the MFA policy asks clients to offer one
    /// (`mandatory`, `prompt_only_at_sign_in`, `prompt_at_sign_in_and_sign_up`). Sign-up is not
    /// blocked by it; the app or site decides whether to show a passkey step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_prompt: Option<bool>,
}

/// Create the real account from a fully-populated pending registration and
/// issue tokens, or, when an organization that owns the address's domain requires MFA, the
/// enrolment challenge instead. The global `mandatory` policy returns tokens with `mfa_prompt`. Consumes (deletes) the pending
/// record on success.
///
/// # Errors
/// - `400` expired token / signup not finished (email unverified or no password)
/// - `409` email became a real account meanwhile (sign in)
#[utoipa::path(
    post,
    path = "/register/email/complete",
    tag = "Sign up",
    operation_id = "register_email_complete",
    request_body = RegisterEmailCompleteRequest,
    responses(
        (status = 200, description = "Tokens (with `mfa_prompt` when the MFA policy asks for a passkey), or the enrolment challenge when the domain's organization requires MFA", body = SignInOutcome<RegisterEmailCompleteResponse>),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 409, description = "Conflict", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody)
    )
)]
pub async fn register_email_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterEmailCompleteRequest>,
) -> Result<Json<SignInOutcome<RegisterEmailCompleteResponse>>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    let pending = load_pending(&state, &req.signup_token)
        .await
        .ok_or_else(expired_token)?;
    // A new password account on a domain whose organization requires SSO is refused.
    require_org_sign_in_for_email(&state, &pending.email, SignInMethod::Password).await?;
    Ok(complete_registration(state, headers, req, pending).await?)
}

async fn complete_registration(
    state: AppState,
    headers: HeaderMap,
    req: RegisterEmailCompleteRequest,
    pending: PendingRegistration,
) -> Result<Json<SignInOutcome<RegisterEmailCompleteResponse>>, ApiError> {
    if !pending.email_verified {
        return Err(ApiError::from_code(
            ErrorCode::EmailVerificationRequired,
            "Verify your email first",
        ));
    }
    let password_hash = match pending.password_hash.clone() {
        Some(h) => h,
        None => {
            return Err(ApiError::from_code(
                ErrorCode::PasswordRequired,
                "Set a password first",
            ))
        }
    };
    let email = pending.email.clone();

    if email_account_exists(&state, &email).await {
        delete_pending(&state, &req.signup_token).await;
        return Err(ApiError::from_code(
            ErrorCode::EmailAlreadyRegistered,
            "An account with this email already exists. Please sign in.",
        ));
    }

    // Name precedence: value captured earlier in pending, else this request.
    let name = pending
        .name
        .clone()
        .or_else(|| req.name.as_ref().map(|n| n.trim().to_string()))
        .filter(|n| !n.is_empty());

    let mut user = User::new(email.clone(), password_hash);
    user.email_verified = true;
    user.name = name;
    user.last_login = Some(Utc::now());

    match state.storage.users().create(&user).await {
        Ok(()) => {}
        Err(lullaby_common::Error::UserAlreadyExists) => {
            delete_pending(&state, &req.signup_token).await;
            return Err(ApiError::from_code(
                ErrorCode::EmailAlreadyRegistered,
                "An account with this email already exists. Please sign in.",
            ));
        }
        Err(e) => {
            tracing::error!("Failed to create user: {}", e);
            return Err(ApiError::internal());
        }
    }

    // Consume the pending registration — signup is done.
    delete_pending(&state, &req.signup_token).await;

    let audit = lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::AccountCreated)
        .with_details("Registered via email-first signup");
    let _ = state.storage.audit().record_audit(&audit).await;
    super::phone::audit_registered(&state, user.id, "email").await;

    // The email is verified: join the organization that owns its domain, if any, before the
    // tokens are issued so they list the membership.
    super::jit::apply_jit_membership(&state, &user).await;

    // An organization that owns the address's domain and requires MFA decides before any token
    // exists: the new account has no factor, so it is given the enrolment challenge. The global
    // `mandatory` policy does not block sign-up; it only sets `mfa_prompt` (founder, 28 Nov 2026).
    let mfa_gate = super::mfa_policy::sign_up_policy(&state, &user).await?;
    if mfa_gate == super::mfa_policy::FirstFactorMfa::EnrollmentRequired {
        let challenge = super::mfa_policy::create_enrollment_challenge(
            &state,
            &user,
            lullaby_common::amr::method::PASSWORD,
        )
        .await?;
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = super::login::extract_ip(&headers);

    // Issue Lullaby tokens (mirrors the email-OTP verify path).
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
            user.phone.as_deref(),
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

    let device = parse_user_agent(ua);
    let geo = state.geoip.lookup(&ip);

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
    .with_metadata(Some(ua.to_string()), Some(ip.clone()))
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

    super::login::fire_login_events(
        &state,
        &user,
        &ip,
        ua,
        LoginMethod::EmailOtp,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
    )
    .await;

    tracing::info!(user_id = %user.id, "New user registered via email-first signup");

    Ok(Json(SignInOutcome::Tokens(RegisterEmailCompleteResponse {
        user_id: user.id.to_string(),
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        is_new_user: true,
        session_id: session.id.to_string(),
        mfa_prompt: (mfa_gate == super::mfa_policy::FirstFactorMfa::Prompt).then_some(true),
    })))
}

// ============================================================================
// POST /register/email/resume — restore UI to the current step
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailResumeRequest {
    pub signup_token: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ResumeResponse {
    /// "in_progress" or "expired".
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signup_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<SignupStep>,
}

/// Return the current signup step for a `signup_token` so the client can jump
/// back to the right screen. Expired/unknown tokens report `status: "expired"`
/// (200) so the client cleanly restarts rather than erroring.
#[utoipa::path(
    post,
    path = "/register/email/resume",
    tag = "Sign up",
    operation_id = "register_email_resume",
    request_body = RegisterEmailResumeRequest,
    responses(
        (status = 200, description = "Success", body = ResumeResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn register_email_resume(
    State(state): State<AppState>,
    Json(req): Json<RegisterEmailResumeRequest>,
) -> Json<ResumeResponse> {
    match load_pending(&state, &req.signup_token).await {
        Some(pending) => Json(ResumeResponse {
            status: "in_progress",
            signup_token: Some(pending.signup_token.clone()),
            email: Some(pending.email.clone()),
            step: Some(pending.step()),
        }),
        None => Json(ResumeResponse {
            status: "expired",
            signup_token: None,
            email: None,
            step: None,
        }),
    }
}

// ============================================================================
// Helpers
// ============================================================================

async fn email_account_exists(state: &AppState, email: &str) -> bool {
    // Only a verified credential counts: an unordered lookup could return another account's
    // unproven row and hide the owner's verified one (`proven_identifier`).
    if let Ok(Some(_)) = state
        .storage
        .credentials()
        .find_verified(CredentialType::Email, email)
        .await
    {
        return true;
    }
    state
        .storage
        .users()
        .get_by_email(email)
        .await
        .ok()
        .flatten()
        .is_some()
}

fn is_valid_email(email: &str) -> bool {
    let parts: Vec<&str> = email.split('@').collect();
    parts.len() == 2
        && !parts[0].is_empty()
        && parts[1].contains('.')
        && !parts[1].starts_with('.')
        && !parts[1].ends_with('.')
}

fn expired_token() -> ApiError {
    ApiError::from_code(
        ErrorCode::SignupSessionExpired,
        "Your signup session expired. Please start again.",
    )
}

#[cfg(test)]
mod tests {
    use super::verify_emailed_code;
    use crate::test_support::{app_for, request_json, test_state_with_cache};
    use crate::AppState;
    use axum::http::{Method, StatusCode};
    use lullaby_common::CacheConfig;
    use lullaby_storage::CacheStore;

    /// Disconnected OTP cache (an outage) with the email provider configured.
    async fn outage_state() -> AppState {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        test_state_with_cache(cache, |c| c.email.api_key = "test-key".to_string()).await
    }

    /// The verify route needs a pending signup in the same cache that is down,
    /// so the route cannot reach this step in-process; this drives the
    /// step `register_email_verify` delegates to.
    #[tokio::test(flavor = "multi_thread")]
    async fn verify_step_is_503_otp_unavailable_when_storage_is_down() {
        let state = outage_state().await;
        let err = verify_emailed_code(
            &state,
            &crate::protection::Ctx::new(&state, &axum::http::HeaderMap::new(), None),
            "outage@example.invalid",
            "123456",
        )
        .await
        .expect_err("storage outage must fail");
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.code(), "otp_unavailable");
    }

    /// Skipped (returns early) unless `LULLABY_TEST_DATABASE_URL` is set: the
    /// start route checks the account and rate limit in Postgres first.
    #[tokio::test(flavor = "multi_thread")]
    async fn start_route_is_503_otp_unavailable_when_storage_is_down() {
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        // The sign-up gate reads the global sign-in experience row, which other tests rewrite.
        let _row = crate::handlers::sign_in_experience::tests::ROW_LOCK
            .lock()
            .await;
        let app = app_for(outage_state().await).await;
        let resp = request_json(
            &app,
            Method::POST,
            "/register/email/start",
            &serde_json::json!({
                "email": format!("signup-outage-{}@example.invalid", uuid::Uuid::new_v4())
            }),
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
}
