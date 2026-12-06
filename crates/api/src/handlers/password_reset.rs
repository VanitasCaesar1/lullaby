//! OTP-based password reset flow
//!
//! For users who registered via phone OTP and set a password later.
//! Uses phone OTP verification instead of email token.
//!
//! Flow:
//! 1. POST /reset-password/initiate — sends OTP to phone
//! 2. POST /reset-password/complete — verifies OTP + sets new password

use axum::{extract::State, Json};
use chrono::Utc;
use lullaby_common::{AuditAction, AuditLog, OtpAction};
use lullaby_core::PasswordService;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorCode};
use crate::protection::{self, Ctx, Who};
use crate::AppState;

// ============================================================================
// Initiate (send OTP)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct InitiateResetRequest {
    /// Phone number in E.164 format
    pub phone: String,
    /// Turnstile token: the code costs an SMS, so every caller that can show the widget must send
    /// one while Turnstile is on (`403 captcha_required` otherwise).
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// OAuth `client_id`: a registered native first-party client is never asked for a token.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InitiateResetResponse {
    /// Request ID for OTP verification
    pub request_id: String,
    pub message: String,
}

/// Initiate password reset via phone OTP.
///
/// POST /reset-password/initiate
///
/// Sends an OTP to the user's phone. Always returns success to prevent
/// enumeration (even if phone not found).
pub async fn initiate_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<InitiateResetRequest>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // At the SMS ceiling (a platform-wide hourly budget, `sms.hourly_ceiling`) a reset code is not
    // sent: 429 with `Retry-After`, before any lookup. It depends on no account.
    if let Some(refusal) = protection::sms_ceiling(&state).await {
        return refusal.into_response();
    }
    initiate_password_reset_checked(state, headers, req)
        .await
        .into_response()
}

async fn initiate_password_reset_checked(
    state: AppState,
    headers: axum::http::HeaderMap,
    mut req: InitiateResetRequest,
) -> Result<Json<InitiateResetResponse>, ApiError> {
    // First, before any lookup, so a bot learns nothing and costs nothing.
    super::sign_in_experience::require_captcha_always(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await?;
    req.phone = super::otp::phone_input(&req.phone);
    let phone = req.phone.trim();
    if !phone.starts_with('+') || !super::otp::is_valid_phone(phone) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidPhoneNumber,
            "Invalid phone number format",
        ));
    }

    // Many wrong codes for this number make the next send wait (S4); a send is never refused.
    protection::check_sms_destination(&state, phone)?;
    protection::precheck_send(&state, Who::Identifier(phone)).await;

    // Same per-number SMS budget as /otp/send, so this route cannot be used to text a number
    // without limit. Counted for every request, so hitting it says nothing about the account.
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(
            &super::otp::sms_budget_key(phone),
            super::otp::SMS_BUDGET_WINDOW_SECS,
            super::otp::SMS_BUDGET_PER_WINDOW,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Reset OTP rate limit check failed");
            ApiError::internal()
        })?;
    if !allowed {
        super::phone::audit_message_rate_limited(&state, "sms").await;
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many OTP requests. Please wait a few minutes.",
        )
        .with_retry_after(super::otp::SMS_BUDGET_WINDOW_SECS));
    }

    // Check if SMS is enabled
    if !state.sms_service.is_enabled() {
        return Err(ApiError::from_code(
            ErrorCode::PhoneNotConfigured,
            "Phone authentication is not configured",
        ));
    }

    // Look up user (but don't reveal if not found)
    let user_exists = matches!(
        state.storage.users().get_by_phone(phone).await,
        Ok(Some(u)) if u.has_password()
    );

    if !user_exists {
        // Still send OTP to prevent enumeration — it just won't complete the reset
        // (the complete step will fail gracefully)
        tracing::debug!(
            phone = %super::otp::phone_tail(phone),
            "Password reset requested for unknown/passwordless phone"
        );
    }

    // Send OTP (the destination policy and the SMS budgets first)
    protection::admit_sms(&state, phone).await?;
    let pending = state
        .sms_service
        .send_otp(
            phone,
            OtpAction::PasswordReset,
            state.config.security.otp_ttl_secs,
        )
        .await
        .map_err(|e| {
            tracing::error!("Failed to send OTP for password reset: {}", e);
            ApiError::internal()
        })?;

    Ok(Json(InitiateResetResponse {
        request_id: pending.request_id.to_string(),
        message: "Verification code sent to your phone".to_string(),
    }))
}

// ============================================================================
// Complete (verify OTP + set new password)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct CompleteResetRequest {
    /// Request ID from initiate step
    pub request_id: String,
    /// Phone number
    pub phone: String,
    /// OTP code
    pub otp: String,
    /// New password
    pub new_password: String,
}

#[derive(Debug, Serialize)]
pub struct CompleteResetResponse {
    pub message: String,
    /// Present only in `warn` breach mode: `["password_breached"]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

/// Complete password reset: verify OTP and set new password.
///
/// POST /reset-password/complete
pub async fn complete_password_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(mut req): Json<CompleteResetRequest>,
) -> Result<Json<CompleteResetResponse>, ApiError> {
    req.phone = super::otp::phone_input(&req.phone);
    // Validate password length
    if req.new_password.len() < state.config.security.password_min_length {
        return Err(ApiError::from_code(
            ErrorCode::PasswordPolicy,
            format!(
                "Password must be at least {} characters",
                state.config.security.password_min_length
            ),
        ));
    }

    // H4: Enforce password policy on new password
    let policy = super::sign_in_experience::password_policy(&state).await;
    if let Err(violations) = policy.validate(&req.new_password) {
        return Err(ApiError::from_code(
            ErrorCode::PasswordPolicy,
            violations.join("; "),
        ));
    }

    // Known-breach check (after the policy, before the OTP is spent and before hashing)
    let breach_warning = super::check_breach(&state, &req.new_password)
        .await
        .map_err(|e| ApiError::from_code(ErrorCode::PasswordPolicy, e.into_message()))?;

    // Verify OTP
    let ctx = Ctx::new(&state, &headers, None);
    let verified = match state
        .sms_service
        .verify_otp(
            &req.request_id,
            &req.phone,
            &req.otp,
            &[OtpAction::PasswordReset],
        )
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            tracing::warn!(error = %e, "OTP verification failed during password reset");
            if super::otp::is_wrong_code(&e) {
                protection::code_failed(&state, &ctx, Who::Identifier(&req.phone)).await;
            }
            return Err(super::otp::client_safe_verify_error(&e));
        }
    };

    if !verified {
        protection::code_failed(&state, &ctx, Who::Identifier(&req.phone)).await;
        return Err(ApiError::from_code(
            ErrorCode::InvalidCode,
            "Invalid verification code",
        ));
    }

    // Find user by phone
    let mut user = state
        .storage
        .users()
        .get_by_phone(&req.phone)
        .await
        .map_err(|e| {
            tracing::error!("Database error: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::NoAccount, "Account not found"))?;

    // A code to a number unused for a long time doesn't set the login's password: whoever holds
    // the number now may not be its owner (`super::stale_phone`).
    if super::stale_phone::refusal(&state, &headers, &user, &req.phone)
        .await
        .is_some()
    {
        return Err(ApiError::from_code(
            ErrorCode::PhoneSignInStale,
            "This phone number hasn't been used to sign in for a long time. Reset your password \
             by email, or contact support.",
        ));
    }

    // H3: Use async password hashing to avoid blocking the tokio runtime
    let password_hash = PasswordService::hash_async(req.new_password.clone())
        .await
        .map_err(|e| {
            tracing::error!("Failed to hash password: {}", e);
            ApiError::internal()
        })?;

    // Update user
    // A password the person chose themself: a console starting password is no longer owed a change.
    user.must_reset_password = false;
    user.updated_at = Utc::now();
    user.failed_login_attempts = 0;
    user.locked_until = None;

    state
        .storage
        .users()
        .update_and_set_password(&user, &password_hash, None, None)
        .await
        .map_err(|e| {
            tracing::error!("Failed to update user: {}", e);
            ApiError::internal()
        })?;

    // Reset lockout
    super::login::reset_lockout(&state, user.id).await;

    // Revoke all sessions (security: force re-login everywhere)
    let _ = state.storage.sessions().delete_all_for_user(user.id).await;

    // Audit log
    let audit = AuditLog::new(user.id, AuditAction::PasswordChanged)
        .with_details("Password reset completed via phone OTP");
    let _ = state.storage.audit().record_audit(&audit).await;
    // The forgot-password record: fires the PostResetPassword hook.
    let completed = AuditLog::new(user.id, AuditAction::PasswordResetCompleted)
        .with_details("Forgot-password reset by phone code");
    let _ = state.storage.audit().record_audit(&completed).await;

    tracing::info!(user_id = %user.id, "Password reset via phone OTP completed");

    Ok(Json(CompleteResetResponse {
        message: "Password has been reset successfully. Please sign in with your new password."
            .to_string(),
        warnings: super::warnings(breach_warning),
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::json;

    use crate::test_support::{app_for, request_json_with, test_database_url, test_state};

    fn random_phone() -> String {
        let n = uuid::Uuid::new_v4().as_u128() % 1_000_000_000;
        format!("+919{n:09}")
    }

    #[tokio::test]
    async fn initiate_is_in_the_strict_per_ip_tier() {
        let app = app_for(test_state().await).await;
        // A fresh number, so a per-number count left by another test cannot answer first.
        let body = json!({"phone": random_phone()});
        let ip = [("cf-connecting-ip", "198.51.100.7")];
        for i in 0..5 {
            let res =
                request_json_with(&app, Method::POST, "/reset-password/initiate", &body, &ip).await;
            assert_ne!(res.status, StatusCode::TOO_MANY_REQUESTS, "request {i}");
        }
        let res =
            request_json_with(&app, Method::POST, "/reset-password/initiate", &body, &ip).await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    }

    /// Needs `LULLABY_TEST_DATABASE_URL` (the per-number counter is in Postgres); skipped without it.
    /// The budget is the one `/otp/send` uses (`otp::sms_budget_key`), 10 per 5 minutes.
    #[tokio::test]
    async fn initiate_has_a_per_number_sms_budget() {
        if test_database_url().is_none() {
            return;
        }
        let app = app_for(test_state().await).await;
        let body = json!({"phone": random_phone()});
        // A different address each time, so only the per-number budget can stop it. The test
        // config has no SMS provider, so a request that passes the budget is a 503.
        for i in 1..=super::super::otp::SMS_BUDGET_PER_WINDOW {
            let ip = format!("198.51.100.{i}");
            let res = request_json_with(
                &app,
                Method::POST,
                "/reset-password/initiate",
                &body,
                &[("cf-connecting-ip", &ip)],
            )
            .await;
            assert_eq!(
                res.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{}",
                res.text()
            );
        }
        let res = request_json_with(
            &app,
            Method::POST,
            "/reset-password/initiate",
            &body,
            &[("cf-connecting-ip", "198.51.100.200")],
        )
        .await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    }

    /// Needs `LULLABY_TEST_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn email_reset_limit_holds_however_the_address_is_cased() {
        if test_database_url().is_none() {
            return;
        }
        let app = app_for(test_state().await).await;
        let local = uuid::Uuid::new_v4().simple().to_string();
        let variants = [
            format!("{local}@example.invalid"),
            format!("{}@Example.invalid", local.to_uppercase()),
            format!(" {local}@EXAMPLE.INVALID "),
            format!("{local}@example.INVALID"),
            format!("{}@example.invalid", local.to_uppercase()),
        ];
        for (i, email) in variants.iter().enumerate() {
            let ip = format!("203.0.113.{}", i + 1);
            let res = request_json_with(
                &app,
                Method::POST,
                "/password/reset/request",
                &json!({"email": email}),
                &[("cf-connecting-ip", &ip)],
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{email}: {}", res.text());
        }
        let res = request_json_with(
            &app,
            Method::POST,
            "/password/reset/request",
            &json!({"email": format!("{local}@example.invalid")}),
            &[("cf-connecting-ip", "203.0.113.9")],
        )
        .await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    }
}
