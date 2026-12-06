//! Password reset handlers

use axum::{
    extract::{Path, State},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use lullaby_common::{AuditAction, AuditLog, PasswordResetToken};
use lullaby_core::PasswordService;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RequestResetRequest {
    pub email: String,
    /// Turnstile token: the link costs an email, so every caller that can show the widget must
    /// send one while Turnstile is on (`403 captcha_required` otherwise).
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// OAuth `client_id`: a registered native first-party client is never asked for a token.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RequestResetResponse {
    pub message: String,
    pub expires_in_minutes: u32,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CompleteResetRequest {
    pub new_password: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CompleteResetResponse {
    pub message: String,
    pub email: String,
    /// Present only in `warn` breach mode: `["password_breached"]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

/// Error of [`complete_reset`]: the one error shape, carried as an [`ApiError`].
#[derive(Debug)]
pub struct CompleteResetError(pub ApiError);

impl From<ApiError> for CompleteResetError {
    fn from(error: ApiError) -> Self {
        Self(error)
    }
}

impl IntoResponse for CompleteResetError {
    fn into_response(self) -> Response {
        self.0.into_response()
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ValidateTokenResponse {
    pub valid: bool,
    pub email: String,
    pub expires_at: String,
}

/// POST /password/reset/request - Request password reset (public)
#[utoipa::path(
    post,
    path = "/password/reset/request",
    tag = "Passwords",
    operation_id = "request_reset",
    request_body = RequestResetRequest,
    responses(
        (status = 200, description = "Always the same answer, whether or not the account exists", body = RequestResetResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    )
)]
pub async fn request_reset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RequestResetRequest>,
) -> Result<Json<RequestResetResponse>, ApiError> {
    // First, before any lookup or budget, so a bot learns nothing and costs nothing.
    super::sign_in_experience::require_captcha_always(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await?;

    // One limit per address however it is cased or padded.
    let email = req.email.trim().to_lowercase();
    let (allowed, _count) = state
        .storage
        .audit()
        .check_email_rate_limit(&format!("reset:{email}"), 3600, 5)
        .await
        .map_err(|_| ApiError::internal())?;

    if !allowed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many requests. Try again later.",
        )
        .with_retry_after(3600));
    }

    // Always the same answer, and the same time: the token, audit and email work for a real
    // account runs after the response, so the delay cannot tell whether the account exists.
    tokio::spawn(send_reset_if_active(state, email));

    Ok(Json(RequestResetResponse {
        message: "If an account exists with this email, a reset link has been sent".to_string(),
        expires_in_minutes: 60,
    }))
}

/// The account half of `request_reset`, off the request path. Failures are logged; the caller
/// already has its uniform answer.
async fn send_reset_if_active(state: AppState, email: String) {
    let Ok(Some(user)) = state.storage.users().get_by_email(&email).await else {
        return;
    };
    if user.status != lullaby_common::UserStatus::Active {
        return;
    }
    if let Err(e) = state
        .storage
        .verification()
        .invalidate_user_resets(user.id)
        .await
    {
        tracing::error!(user_id = %user.id, error = %e, "Password reset: invalidating old tokens failed");
        return;
    }

    let token = PasswordResetToken::new(user.id, &user.email);
    if let Err(e) = state
        .storage
        .verification()
        .create_password_reset(&token)
        .await
    {
        tracing::error!(user_id = %user.id, error = %e, "Password reset: storing the token failed");
        return;
    }

    let audit = AuditLog::new(user.id, AuditAction::PasswordResetRequested)
        .with_details("Password reset requested by email");
    if let Err(e) = state.storage.audit().record_audit(&audit).await {
        tracing::error!(user_id = %user.id, error = %e, "Password reset: audit write failed");
    }

    crate::protection::count_email_send(&state).await;
    match state
        .email_service
        .send_password_reset(&user.email, user.name.as_deref(), &token.token)
        .await
    {
        Ok(_) => tracing::info!(user_id = %user.id, "Password reset email sent"),
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "Password reset email failed")
        }
    }
}

/// POST /password/reset/:token - Complete password reset (public)
#[utoipa::path(
    post,
    path = "/password/reset/{token}",
    tag = "Passwords",
    operation_id = "complete_reset",
    request_body = CompleteResetRequest,
    params(("token" = String, Path)),
    responses(
        (status = 200, description = "Success", body = CompleteResetResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn complete_reset(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(req): Json<CompleteResetRequest>,
) -> Result<Json<CompleteResetResponse>, CompleteResetError> {
    if req.new_password.len() < 8 {
        return Err(
            ApiError::from_code(ErrorCode::PasswordPolicy, "The password is too short").into(),
        );
    }

    // H4: Enforce password policy on new password
    if super::sign_in_experience::password_policy(&state)
        .await
        .validate(&req.new_password)
        .is_err()
    {
        return Err(ApiError::from_code(
            ErrorCode::PasswordPolicy,
            "The password breaks the password policy",
        )
        .into());
    }

    // Known-breach check (after the policy, before the token is consumed and before hashing)
    let breach_warning = super::check_breach(&state, &req.new_password)
        .await
        .map_err(|e| ApiError::from_code(ErrorCode::PasswordPolicy, e.into_message()))?;

    let reset = state
        .storage
        .verification()
        .use_password_reset(&token)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::InvalidResetToken,
                "This password-reset link is invalid or has already been used",
            )
        })?;
    // `use_password_reset` claims the token atomically and only returns a token
    // that was unused and unexpired, so no further validity check here (the
    // returned row is already marked `used`).

    let mut user = state
        .storage
        .users()
        .get(reset.user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    // H3: Use async password hashing to avoid blocking the tokio runtime
    let password_hash = PasswordService::hash_async(req.new_password.clone())
        .await
        .map_err(|_| ApiError::internal())?;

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
        .map_err(|_| ApiError::internal())?;

    // The secret changed: the lockout book starts over
    super::login::reset_lockout(&state, user.id).await;
    let _ = state.storage.sessions().delete_all_for_user(user.id).await;

    let audit = AuditLog::new(user.id, AuditAction::PasswordChanged)
        .with_details("Password reset completed via email link");
    let _ = state.storage.audit().record_audit(&audit).await;
    // The forgot-password record: fires the PostResetPassword hook.
    let completed = AuditLog::new(user.id, AuditAction::PasswordResetCompleted)
        .with_details("Forgot-password reset by email link");
    let _ = state.storage.audit().record_audit(&completed).await;

    // Notify user that password was changed
    let _ = state
        .email_service
        .send_password_changed(&reset.email, user.name.as_deref())
        .await;

    tracing::info!(user_id = %user.id, "Password reset completed");

    Ok(Json(CompleteResetResponse {
        message: "Password has been reset successfully".to_string(),
        email: reset.email,
        warnings: super::warnings(breach_warning),
    }))
}

/// GET /password/reset/:token/validate - Check if reset token is valid (public)
#[utoipa::path(
    get,
    path = "/password/reset/{token}/validate",
    tag = "Passwords",
    operation_id = "validate_reset_token",
    params(("token" = String, Path)),
    responses(
        (status = 200, description = "Success", body = ValidateTokenResponse),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 410, description = "Gone", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn validate_reset_token(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> Result<Json<ValidateTokenResponse>, ApiError> {
    let reset = state
        .storage
        .verification()
        .get_password_reset(&token)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::InvalidResetToken,
                "This password-reset link is invalid",
            )
        })?;

    // This is a read, not a claim: the token is only consumed by
    // `complete_reset`, so validity must be checked here.
    if !reset.is_valid() {
        return Err(ApiError::from_code(
            ErrorCode::ResetLinkExpired,
            "This password-reset link has expired",
        ));
    }

    Ok(Json(ValidateTokenResponse {
        valid: true,
        email: mask_email(&reset.email),
        expires_at: reset.expires_at.to_rfc3339(),
    }))
}

fn mask_email(email: &str) -> String {
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 {
        return "***@***.***".to_string();
    }

    let local = parts[0];
    let domain = parts[1];

    let masked_local = if local.len() > 2 {
        format!("{}***", &local[..1])
    } else {
        "***".to_string()
    };

    let domain_parts: Vec<&str> = domain.split('.').collect();
    let masked_domain = if domain_parts.len() >= 2 {
        let name = domain_parts[0];
        let tld = domain_parts[domain_parts.len() - 1];
        let masked_name = if name.len() > 2 {
            format!("{}***", &name[..1])
        } else {
            "***".to_string()
        };
        format!("{}.{}", masked_name, tld)
    } else {
        "***.***".to_string()
    };

    format!("{}@{}", masked_local, masked_domain)
}

// ── GET /password/policy ────────────────────────────────────────────

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasswordPolicyResponse {
    pub min_length: usize,
    pub max_length: usize,
    pub require_uppercase: bool,
    pub require_lowercase: bool,
    pub require_digit: bool,
    pub require_special: bool,
}

/// GET /password/policy — Public password policy for client-side validation UI.
///
/// Served from the `sign_in_experience` row. If the row cannot be read, falls back to the
/// config policy (the one the handlers enforce), since this endpoint only describes rules.
#[utoipa::path(
    get,
    path = "/password/policy",
    tag = "Passwords",
    operation_id = "get_password_policy",
    responses(
        (status = 200, description = "Success", body = PasswordPolicyResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn get_password_policy(State(state): State<AppState>) -> Json<PasswordPolicyResponse> {
    let from_row = match state.storage.sign_in_experience().get().await {
        Ok(exp) => Some(exp.password_policy),
        Err(e) => {
            tracing::warn!(error = %e, "sign_in_experience unavailable; serving config password policy");
            None
        }
    };
    let p = from_row.as_ref().unwrap_or(state.password_policy.as_ref());
    Json(PasswordPolicyResponse {
        min_length: p.min_length,
        max_length: p.max_length,
        require_uppercase: p.require_uppercase,
        require_lowercase: p.require_lowercase,
        require_digit: p.require_digit,
        require_special: p.require_special,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs `LULLABY_TEST_DATABASE_URL`; skipped without it.
    #[tokio::test]
    async fn email_reset_records_the_forgot_password_event() {
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        let state = crate::test_support::test_state().await;
        let user = lullaby_common::User::new(
            format!("reset-hook-{}@example.invalid", uuid::Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();
        let token = PasswordResetToken::new(user.id, &user.email);
        state
            .storage
            .verification()
            .create_password_reset(&token)
            .await
            .unwrap();

        let result = complete_reset(
            State(state.clone()),
            Path(token.token.clone()),
            Json(CompleteResetRequest {
                new_password: "Correct-Horse-Battery-9".to_string(),
            }),
        )
        .await;
        assert!(result.is_ok());

        let actions: Vec<AuditAction> = state
            .storage
            .audit()
            .get_user_audit_logs(user.id, 20)
            .await
            .unwrap()
            .into_iter()
            .map(|log| log.action)
            .collect();
        assert!(
            actions.contains(&AuditAction::PasswordResetCompleted),
            "{actions:?}"
        );
        assert!(
            actions.contains(&AuditAction::PasswordChanged),
            "{actions:?}"
        );

        state.storage.users().delete(user.id).await.unwrap();
    }

    /// Needs `LULLABY_TEST_DATABASE_URL`; skipped without it. The reset link stores the new hash
    /// (the password column has its own writer) and clears a stale lock and the reset flag.
    #[tokio::test]
    async fn email_reset_stores_the_new_hash_and_clears_the_lock() {
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        let state = crate::test_support::test_state().await;
        let mut user = lullaby_common::User::new(
            format!("reset-store-{}@example.invalid", uuid::Uuid::new_v4()),
            "hash-before".to_string(),
        );
        user.must_reset_password = true;
        user.failed_login_attempts = 4;
        user.locked_until = Some(chrono::Utc::now() + chrono::Duration::hours(1));
        state.storage.users().create(&user).await.unwrap();
        let token = PasswordResetToken::new(user.id, &user.email);
        state
            .storage
            .verification()
            .create_password_reset(&token)
            .await
            .unwrap();

        let result = complete_reset(
            State(state.clone()),
            Path(token.token.clone()),
            Json(CompleteResetRequest {
                new_password: "Correct-Horse-Battery-9".to_string(),
            }),
        )
        .await;
        assert!(result.is_ok());

        let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
        assert_ne!(stored.password_hash, "hash-before");
        assert!(lullaby_core::PasswordService::verify(
            "Correct-Horse-Battery-9",
            &stored.password_hash
        )
        .unwrap());
        assert!(!stored.must_reset_password);
        assert_eq!(stored.failed_login_attempts, 0);
        assert!(stored.locked_until.is_none());

        state.storage.users().delete(user.id).await.unwrap();
    }
}
