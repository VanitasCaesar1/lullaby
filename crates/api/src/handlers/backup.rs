use axum::{extract::State, Extension, Json};
use lullaby_core::{generate_backup_codes, hash_backup_codes_async, verify_backup_code_async};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorCode},
    AppState,
};

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct BackupCodeVerifyRequest {
    pub code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BackupCodesResponse {
    pub codes: Vec<String>,
    pub count: usize,
}

/// POST /2fa/backup/verify - Verify and consume a backup code
#[utoipa::path(
    post,
    path = "/2fa/backup/verify",
    tag = "Two-factor",
    operation_id = "backup_verify",
    request_body = BackupCodeVerifyRequest,
    responses(
        (status = 200, description = "The backup code was valid and is now spent", body = crate::openapi::BackupVerifyResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Invalid backup code", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn backup_verify(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<BackupCodeVerifyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    if user.backup_codes.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::NoBackupCodes,
            "No backup codes available",
        ));
    }

    // Find and consume the backup code
    let idx = verify_backup_code_async(&req.code, &user.backup_codes)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| ApiError::from_code(ErrorCode::InvalidCode, "Invalid backup code"))?;

    // Spend the code in one locked rewrite: of two requests presenting it at once, one wins.
    let stored_hash = user.backup_codes.remove(idx);
    let spent = state
        .storage
        .users()
        .consume_backup_code(user_id, &stored_hash)
        .await
        .map_err(|e| {
            tracing::error!("Failed to consume backup code: {}", e);
            ApiError::internal()
        })?;
    if !spent {
        return Err(ApiError::from_code(
            ErrorCode::InvalidCode,
            "Invalid backup code",
        ));
    }

    tracing::info!(
        user_id = %user_id,
        remaining = user.backup_codes.len(),
        "Backup code used"
    );

    // Audit: backup code used
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::BackupCodeUsed)
        .with_details(&format!("remaining={}", user.backup_codes.len()));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(serde_json::json!({
        "valid": true,
        "remaining": user.backup_codes.len()
    })))
}

/// Body of `POST /2fa/backup/regenerate`: the current authenticator code or an unused backup
/// code, unless the request carries an `mfa_change` step-up proof (`X-Lullaby-Step-Up`). The body
/// may be left out when a proof is sent.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct BackupRegenerateRequest {
    /// A current TOTP code or an unused backup code.
    #[serde(default)]
    pub code: Option<String>,
}

/// POST /2fa/backup/regenerate - Generate new backup codes (invalidates old ones)
///
/// Needs re-authentication, or a stolen access token could replace the account's backup codes
/// and keep a way in: an `mfa_change` step-up proof (`POST /account/step-up`, sent in
/// `X-Lullaby-Step-Up`) or a current authenticator code / unused backup code in the body. A
/// proof that is sent is the answer, even beside a code. Without either: `403 step_up_required`
/// with `purpose: mfa_change`; a wrong code is `401`.
#[utoipa::path(
    post,
    path = "/2fa/backup/regenerate",
    tag = "Two-factor",
    operation_id = "backup_regenerate",
    request_body = Option<BackupRegenerateRequest>,
    responses(
        (status = 200, description = "Success", body = BackupCodesResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Wrong code", body = crate::openapi::ErrorBody),
        (status = 403, description = "No code and no `mfa_change` step-up proof (`error: step_up_required`, `purpose: mfa_change`)", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many code attempts", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn backup_regenerate(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    claims: Option<Extension<lullaby_core::Claims>>,
    body: Option<Json<BackupRegenerateRequest>>,
) -> Result<Json<BackupCodesResponse>, ApiError> {
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    // Must have 2FA enabled to regenerate backup codes
    if !user.has_2fa_enabled() {
        return Err(ApiError::from_code(
            ErrorCode::TwoFactorNotEnabled,
            "2FA not enabled",
        ));
    }

    super::totp::require_mfa_change(
        &state,
        &headers,
        claims.as_ref().map(|Extension(c)| c),
        &mut user,
        body.and_then(|Json(b)| b.code).as_deref(),
    )
    .await?;

    // Generate new backup codes
    let backup_codes = generate_backup_codes(10);
    let hashed_codes = hash_backup_codes_async(backup_codes.clone()).await?;

    let replaced = state
        .storage
        .users()
        .replace_backup_codes(user_id, &hashed_codes)
        .await
        .map_err(ApiError::internal_from)?;
    if !replaced {
        return Err(ApiError::from_code(
            ErrorCode::TwoFactorNotEnabled,
            "2FA not enabled",
        ));
    }

    tracing::info!(user_id = %user_id, "Backup codes regenerated");

    // Audit: backup codes regenerated
    let audit =
        lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::BackupCodesRegenerated)
            .with_details("10 new codes generated, old codes invalidated");
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(BackupCodesResponse {
        codes: backup_codes,
        count: 10,
    }))
}

/// GET /2fa/backup/count - Get remaining backup codes count
#[utoipa::path(
    get,
    path = "/2fa/backup/count",
    tag = "Two-factor",
    operation_id = "backup_count",
    responses(
        (status = 200, description = "Backup codes left", body = crate::openapi::CountResponse),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn backup_count(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    Ok(Json(serde_json::json!({
        "count": user.backup_codes.len()
    })))
}
