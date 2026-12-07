use axum::{extract::State, Extension, Json};
use lullaby_core::{generate_backup_codes, hash_backup_codes_async, TotpService};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorCode},
    AppState,
};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TotpSetupResponse {
    pub secret: String,
    pub qr_uri: String,
    /// Alias of `qr_uri` for clients that expect `qr_code`.
    pub qr_code: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct TotpVerifyRequest {
    pub code: String,
}

/// Body of `DELETE /2fa/totp`: the current authenticator code or an unused backup code, unless
/// the request carries an `mfa_change` step-up proof (`X-Lullaby-Step-Up`), then no body at all.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct TotpDisableRequest {
    /// A current TOTP code or an unused backup code.
    #[serde(default)]
    pub code: Option<String>,
}

/// Optional body of `POST /2fa/totp/setup`. Needed only when TOTP is already enabled.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct TotpSetupRequest {
    /// A current TOTP code or an unused backup code.
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TotpEnableResponse {
    pub enabled: bool,
    pub backup_codes: Vec<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TotpStatusResponse {
    pub enabled: bool,
    pub has_backup_codes: bool,
    pub backup_codes_remaining: usize,
}

/// Fixed refusal for setup on an account that already has TOTP enabled.
const SETUP_REQUIRES_CODE: &str =
    "Two-factor authentication is already enabled. Provide a current code to set it up again.";

/// Check `code` against `secret` and accept it once. totp-rs does the comparison; this stores
/// the time step it matched and accepts only a later step than any accepted before, so a code
/// seen once (over a shoulder, in a phishing proxy, in a log) cannot be used again (RFC 6238
/// section 5.2). Every place that takes an authenticator code goes through here.
pub(crate) async fn accept_totp_code(
    state: &AppState,
    user: &lullaby_common::User,
    secret: &str,
    code: &str,
) -> lullaby_common::Result<bool> {
    let Some(step) = TotpService::matching_step(
        secret,
        code,
        &user.email,
        &crate::branding_runtime::product_name(state),
    )?
    else {
        return Ok(false);
    };
    let step = i64::try_from(step)
        .map_err(|_| lullaby_common::Error::Internal("TOTP step out of range".to_string()))?;
    let fresh = state.storage.users().claim_totp_step(user.id, step).await?;
    if !fresh {
        tracing::warn!(user_id = %user.id, "authenticator code refused: already used");
    } else {
        // A code only the owner's app can make: a recovery hold on their factors ends.
        super::recovery_hold::on_totp_used(state, user.id).await;
    }
    Ok(fresh)
}

/// Check `code` as a current TOTP code or an unused backup code of `user`. A TOTP code works
/// once ([`accept_totp_code`]); a backup code is spent in the store ([`UserStore::consume_backup_code`],
/// one locked rewrite) and dropped from `user.backup_codes`, so it works once too, even when two
/// requests present it at the same moment.
///
/// [`UserStore::consume_backup_code`]: lullaby_storage::UserStore::consume_backup_code
pub(crate) async fn consume_second_factor(
    state: &AppState,
    user: &mut lullaby_common::User,
    code: &str,
) -> lullaby_common::Result<bool> {
    if code.is_empty() {
        return Ok(false);
    }
    if let Some(secret) = user.totp_secret.clone() {
        if accept_totp_code(state, user, &secret, code).await? {
            return Ok(true);
        }
    }
    if let Some(idx) = lullaby_core::verify_backup_code_async(code, &user.backup_codes).await? {
        let stored_hash = user.backup_codes.remove(idx);
        return state
            .storage
            .users()
            .consume_backup_code(user.id, &stored_hash)
            .await;
    }
    Ok(false)
}

/// Re-authentication for changing an authentication factor (`mfa_change`, "sudo mode"): the
/// caller needs more than a bearer token, or a stolen access token could replace the backup
/// codes or switch the app off and keep the account.
///
/// - A step-up proof in `X-Lullaby-Step-Up` for `mfa_change` (minted with a passkey or the app;
///   a code to the account's phone or inbox never mints it), spent here. Sent, it is the answer: a stale one is
///   refused even beside a valid code.
/// - Otherwise a current authenticator code or an unused backup code in `code`, counted against
///   the shared proof-attempt window (`429` over it). A TOTP code works once, a backup code is
///   spent. A secret that is only pending (setup not finished) proves nothing.
///
/// `403 step_up_required` (with `purpose`) with neither, `401 Invalid code` for a wrong code.
pub(crate) async fn require_mfa_change(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    claims: Option<&lullaby_core::Claims>,
    user: &mut lullaby_common::User,
    code: Option<&str>,
) -> Result<(), ApiError> {
    const PURPOSE: &str = "mfa_change";
    if super::step_up::sends_proof(headers) {
        return super::step_up::spend_factor_change_proof(state, headers, user.id, claims, PURPOSE)
            .await;
    }
    let code = code
        .map(str::trim)
        .filter(|c| !c.is_empty() && c.len() <= 64)
        .ok_or_else(|| super::step_up::step_up_required_for(PURPOSE))?;
    super::reauth::count_proof_attempt(state, user.id).await?;
    if !user.totp_enabled {
        user.totp_secret = None;
    }
    if consume_second_factor(state, user, code)
        .await
        .map_err(ApiError::internal_from)?
    {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::InvalidCurrentCode,
            "Invalid code",
        ))
    }
}

/// Record when the app was enrolled and how: the enrolling session's `amr`, organization binding
/// and signing-in factor. A failed write is logged; the
/// factor stands, and a missing record only keeps it from anchoring.
async fn record_enrolment(
    state: &AppState,
    user_id: Uuid,
    claims: Option<&lullaby_core::Claims>,
    scope: Option<&super::sso_enrol::EnrolmentScope>,
) {
    let record = match scope {
        Some(scope) => super::sso_enrol::record(scope),
        None => super::factor_anchor::enrolment_record(state, claims).await,
    };
    if let Err(e) = state
        .storage
        .users()
        .record_totp_enrolment(user_id, &record)
        .await
    {
        tracing::error!(user_id = %user_id, error = %e, "Could not record how TOTP was enrolled");
    }
}

/// POST /2fa/totp/setup - Start TOTP setup (generates secret)
///
/// While TOTP is off the new secret is stored as pending and `totp_enabled` stays false. While
/// it is on, a bearer token alone must never weaken or replace the factor: the body must carry
/// a current TOTP code or a backup code, otherwise 409. With that proof the secret is rotated
/// and `totp_enabled` stays true. Code guesses are capped (shared proof-attempt window: ten per
/// five minutes, then `429`).
#[utoipa::path(
    post,
    path = "/2fa/totp/setup",
    tag = "Two-factor",
    operation_id = "totp_setup",
    request_body = Option<TotpSetupRequest>,
    responses(
        (status = 200, description = "Success", body = TotpSetupResponse),
        (status = 403, description = "The account has a factor and no `factor_enrol` proof was sent (`error: step_up_required`, `purpose: factor_enrol`), or an enrolment token met an existing factor (`existing_factor_sign_in_required`)", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 409, description = "Conflict", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many code attempts", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn totp_setup(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    claims: Option<Extension<lullaby_core::Claims>>,
    // An enrolment-only token only reads here; `totp_enable` spends it.
    _scope: Option<Extension<super::sso_enrol::EnrolmentScope>>,
    body: Option<Json<TotpSetupRequest>>,
) -> Result<Json<TotpSetupResponse>, ApiError> {
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    let was_enabled = user.totp_enabled;
    // A new app on an account that has only a passkey needs a `factor_enrol` proof. Replacing an
    // enabled app needs its current code instead (below), which proves the existing factor.
    // Whether a proof was spent is kept with the pending secret: `totp_enable` relies on it.
    let mut proven = false;
    if !was_enabled {
        proven = super::passkey::require_enrol_proof(
            &state,
            &headers,
            &user,
            claims.as_ref().map(|Extension(c)| c),
        )
        .await?;
    }
    if was_enabled {
        let code = body
            .and_then(|Json(b)| b.code)
            .map(|c| c.trim().to_string())
            .unwrap_or_default();
        // A guess counts against the same window as every other code route (disable, regenerate,
        // step-up): without it a bearer token could try codes here for ever. An empty code
        // guesses nothing and is not counted.
        if !code.is_empty() {
            super::reauth::count_proof_attempt(&state, user.id).await?;
        }
        if !consume_second_factor(&state, &mut user, &code)
            .await
            .map_err(ApiError::internal_from)?
        {
            return Err(ApiError::from_code(
                ErrorCode::TotpCodeRequired,
                SETUP_REQUIRES_CODE,
            ));
        }
    }

    // Generate new secret
    let secret = TotpService::generate_secret().map_err(ApiError::internal_from)?;

    // Generate QR URI
    let qr_uri = TotpService::generate_qr_uri(
        &secret,
        &user.email,
        &crate::branding_runtime::product_name(&state),
    )
    .map_err(ApiError::internal_from)?;

    // Store the secret. `totp_enabled` is never touched here: an account that is not enabled
    // keeps a dated pending secret (15 minutes, and whether a proof was spent for it), an
    // enabled one stays enabled with the rotated secret.
    if was_enabled {
        state
            .storage
            .users()
            .set_totp_secret(user_id, Some(&secret))
            .await
    } else {
        state
            .storage
            .users()
            .set_pending_totp_secret(user_id, &secret, proven)
            .await
    }
    .map_err(ApiError::internal_from)?;

    // The new secret's first code may fall in the step the old one last used.
    state
        .storage
        .users()
        .reset_totp_step(user_id)
        .await
        .map_err(ApiError::internal_from)?;

    tracing::info!(user_id = %user_id, was_enabled, "TOTP setup initiated");
    if was_enabled {
        record_enrolment(&state, user_id, claims.as_ref().map(|Extension(c)| c), None).await;
    }

    // An enabled factor was actually replaced: audit it and tell the owner.
    if was_enabled {
        let audit =
            lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::TotpEnabled)
                .with_details("TOTP secret re-set up");
        let _ = state.storage.audit().record_audit(&audit).await;
        if user.security_alerts.two_factor_changed {
            let es = state.email_service.clone();
            let email = user.email.clone();
            let name = user.name.clone();
            tokio::spawn(async move {
                let _ = es
                    .send_2fa_enabled(&email, name.as_deref(), "authenticator app (TOTP)")
                    .await;
            });
        }
    }

    Ok(Json(TotpSetupResponse {
        secret,
        qr_uri: qr_uri.clone(),
        qr_code: qr_uri,
    }))
}

/// POST /2fa/totp/enable - Verify code and enable TOTP
#[utoipa::path(
    post,
    path = "/2fa/totp/enable",
    tag = "Two-factor",
    operation_id = "totp_enable",
    request_body = TotpVerifyRequest,
    responses(
        (status = 200, description = "Success", body = TotpEnableResponse),
        (status = 400, description = "Wrong code, no setup, or the pending secret is older than 15 minutes", body = crate::openapi::ErrorBody),
        (status = 403, description = "The account has a passkey and no `factor_enrol` proof was spent for this secret (`error: step_up_required`, `purpose: factor_enrol`)", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 409, description = "Conflict", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn totp_enable(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    claims: Option<Extension<lullaby_core::Claims>>,
    scope: Option<Extension<super::sso_enrol::EnrolmentScope>>,
    Json(req): Json<TotpVerifyRequest>,
) -> Result<Json<TotpEnableResponse>, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;
    enable_for(&state, user, &headers, claims.as_ref(), scope.as_ref(), req).await
}

/// [`totp_enable`] for the account row `user` was read as. A row that is stale by the time the
/// enable runs (a passkey added since) is decided again under the row lock by the storage call.
pub(super) async fn enable_for(
    state: &AppState,
    user: lullaby_common::User,
    headers: &axum::http::HeaderMap,
    claims: Option<&Extension<lullaby_core::Claims>>,
    scope: Option<&Extension<super::sso_enrol::EnrolmentScope>>,
    req: TotpVerifyRequest,
) -> Result<Json<TotpEnableResponse>, ApiError> {
    let user_id = user.id;
    let secret = user.totp_secret.as_ref().ok_or_else(|| {
        ApiError::from_code(
            ErrorCode::TotpNotSetUp,
            "TOTP not set up. Call /2fa/totp/setup first",
        )
    })?;

    // Checked, not used up: enabling proves the app holds the new secret, it signs nobody in.
    // The sign-in page sends this same code to `/login/mfa` right after, which uses it up.
    let valid = TotpService::verify(
        secret,
        &req.code,
        &user.email,
        &crate::branding_runtime::product_name(state),
    )
    .map_err(ApiError::internal_from)?;

    if !valid {
        return Err(ApiError::from_code(ErrorCode::InvalidCode, "Invalid code"));
    }

    // An enrolment-only token is spent here, after the code checked out and before anything is
    // written: of two concurrent enables one wins. It enrols a first factor only, so it never
    // gets this far on an account that has a passkey (setup refused it already); refuse before
    // spending it if a passkey arrived in between.
    if let Some(Extension(scope)) = scope {
        if !user.totp_enabled && user.has_passkeys() {
            return Err(super::passkey::existing_factor_sign_in_required());
        }
        if !super::sso_enrol::spend(state, scope).await? {
            return Err(super::sso_enrol::spent());
        }
    }

    // Generate backup codes
    let backup_codes = generate_backup_codes(10);
    let hashed_codes = hash_backup_codes_async(backup_codes.clone()).await?;

    // Enable TOTP, but only while the stored secret is still the one just verified (an app the
    // owner removed or replaced since this request read the row is not switched back on), still
    // fresh, and, beside a passkey, proven: setup spent a `factor_enrol` proof for it, or this
    // request spends one. Otherwise someone signed in by SMS could set up an app before the
    // passkey existed and switch it on beside the owner's passkey.
    let users = state.storage.users();
    let mut outcome = users
        .enable_totp(user_id, secret, &hashed_codes, false)
        .await
        .map_err(ApiError::internal_from)?;
    if outcome == lullaby_storage::TotpEnable::NeedsProof {
        // The locked row has a factor. If the read above did not (a passkey added in between),
        // there was nothing to spend a proof against: that is no proof, so sign in with the
        // factor first.
        let spent = super::passkey::require_enrol_proof(
            state,
            headers,
            &user,
            claims.map(|Extension(c)| c),
        )
        .await?;
        if !spent {
            return Err(super::passkey::existing_factor_sign_in_required());
        }
        outcome = users
            .enable_totp(user_id, secret, &hashed_codes, true)
            .await
            .map_err(ApiError::internal_from)?;
    }
    match outcome {
        lullaby_storage::TotpEnable::Enabled => {}
        lullaby_storage::TotpEnable::Expired => {
            return Err(ApiError::from_code(
                ErrorCode::TotpSetupExpired,
                "The authenticator setup expired. Start the setup again",
            ));
        }
        _ => {
            return Err(ApiError::from_code(
                ErrorCode::TotpSetupChanged,
                "Authenticator setup changed. Start the setup again",
            ));
        }
    }

    tracing::info!(user_id = %user_id, "TOTP enabled");
    // The code of the new app was verified above: this session proved it just now.
    super::passkey::record_enrolment_assurance(
        state,
        user_id,
        claims.map(|Extension(c)| c),
        scope.is_some(),
        &[lullaby_common::amr::method::TOTP],
    )
    .await;
    record_enrolment(
        state,
        user_id,
        claims.map(|Extension(c)| c),
        scope.map(|Extension(s)| s),
    )
    .await;

    // Audit row (fires the `User.Mfa.Updated` hook) and notification email (async, non-blocking)
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::TotpEnabled);
    let _ = state.storage.audit().record_audit(&audit).await;
    {
        let es = state.email_service.clone();
        let email = user.email.clone();
        let name = user.name.clone();
        let send_alert = user.security_alerts.two_factor_changed;
        tokio::spawn(async move {
            if send_alert {
                let _ = es
                    .send_2fa_enabled(&email, name.as_deref(), "authenticator app (TOTP)")
                    .await;
            }
        });
    }

    Ok(Json(TotpEnableResponse {
        enabled: true,
        backup_codes, // Return plaintext codes once - user must save them
    }))
}

/// POST /2fa/totp/verify - Verify a TOTP code (for login)
#[utoipa::path(
    post,
    path = "/2fa/totp/verify",
    tag = "Two-factor",
    operation_id = "totp_verify",
    request_body = TotpVerifyRequest,
    responses(
        (status = 200, description = "The code is right", body = crate::openapi::ValidResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Wrong code", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn totp_verify(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<TotpVerifyRequest>,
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

    if !user.totp_enabled {
        return Err(ApiError::from_code(
            ErrorCode::TotpNotEnabled,
            "TOTP not enabled",
        ));
    }

    let secret = user.totp_secret.as_ref().ok_or_else(ApiError::internal)?;

    let valid = accept_totp_code(&state, &user, secret, &req.code)
        .await
        .map_err(ApiError::internal_from)?;

    if !valid {
        return Err(ApiError::from_code(ErrorCode::InvalidCode, "Invalid code"));
    }

    Ok(Json(serde_json::json!({ "valid": true })))
}

/// DELETE /2fa/totp - Disable TOTP
///
/// Needs a current TOTP code or an unused backup code in the body, or an `mfa_change` step-up
/// proof (`X-Lullaby-Step-Up`, no body or `{}`). Without either: `403 step_up_required` with
/// `purpose: mfa_change`; a wrong code is `401`.
#[utoipa::path(
    delete,
    path = "/2fa/totp",
    tag = "Two-factor",
    operation_id = "totp_disable",
    request_body = Option<TotpDisableRequest>,
    responses(
        (status = 200, description = "Authenticator app turned off", body = crate::openapi::DisabledResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Wrong code", body = crate::openapi::ErrorBody),
        (status = 403, description = "No code and no `mfa_change` step-up proof (`error: step_up_required`, `purpose: mfa_change`)", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many code attempts", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn totp_disable(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    claims: Option<Extension<lullaby_core::Claims>>,
    // Optional: a call that holds an `mfa_change` proof sends no body at all.
    body: Option<Json<TotpDisableRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    if !user.totp_enabled {
        return Err(ApiError::from_code(
            ErrorCode::TotpNotEnabled,
            "TOTP is not enabled",
        ));
    }

    // A bearer token alone never switches the app off: a `mfa_change` proof, or a current code
    // or an unused backup code.
    require_mfa_change(
        &state,
        &headers,
        claims.as_ref().map(|Extension(c)| c),
        &mut user,
        req.code.as_deref(),
    )
    .await?;

    state
        .storage
        .users()
        .clear_totp(user_id)
        .await
        .map_err(ApiError::internal_from)?;

    tracing::info!(user_id = %user_id, "TOTP disabled");

    // Audit row (fires the `User.Mfa.Updated` hook) and notification email (async, non-blocking)
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::TotpDisabled);
    let _ = state.storage.audit().record_audit(&audit).await;
    {
        let es = state.email_service.clone();
        let email = user.email.clone();
        let name = user.name.clone();
        let send_alert = user.security_alerts.two_factor_changed;
        tokio::spawn(async move {
            if send_alert {
                let _ = es.send_2fa_disabled(&email, name.as_deref()).await;
            }
        });
    }

    Ok(Json(serde_json::json!({ "disabled": true })))
}

/// GET /2fa/totp/status - Get TOTP status
#[utoipa::path(
    get,
    path = "/2fa/totp/status",
    tag = "Two-factor",
    operation_id = "totp_status",
    responses(
        (status = 200, description = "Success", body = TotpStatusResponse),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn totp_status(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<TotpStatusResponse>, ApiError> {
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

    Ok(Json(TotpStatusResponse {
        enabled: user.totp_enabled,
        has_backup_codes: !user.backup_codes.is_empty(),
        backup_codes_remaining: user.backup_codes.len(),
    }))
}
