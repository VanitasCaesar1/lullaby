//! Recovery ladder (plan step W1.2): a person who cannot sign in proves who they are and sets
//! a new password.
//!
//! Rungs: a code to the phone on the account (`phone_code`), a code to its email
//! (`email_code`), or one of its backup codes (`backup_code`). An account without an
//! authenticator app needs one proof; an account with one needs two different rungs, and
//! finishing turns the app off (the person proved who they are without it) so they can sign in
//! and set it up again. The same holds for passkeys: an account with one needs two different
//! rungs, and finishing removes every passkey (and the backup codes that went with them), so a
//! person who lost their only passkey is not locked out of changing it. Both are audited and the
//! account's address is told. A phone or email verified in the last 7 days, or backup codes made in
//! the last 7 days, do not count: they may have been added by whoever took the account.
//!
//! **The hold** (review N2, [`super::recovery_hold`]). A recovery that proves no backup code
//! (a code to the phone and a code to the inbox: a SIM swap plus a mailbox takeover) resets the
//! password but removes the passkeys, the app and the backup codes only 72 hours later, while the
//! owner is told on every channel and can cancel; a backup code among the proofs (a secret only
//! the owner saved) removes them at once. The rungs are counted again at `/recovery/complete`
//! against the account as it is then.
//!
//! Every answer is the same whether or not the account exists or has that rung: `initiate`
//! and `send` always answer 202, a failed `verify` always `400 {"error":"invalid_code"}`.
//! Each rung allows 5 tries (sends and wrong codes) per hour per account, counted in the cache;
//! without the cache nothing is sent and nothing is accepted.
//!
//! Routes (public):
//! - `POST /recovery/initiate {identifier}` → `202 {attempt_id, rungs}`
//! - `POST /recovery/send {attempt_id, rung}` → `202 {status: "sent"}`
//! - `POST /recovery/verify {attempt_id, rung, code}` → `200 {next: "another_rung"}` or
//!   `200 {reset_token}`, else `400 {error: "invalid_code"}`
//! - `POST /recovery/complete {reset_token, new_password}` → `200 {message}`, else `400`

use axum::{extract::State, http::HeaderMap, http::StatusCode, Json};
use chrono::{Duration, Utc};
use lullaby_common::{AuditAction, AuditLog, CredentialType, OtpAction, User};
use lullaby_core::{verify_backup_code_async, PasswordService};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::protection::{self, Ctx, Who};
use crate::AppState;

pub const PHONE_CODE: &str = "phone_code";
pub const EMAIL_CODE: &str = "email_code";
pub const BACKUP_CODE: &str = "backup_code";
/// Every rung, in the order the page offers them. Always the same list, so it says nothing
/// about the account.
pub const RUNGS: [&str; 3] = [PHONE_CODE, EMAIL_CODE, BACKUP_CODE];

/// An attempt and its reset token end this long after `initiate`.
const ATTEMPT_TTL_MINUTES: i64 = 60;
/// Sends and wrong codes allowed per rung per account per hour.
const TRIES_PER_HOUR: u64 = 5;
/// Recovery information this recent does not count.
const RECENT_DAYS: i64 = 7;

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = RecoveryInitiateRequest)]
pub struct InitiateRequest {
    /// Phone (E.164) or email of the account.
    pub identifier: String,
    /// Turnstile token, asked for only when this client has asked about many identifiers
    /// (`protection` S6) and can show the widget.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// OAuth `client_id`: a registered native first-party client is never asked for a token.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = RecoveryInitiateResponse)]
pub struct InitiateResponse {
    pub attempt_id: String,
    pub rungs: [&'static str; 3],
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = RecoverySendRequest)]
pub struct SendRequest {
    pub attempt_id: String,
    pub rung: String,
    /// Turnstile token: a code costs a message, so every caller that can show the widget must
    /// send one while Turnstile is on.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// OAuth `client_id`: a registered native first-party client is never asked for a token.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = RecoveryVerifyRequest)]
pub struct VerifyRequest {
    pub attempt_id: String,
    pub rung: String,
    pub code: String,
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = RecoveryVerifyResponse)]
pub struct VerifyResponse {
    /// `"another_rung"`: one more different rung is needed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'static str>,
    /// Enough is proven: send this to `/recovery/complete` with the new password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_token: Option<String>,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = RecoveryCompleteRequest)]
pub struct CompleteRequest {
    pub reset_token: String,
    pub new_password: String,
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = RecoveryCompleteResponse)]
pub struct CompleteResponse {
    pub message: &'static str,
    /// The authenticator app was turned off and has to be set up again.
    pub authenticator_removed: bool,
    /// Every passkey was removed and has to be set up again.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub passkeys_removed: bool,
    /// The account's passkeys, app and backup codes are not removed yet: a recovery without a
    /// backup code holds their removal (see the module docs). They stay usable until
    /// `factor_removal_at`, and signing in with one cancels the removal.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub factor_removal_held: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub factor_removal_at: Option<chrono::DateTime<Utc>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

fn invalid_code() -> ApiError {
    ApiError::from_code(ErrorCode::InvalidCode, "The code is invalid")
}

fn invalid_token() -> ApiError {
    ApiError::from_code(
        ErrorCode::InvalidToken,
        "This link is invalid or has expired",
    )
}

/// Tell the owner of an account with a passkey or the app that a recovery is under way
/// ([`super::recovery_hold::notify`]). In the background, so the answer of a public route takes
/// the same time whether or not the account exists.
fn notify_in_background(state: &AppState, user: &User, stage: super::recovery_hold::Stage) {
    if !(user.has_totp() || user.has_passkeys()) {
        return;
    }
    let (state, user) = (state.clone(), user.clone());
    tokio::spawn(async move { super::recovery_hold::notify(&state, &user, stage).await });
}

fn sent() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "status": "sent" })),
    )
        .into_response()
}

/// Where each rung of an account leads, when it counts.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Rungs {
    pub phone: Option<String>,
    pub email: Option<String>,
    pub backup_codes: bool,
}

impl Rungs {
    fn has(&self, rung: &str) -> bool {
        match rung {
            PHONE_CODE => self.phone.is_some(),
            EMAIL_CODE => self.email.is_some(),
            BACKUP_CODE => self.backup_codes,
            _ => false,
        }
    }
}

/// How many different rungs this account must prove: two when it has a second factor (the app
/// or a passkey) that finishing will remove, else one.
pub(crate) fn proofs_needed(user: &User) -> usize {
    if user.has_totp() || user.has_passkeys() {
        2
    } else {
        1
    }
}

/// The rungs that count for `user` now.
async fn rungs_for(state: &AppState, user: &User) -> Rungs {
    let now = Utc::now();
    let cutoff = now - Duration::days(RECENT_DAYS);
    let credentials = state
        .storage
        .credentials()
        .list_by_user(user.id)
        .await
        .unwrap_or_default();

    // Oldest-first per kind, verified and attached, and old enough to trust.
    let pick = |kind: CredentialType| {
        let mut found: Vec<_> = credentials
            .iter()
            .filter(|c| c.credential_type == kind && c.is_verified && c.detached_at.is_none())
            .filter(|c| c.verified_at.unwrap_or(c.created_at) <= cutoff)
            .collect();
        found.sort_by_key(|c| (!c.is_primary, c.created_at));
        found.first().map(|c| c.identifier_normalized.clone())
    };
    let has_kind = |kind: CredentialType| credentials.iter().any(|c| c.credential_type == kind);

    // Accounts from before the credentials table carry the verified flags on the user row.
    let phone = pick(CredentialType::Phone).or_else(|| {
        (!has_kind(CredentialType::Phone) && user.phone_verified && user.created_at <= cutoff)
            .then(|| user.phone.clone())
            .flatten()
    });
    // A number unused for longer than `stale_phone_days` is no rung: whoever holds it now may not
    // be the owner (`super::stale_phone`).
    let phone = match phone {
        Some(p) => {
            let stale = super::stale_phone::is_stale_for(state, user, &p).await;
            (!stale).then_some(p)
        }
        None => None,
    };
    let email = pick(CredentialType::Email)
        .or_else(|| {
            (!has_kind(CredentialType::Email) && user.email_verified && user.created_at <= cutoff)
                .then(|| user.email.to_lowercase())
        })
        .filter(|e| !e.is_empty() && !e.ends_with("@lullaby.local"));

    let backup_codes = !user.backup_codes.is_empty() && {
        let logs = state
            .storage
            .audit()
            .get_user_audit_logs(user.id, 200)
            .await
            .unwrap_or_default();
        !logs.iter().any(|l| {
            matches!(
                l.action,
                AuditAction::BackupCodesRegenerated | AuditAction::TotpEnabled
            ) && l.timestamp > cutoff
        })
    };

    Rungs {
        phone,
        email,
        backup_codes,
    }
}

/// Count one try on `rung` for this account. `false` when the hour's tries are used up or the
/// cache cannot count (fail closed).
async fn take_try(state: &AppState, user_id: Uuid, rung: &str) -> bool {
    let key = format!("recovery_tries:{user_id}:{rung}");
    match state.cache.incr_with_ttl(&key, 3600).await {
        Ok(Some(n)) => n <= TRIES_PER_HOUR,
        Ok(None) => {
            tracing::error!("Recovery try not counted: cache unavailable");
            false
        }
        Err(e) => {
            tracing::error!("Recovery try not counted: {e}");
            false
        }
    }
}

/// The account for a phone number or email, if it can be recovered.
async fn find_account(state: &AppState, identifier: &str) -> Option<User> {
    let identifier = identifier.trim();
    let user = if identifier.starts_with('+') {
        let phone = super::otp::phone_input(identifier);
        if !super::otp::is_valid_phone(&phone) {
            return None;
        }
        match state
            .storage
            .credentials()
            .find_by_identifier(CredentialType::Phone, &phone)
            .await
            .ok()?
        {
            Some(cred) => state.storage.users().get(cred.user_id).await.ok()?,
            None => state.storage.users().get_by_phone(&phone).await.ok()?,
        }
    } else if identifier.contains('@') {
        let email = identifier.to_lowercase();
        match state
            .storage
            .credentials()
            .find_by_identifier(CredentialType::Email, &email)
            .await
            .ok()?
        {
            Some(cred) => state.storage.users().get(cred.user_id).await.ok()?,
            None => state.storage.users().get_by_email(&email).await.ok()?,
        }
    } else {
        None
    }?;
    super::ensure_user_active(user).ok()
}

/// An open attempt and its account.
async fn open_attempt(
    state: &AppState,
    attempt_id: &str,
) -> Option<(lullaby_storage::LadderAttempt, User)> {
    let id = Uuid::parse_str(attempt_id).ok()?;
    let attempt = state.storage.recovery().open_ladder(id).await.ok()??;
    let user = state.storage.users().get(attempt.user_id).await.ok()??;
    let user = super::ensure_user_active(user).ok()?;
    Some((attempt, user))
}

/// POST /recovery/initiate — start proving who you are.
#[utoipa::path(
    post,
    path = "/recovery/initiate",
    tag = "Recovery",
    operation_id = "initiate_recovery",
    request_body = InitiateRequest,
    responses(
        (status = 202, description = "Accepted: the same answer whether or not the account exists", body = InitiateResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 403, description = "Captcha required or failed", body = crate::openapi::ErrorBody)
    )
)]
pub async fn initiate_recovery(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<InitiateRequest>,
) -> Result<(StatusCode, Json<InitiateResponse>), ApiError> {
    // S6, as at `/identify`: below the level this asks for nothing.
    let ctx = Ctx::new(&state, &headers, None);
    let capable = super::sign_in_experience::widget_capable(&state, req.client_id.as_deref()).await;
    let pre = protection::precheck_identify(&state, &ctx, &req.identifier, capable).await;
    super::sign_in_experience::require_captcha_if_risky(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
        pre.decision(),
    )
    .await?;

    let mut attempt_id = Uuid::new_v4();
    if let Some(user) = find_account(&state, &req.identifier).await {
        let ip = super::login::extract_ip(&headers);
        let ua = super::login::extract_ua(&headers);
        match state
            .storage
            .recovery()
            .start_ladder(
                user.id,
                (!ip.is_empty()).then_some(ip.as_str()),
                (!ua.is_empty()).then_some(ua.as_str()),
                Duration::minutes(ATTEMPT_TTL_MINUTES),
            )
            .await
        {
            Ok(id) => {
                attempt_id = id;
                notify_in_background(&state, &user, super::recovery_hold::Stage::Started);
            }
            // Same answer; the attempt id leads nowhere and the person starts again.
            Err(e) => tracing::error!("Recovery attempt not stored: {e}"),
        }
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(InitiateResponse {
            attempt_id: attempt_id.to_string(),
            rungs: RUNGS,
        }),
    ))
}

/// POST /recovery/send — send a code for `phone_code` or `email_code`.
#[utoipa::path(
    post,
    path = "/recovery/send",
    tag = "Recovery",
    operation_id = "send_recovery_code",
    request_body = SendRequest,
    responses(
        (status = 202, description = "Accepted: a code is sent if the rung is available", body = crate::openapi::SentStatusResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 403, description = "Captcha required or failed", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody)
    )
)]
pub async fn send_recovery_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SendRequest>,
) -> axum::response::Response {
    // The SMS rung stops at the platform's hourly ceiling (429 with `Retry-After`, whatever the
    // attempt id says, so it tells nothing about any account); the e-mail rung is untouched.
    if req.rung == PHONE_CODE {
        if let Some(refusal) = protection::sms_ceiling(&state).await {
            use axum::response::IntoResponse;
            return refusal.into_response();
        }
    }
    send_recovery_code_checked(state, headers, req).await
}

async fn send_recovery_code_checked(
    state: AppState,
    headers: HeaderMap,
    req: SendRequest,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // Before the attempt is opened, so a bot learns nothing and costs nothing; the refusal is the
    // same whatever the attempt id.
    if let Err(e) = super::sign_in_experience::require_captcha_always(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await
    {
        return e.into_response();
    }
    let Some((attempt, user)) = open_attempt(&state, &req.attempt_id).await else {
        return sent();
    };
    let rung = req.rung.as_str();
    if rung != PHONE_CODE && rung != EMAIL_CODE {
        return sent();
    }
    let rungs = rungs_for(&state, &user).await;
    if !rungs.has(rung) || !take_try(&state, user.id, rung).await {
        return sent();
    }
    // Many wrong codes for this account make the next send wait (S4); a send is never refused.
    protection::precheck_send(&state, Who::Account(user.id)).await;

    let request_id = if rung == PHONE_CODE {
        let phone = rungs.phone.as_deref().unwrap_or_default();
        if protection::check_sms_destination(&state, phone).is_err() {
            return sent();
        }
        // The per-number SMS budget every code route shares.
        let budget = state
            .storage
            .audit()
            .check_email_rate_limit(
                &super::otp::sms_budget_key(phone),
                super::otp::SMS_BUDGET_WINDOW_SECS,
                super::otp::SMS_BUDGET_PER_WINDOW,
            )
            .await;
        if !matches!(budget, Ok((true, _))) {
            return sent();
        }
        // A number the policy or the budget refuses answers like any other rung that cannot
        // send: nothing tells whether the account has a phone.
        if protection::admit_sms(&state, phone).await.is_err() {
            return sent();
        }
        state
            .sms_service
            .send_otp(
                phone,
                OtpAction::Recovery,
                state.config.security.otp_ttl_secs,
            )
            .await
            .map(|p| p.request_id.to_string())
    } else {
        let email = rungs.email.as_deref().unwrap_or_default();
        protection::count_email_send(&state).await;
        state
            .email_otp_service
            .send_otp(
                email,
                user.name.as_deref(),
                lullaby_core::EmailOtpPurpose::Recovery,
            )
            .await
            .map(|id| id.to_string())
    };
    match request_id {
        Ok(request_id) => {
            if let Err(e) = state
                .storage
                .recovery()
                .set_ladder_code(attempt.id, rung, &request_id)
                .await
            {
                tracing::error!("Recovery code request not stored: {e}");
            }
        }
        Err(e) => tracing::warn!(rung, "Recovery code not sent: {e}"),
    }
    sent()
}

/// POST /recovery/verify — prove one rung.
#[utoipa::path(
    post,
    path = "/recovery/verify",
    tag = "Recovery",
    operation_id = "verify_recovery",
    request_body = VerifyRequest,
    responses(
        (status = 200, description = "The rung is proven", body = VerifyResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn verify_recovery(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let (attempt, mut user) = open_attempt(&state, &req.attempt_id)
        .await
        .ok_or_else(invalid_code)?;
    let rung = req.rung.as_str();
    let code = req.code.trim();
    if !RUNGS.contains(&rung) || attempt.proofs.iter().any(|p| p == rung) || code.is_empty() {
        return Err(invalid_code());
    }
    let rungs = rungs_for(&state, &user).await;
    if !rungs.has(rung) || !take_try(&state, user.id, rung).await {
        return Err(invalid_code());
    }

    let proven = match rung {
        PHONE_CODE => match attempt.code_request(PHONE_CODE) {
            Some(request_id) => state
                .sms_service
                .verify_otp(
                    request_id,
                    rungs.phone.as_deref().unwrap_or_default(),
                    code,
                    &[OtpAction::Recovery],
                )
                .await
                .unwrap_or(false),
            None => false,
        },
        EMAIL_CODE => match attempt.code_request(EMAIL_CODE) {
            Some(request_id) => state
                .email_otp_service
                .verify_otp(
                    request_id,
                    rungs.email.as_deref().unwrap_or_default(),
                    code,
                    lullaby_core::EmailOtpPurpose::Recovery,
                )
                .await
                .unwrap_or(false),
            None => false,
        },
        _ => match verify_backup_code_async(code, &user.backup_codes)
            .await
            .unwrap_or(None)
        {
            Some(idx) => {
                // Single use: the code is gone before the proof counts, and of two requests
                // presenting it at once one wins.
                let stored_hash = user.backup_codes.remove(idx);
                state
                    .storage
                    .users()
                    .consume_backup_code(user.id, &stored_hash)
                    .await
                    .unwrap_or(false)
            }
            None => false,
        },
    };
    if !proven {
        // A wrong code or backup code counts against the account in the protection signals.
        let ctx = Ctx::new(&state, &headers, None);
        protection::code_failed(&state, &ctx, Who::Account(user.id)).await;
        return Err(invalid_code());
    }

    let proofs = state
        .storage
        .recovery()
        .add_ladder_proof(attempt.id, rung)
        .await
        .ok()
        .flatten()
        .ok_or_else(invalid_code)?;
    if proofs.len() == 1 {
        notify_in_background(&state, &user, super::recovery_hold::Stage::FirstRung);
    }
    if proofs.len() < proofs_needed(&user) {
        return Ok(Json(VerifyResponse {
            next: Some("another_rung"),
            reset_token: None,
        }));
    }

    let token = state.jwt_service.create_refresh_token();
    match state
        .storage
        .recovery()
        .issue_ladder_reset(attempt.id, &token)
        .await
    {
        Ok(true) => Ok(Json(VerifyResponse {
            next: None,
            reset_token: Some(token),
        })),
        Ok(false) => Err(invalid_code()),
        Err(e) => {
            tracing::error!("Recovery reset not issued: {e}");
            Err(ApiError::internal())
        }
    }
}

/// POST /recovery/complete — set the new password. Signs out every session; an account that
/// had an authenticator app has it turned off, and one with passkeys has them removed.
#[utoipa::path(
    post,
    path = "/recovery/complete",
    tag = "Recovery",
    operation_id = "complete_recovery",
    request_body = CompleteRequest,
    responses(
        (status = 200, description = "The password is set and every session is signed out", body = CompleteResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn complete_recovery(
    State(state): State<AppState>,
    Json(req): Json<CompleteRequest>,
) -> Result<Json<CompleteResponse>, ApiError> {
    if let Err(violations) = super::sign_in_experience::password_policy(&state)
        .await
        .validate(&req.new_password)
    {
        return Err(ApiError::from_code(
            ErrorCode::PasswordPolicy,
            violations
                .first()
                .map(String::as_str)
                .unwrap_or("Choose a stronger password"),
        ));
    }
    let breach_warning = super::check_breach(&state, &req.new_password)
        .await
        .map_err(|e| ApiError::from_code(ErrorCode::PasswordPolicy, e.into_message()))?;

    let (user_id, proofs) = state
        .storage
        .recovery()
        .consume_ladder_reset(req.reset_token.trim())
        .await
        .map_err(|e| {
            tracing::error!("Recovery reset not read: {e}");
            ApiError::internal()
        })?
        .ok_or_else(invalid_token)?;
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .ok()
        .flatten()
        .ok_or_else(invalid_token)?;
    let mut user = super::ensure_user_active(user).map_err(|_| invalid_token())?;
    // The rungs were counted when the token was issued, against the account as it was. A passkey
    // or the app added since asks for more, so count them again against the account as it is.
    if proofs.len() < proofs_needed(&user) {
        tracing::warn!(user_id = %user.id, "Recovery token refused: the account gained a factor after the rungs were proven");
        return Err(invalid_token());
    }

    let new_hash = PasswordService::hash_async(req.new_password.clone())
        .await
        .map_err(|_| ApiError::internal())?;
    // A password the person chose themself: a console starting password is no longer owed a change.
    user.must_reset_password = false;
    // Without a backup code among the proofs the factors are held, not removed: see the module docs.
    let hold = super::recovery_hold::holds_factors(&user, &proofs);
    let authenticator_removed = user.totp_enabled && !hold;
    user.failed_login_attempts = 0;
    user.locked_until = None;
    user.updated_at = Utc::now();
    let passkeys_removed = if hold {
        state
            .storage
            .users()
            .update_and_set_password(&user, &new_hash, None, None)
            .await
            .map(|()| 0)
    } else {
        state
            .storage
            .users()
            .update_set_password_and_clear_second_factors(&user, &new_hash)
            .await
    }
    .map_err(|e| {
        tracing::error!("Recovered account not saved: {e}");
        ApiError::internal()
    })?;
    // What the delete removed, not what was read before it.
    let passkeys_removed = passkeys_removed > 0;
    // The secret changed: the lockout book starts over
    super::login::reset_lockout(&state, user.id).await;
    let _ = state.storage.sessions().delete_all_for_user(user.id).await;
    // A trusted device skips the second factor at sign-in: whoever made one before the recovery
    // (the person who took the account, say) must not keep skipping it, on the hold path as on
    // the immediate one.
    let devices_cleared = match super::devices::clear_trusted_devices(&state, user.id).await {
        Ok(n) => n,
        Err(_) => {
            tracing::error!(user_id = %user.id, "Trusted devices not cleared after a recovery");
            0
        }
    };

    let audit = state.storage.audit();
    let _ = audit
        .record_audit(
            &AuditLog::new(user.id, AuditAction::PasswordResetCompleted)
                .with_details("Account recovery"),
        )
        .await;
    if devices_cleared > 0 {
        let _ = audit
            .record_audit(
                &AuditLog::new(user.id, AuditAction::DeviceRemoved).with_details(&format!(
                    "Removed by account recovery, count={devices_cleared}"
                )),
            )
            .await;
    }
    if authenticator_removed {
        let _ = audit
            .record_audit(
                &AuditLog::new(user.id, AuditAction::TotpDisabled)
                    .with_details("Turned off by account recovery"),
            )
            .await;
    }
    let _ = state
        .email_service
        .send_password_changed(&user.email, user.name.as_deref())
        .await;
    if passkeys_removed {
        // One row, one `User.Passkey.Removed` hook, as a passkey removed by hand writes.
        let _ = audit
            .record_audit(
                &AuditLog::new(user.id, AuditAction::PasskeyRemoved)
                    .with_details("Removed by account recovery"),
            )
            .await;
    }
    if authenticator_removed || passkeys_removed {
        let _ = state
            .email_service
            .send_2fa_disabled(&user.email, user.name.as_deref())
            .await;
    }
    // The hold: the factors stay for 72 hours and the owner is told on every channel. If it cannot
    // be stored the factors simply stay, which loses nothing; it is logged.
    let mut factor_removal_at = None;
    if hold {
        match super::recovery_hold::place(&state, &user).await {
            Ok(at) => factor_removal_at = Some(at),
            Err(e) => tracing::error!(user_id = %user.id, error = %e, "Recovery hold not placed"),
        }
    }
    tracing::info!(
        user_id = %user.id,
        authenticator_removed,
        passkeys_removed,
        held = factor_removal_at.is_some(),
        "Account recovered"
    );

    Ok(Json(CompleteResponse {
        message: "Your new password is set. Sign in with it.",
        authenticator_removed,
        passkeys_removed,
        factor_removal_held: factor_removal_at.is_some(),
        factor_removal_at,
        warnings: super::warnings(breach_warning),
    }))
}

#[cfg(test)]
mod tests {
    //! Each test needs a database (accounts, attempts) and Redis (codes and try counters); it
    //! returns at once when either is missing. Codes are put in Redis the way the code
    //! services store them, so no SMS or email provider is called.

    use axum::http::{Method, StatusCode};
    use axum::Router;
    use chrono::{Duration, Utc};
    use lullaby_common::{Credential, CredentialType, Session, User};
    use lullaby_core::{generate_backup_codes, legacy_hash_backup_code, PasswordService};
    use serde_json::{json, Value};
    use uuid::Uuid;

    use super::{BACKUP_CODE, EMAIL_CODE};
    use crate::test_support::{
        app_for, request_json, test_database_url, test_redis, test_state_with_cache, TestRedis,
    };
    use crate::AppState;

    struct Harness {
        state: AppState,
        app: Router,
        redis: TestRedis,
    }

    async fn harness() -> Option<Harness> {
        test_database_url()?;
        let redis = test_redis().await?;
        let state = test_state_with_cache(redis.cache.clone(), |_| {}).await;
        let app = app_for(state.clone()).await;
        Some(Harness { state, app, redis })
    }

    /// An account whose email was verified `email_age` ago; with `backup_codes`, it also has
    /// an authenticator app and those backup codes.
    async fn account(h: &Harness, email_age: Duration, backup_codes: &[String]) -> User {
        let email = format!("recover-{}@example.invalid", Uuid::new_v4());
        let mut user = User::new(
            email.clone(),
            PasswordService::hash("Old-password-41!").unwrap(),
        );
        user.email_verified = true;
        if !backup_codes.is_empty() {
            user.totp_enabled = true;
            user.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
            user.backup_codes = backup_codes
                .iter()
                .map(|c| legacy_hash_backup_code(c))
                .collect();
        }
        h.state.storage.users().create(&user).await.unwrap();
        let verified = Utc::now() - email_age;
        h.state
            .storage
            .credentials()
            .create(&Credential {
                id: Uuid::new_v4(),
                user_id: user.id,
                credential_type: CredentialType::Email,
                identifier: email.clone(),
                identifier_normalized: email,
                is_verified: true,
                verified_at: Some(verified),
                is_primary: true,
                metadata: json!({}),
                created_at: verified,
                updated_at: verified,
                detached_at: None,
            })
            .await
            .unwrap();
        user
    }

    async fn post(h: &Harness, path: &str, body: Value) -> (StatusCode, Value) {
        let res = request_json(&h.app, Method::POST, path, &body).await;
        (res.status, res.json())
    }

    async fn initiate(h: &Harness, identifier: &str) -> String {
        let (status, body) =
            post(h, "/recovery/initiate", json!({ "identifier": identifier })).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            body["rungs"],
            json!(["phone_code", "email_code", "backup_code"])
        );
        body["attempt_id"].as_str().unwrap().to_string()
    }

    /// An email code `code` sent for this attempt, stored the way `EmailOtpService::send_otp`
    /// stores it.
    async fn email_code_sent(h: &Harness, attempt_id: &str, email: &str, code: &str) {
        let request_id = Uuid::new_v4();
        let pending = lullaby_core::PendingEmailOtp {
            request_id,
            email: email.to_string(),
            code: lullaby_core::email_otp_stored_code(request_id, code),
            attempts: 0,
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(10),
            purpose: "recovery".to_string(),
            test_mode: false,
        };
        h.redis
            .cache
            .set(
                &format!("email_otp:{}", pending.request_id),
                &serde_json::to_string(&pending).unwrap(),
                600,
            )
            .await
            .unwrap();
        h.state
            .storage
            .recovery()
            .set_ladder_code(
                Uuid::parse_str(attempt_id).unwrap(),
                EMAIL_CODE,
                &pending.request_id.to_string(),
            )
            .await
            .unwrap();
    }

    async fn verify(h: &Harness, attempt_id: &str, rung: &str, code: &str) -> (StatusCode, Value) {
        post(
            h,
            "/recovery/verify",
            json!({ "attempt_id": attempt_id, "rung": rung, "code": code }),
        )
        .await
    }

    const NEW_PASSWORD: &str = "A-long-new-Password-for-recovery-73!";

    #[tokio::test(flavor = "multi_thread")]
    async fn one_email_code_recovers_an_account_without_an_authenticator_app() {
        let Some(h) = harness().await else { return };
        let user = account(&h, Duration::days(30), &[]).await;
        let session = Session::new(
            user.id,
            format!("h-{}", Uuid::new_v4()),
            Utc::now() + Duration::hours(1),
        );
        h.state.storage.sessions().create(&session).await.unwrap();

        let attempt = initiate(&h, &user.email.to_uppercase()).await;
        email_code_sent(&h, &attempt, &user.email, "424242").await;
        let (status, body) = verify(&h, &attempt, EMAIL_CODE, "000000").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_code");
        let (status, body) = verify(&h, &attempt, EMAIL_CODE, "424242").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["reset_token"]
            .as_str()
            .expect("reset token")
            .to_string();

        let (status, body) = post(
            &h,
            "/recovery/complete",
            json!({ "reset_token": token, "new_password": NEW_PASSWORD }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["authenticator_removed"], false);
        let stored = h.state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(PasswordService::verify(NEW_PASSWORD, &stored.password_hash).unwrap());
        assert!(
            h.state
                .storage
                .sessions()
                .get(session.id)
                .await
                .unwrap()
                .is_none(),
            "signed out"
        );

        // The token works once.
        let (status, body) = post(
            &h,
            "/recovery/complete",
            json!({ "reset_token": token, "new_password": NEW_PASSWORD }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_token");
        let _ = h.state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recovery_clears_the_lockout_book() {
        let Some(h) = harness().await else { return };
        let user = account(&h, Duration::days(30), &[]).await;
        for _ in 0..5 {
            h.state
                .storage
                .lockout()
                .record_failure(user.id, 5)
                .await
                .unwrap();
        }
        assert!(h
            .state
            .storage
            .lockout()
            .get(user.id)
            .await
            .unwrap()
            .unwrap()
            .is_locked());

        let attempt = initiate(&h, &user.email).await;
        email_code_sent(&h, &attempt, &user.email, "424242").await;
        let (status, body) = verify(&h, &attempt, EMAIL_CODE, "424242").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["reset_token"].as_str().unwrap().to_string();
        let (status, body) = post(
            &h,
            "/recovery/complete",
            json!({ "reset_token": token, "new_password": NEW_PASSWORD }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            h.state
                .storage
                .lockout()
                .get(user.id)
                .await
                .unwrap()
                .is_none(),
            "recovery changes the secret, so the book starts over"
        );
        let _ = h.state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_authenticator_account_needs_two_different_rungs_and_loses_the_app() {
        let Some(h) = harness().await else { return };
        let codes = generate_backup_codes(3);
        let user = account(&h, Duration::days(30), &codes).await;

        let attempt = initiate(&h, &user.email).await;
        let (status, body) = verify(&h, &attempt, BACKUP_CODE, &codes[0]).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "next": "another_rung" }))
        );
        let stored = h.state.storage.users().get(user.id).await.unwrap().unwrap();
        assert_eq!(stored.backup_codes.len(), 2, "the backup code is used up");
        // The same rung again is not a second proof.
        assert_eq!(
            verify(&h, &attempt, BACKUP_CODE, &codes[1]).await.0,
            StatusCode::BAD_REQUEST
        );

        email_code_sent(&h, &attempt, &user.email, "515151").await;
        let (status, body) = verify(&h, &attempt, EMAIL_CODE, "515151").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["reset_token"].as_str().unwrap();
        let (status, body) = post(
            &h,
            "/recovery/complete",
            json!({ "reset_token": token, "new_password": NEW_PASSWORD }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["authenticator_removed"], true);
        let stored = h.state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(
            !stored.totp_enabled && stored.totp_secret.is_none() && stored.backup_codes.is_empty()
        );
        let _ = h.state.storage.users().delete(user.id).await;
    }

    /// Recover with `rungs` (each a `(rung, code)` already arranged by the caller) and finish; the
    /// answer of `/recovery/complete`.
    async fn finish_recovery(h: &Harness, attempt: &str, last: (&str, &str)) -> Value {
        let (status, body) = verify(h, attempt, last.0, last.1).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["reset_token"]
            .as_str()
            .expect("reset token")
            .to_string();
        let (status, body) = post(
            h,
            "/recovery/complete",
            json!({ "reset_token": token, "new_password": NEW_PASSWORD }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn audit_actions(h: &Harness, user: &User) -> Vec<lullaby_common::AuditAction> {
        h.state
            .storage
            .audit()
            .get_user_audit_logs(user.id, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|l| l.action)
            .collect()
    }

    /// A person who lost their only passkey can recover as one who lost the app does: two
    /// different rungs, then the passkeys are removed (with the backup codes that went with
    /// them), audited, and the person signs in and sets one up again. One rung is not enough.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_only_passkey_is_cleared_by_recovery_after_two_rungs() {
        let Some(h) = harness().await else { return };
        let codes = generate_backup_codes(3);
        let user = account(&h, Duration::days(30), &[]).await;
        super::super::factor_enrol_tests::with_passkey(&h.state, &user).await;
        h.state
            .storage
            .users()
            .set_mfa(
                user.id,
                None,
                false,
                &codes
                    .iter()
                    .map(|c| legacy_hash_backup_code(c))
                    .collect::<Vec<_>>(),
            )
            .await
            .unwrap();
        let stored = h.state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(stored.has_passkeys() && !stored.totp_enabled);

        let attempt = initiate(&h, &user.email).await;
        email_code_sent(&h, &attempt, &user.email, "424242").await;
        // The email code alone is one rung: a passkey account needs two.
        let (status, body) = verify(&h, &attempt, EMAIL_CODE, "424242").await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "next": "another_rung" }))
        );
        let body = finish_recovery(&h, &attempt, (BACKUP_CODE, &codes[0])).await;
        assert_eq!(body["passkeys_removed"], true);
        assert_eq!(body["authenticator_removed"], false);

        let stored = h.state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(!stored.has_passkeys(), "the passkey is gone");
        assert!(
            stored.backup_codes.is_empty(),
            "so are the codes of the factor"
        );
        assert_eq!(
            h.state
                .storage
                .passkeys()
                .count_for_user(user.id)
                .await
                .unwrap(),
            0
        );
        let actions = audit_actions(&h, &user).await;
        assert!(
            actions.contains(&lullaby_common::AuditAction::PasskeyRemoved),
            "{actions:?}"
        );
        assert!(!actions.contains(&lullaby_common::AuditAction::TotpDisabled));
        // The password is the new one.
        assert!(PasswordService::verify(NEW_PASSWORD, &stored.password_hash).unwrap());
        let _ = h.state.storage.users().delete(user.id).await;
    }

    /// An account with a passkey and the app loses both, each audited.
    #[tokio::test(flavor = "multi_thread")]
    async fn recovery_clears_the_passkeys_and_the_app_together() {
        let Some(h) = harness().await else { return };
        let codes = generate_backup_codes(3);
        let user = account(&h, Duration::days(30), &[]).await;
        super::super::factor_enrol_tests::with_passkey(&h.state, &user).await;
        h.state
            .storage
            .users()
            .set_mfa(
                user.id,
                Some("JBSWY3DPEHPK3PXP"),
                true,
                &codes
                    .iter()
                    .map(|c| legacy_hash_backup_code(c))
                    .collect::<Vec<_>>(),
            )
            .await
            .unwrap();

        let attempt = initiate(&h, &user.email).await;
        let (status, body) = verify(&h, &attempt, BACKUP_CODE, &codes[0]).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "next": "another_rung" }))
        );
        email_code_sent(&h, &attempt, &user.email, "515151").await;
        let body = finish_recovery(&h, &attempt, (EMAIL_CODE, "515151")).await;
        assert_eq!(body["passkeys_removed"], true);
        assert_eq!(body["authenticator_removed"], true);
        let stored = h.state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(!stored.has_passkeys() && !stored.totp_enabled && stored.totp_secret.is_none());
        let actions = audit_actions(&h, &user).await;
        assert!(actions.contains(&lullaby_common::AuditAction::PasskeyRemoved));
        assert!(actions.contains(&lullaby_common::AuditAction::TotpDisabled));
        let _ = h.state.storage.users().delete(user.id).await;
    }

    /// An account with no passkey and no app is unchanged: one rung, nothing removed.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_account_with_no_second_factor_reports_nothing_removed() {
        let Some(h) = harness().await else { return };
        let user = account(&h, Duration::days(30), &[]).await;
        let attempt = initiate(&h, &user.email).await;
        email_code_sent(&h, &attempt, &user.email, "626262").await;
        let body = finish_recovery(&h, &attempt, (EMAIL_CODE, "626262")).await;
        assert_eq!(body["authenticator_removed"], false);
        assert!(body.get("passkeys_removed").is_none_or(|v| v == false));
        let _ = h.state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_answers_do_not_tell_whether_an_account_exists() {
        let Some(h) = harness().await else { return };
        let attempt = initiate(&h, &format!("nobody-{}@example.invalid", Uuid::new_v4())).await;
        let (status, body) = post(
            &h,
            "/recovery/send",
            json!({ "attempt_id": attempt, "rung": EMAIL_CODE }),
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::ACCEPTED, json!({ "status": "sent" }))
        );
        let (status, body) = verify(&h, &attempt, EMAIL_CODE, "123456").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_code");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_email_verified_this_week_does_not_count() {
        let Some(h) = harness().await else { return };
        let user = account(&h, Duration::days(2), &[]).await;
        let attempt = initiate(&h, &user.email).await;
        email_code_sent(&h, &attempt, &user.email, "616161").await;
        assert_eq!(
            verify(&h, &attempt, EMAIL_CODE, "616161").await.0,
            StatusCode::BAD_REQUEST
        );
        let _ = h.state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn five_wrong_codes_in_an_hour_close_the_rung() {
        let Some(h) = harness().await else { return };
        let user = account(&h, Duration::days(30), &[]).await;
        let attempt = initiate(&h, &user.email).await;
        email_code_sent(&h, &attempt, &user.email, "717171").await;
        for _ in 0..5 {
            assert_eq!(
                verify(&h, &attempt, EMAIL_CODE, "000000").await.0,
                StatusCode::BAD_REQUEST
            );
        }
        // A fresh code, then the right one: still refused this hour.
        email_code_sent(&h, &attempt, &user.email, "818181").await;
        assert_eq!(
            verify(&h, &attempt, EMAIL_CODE, "818181").await.0,
            StatusCode::BAD_REQUEST
        );
        let _ = h.state.storage.users().delete(user.id).await;
    }
}
