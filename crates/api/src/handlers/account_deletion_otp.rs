//! Deleting one's own account.
//!
//! The person proves it is them, then asks for the deletion with the proof:
//! 1. `GET /v1/security/deletion-methods`: which ways this account can confirm (password, a code by
//!    SMS, a code by email), without sending anything.
//! 2. `POST /v1/security/deletion-otp` then `POST /v1/security/deletion-otp/:id/verify`, or
//!    `POST /v1/security/deletion-password`: a single-use proof (`dpr_...`, five minutes), bound to
//!    the session and to the phone, email or password that produced it, for scope `account` and
//!    action `request`.
//! 3. `DELETE /account` `{proof_token}`: spends the proof and erases the account now with the
//!    erasure engine (`ErasureStore::erase_on_request`, reason `user_request`), the same rows,
//!    tombstone and proof as `POST /internal/users/:id/erase` and the inactivity worker. The answer
//!    carries the erasure proof.
//!
//! A rights request of kind `erasure` points here (`next_step.methods_url`). Errors are
//! [`CodedError`]s.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{Duration, Utc};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::EmailTemplate;
use lullaby_common::OtpAction;
use lullaby_core::{Claims, JwtService, PasswordService};
use lullaby_storage::erasure::{ErasureReason, RequestOutcome};
use lullaby_storage::{DeletionOtpChallenge, DeletionOtpDestination, OtpReservation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::ErrorCode,
    handlers::coded_error::{error, opaque, required_header, CodedError},
    AppState,
};

const CHALLENGE_TTL_SECS: u64 = 300;
const PROOF_TTL_SECS: u64 = 300;

/// Emails that only exist because an account was imported with a phone.
const PLACEHOLDER_EMAIL_DOMAINS: [&str; 1] = ["@lullaby.local"];

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeletionOtpStartRequest {
    /// Always `account`.
    pub scope: String,
    /// Always `request`.
    pub action: String,
    /// Optional "sms" or "email". Without it, SMS is used when the account
    /// has a verified phone, otherwise email.
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeletionOtpStartResponse {
    pub challenge_id: String,
    /// "sms" or "email"
    pub channel: &'static str,
    /// Masked phone or email the code went to.
    pub destination_hint: String,
    /// Kept for clients built before email codes; same as destination_hint.
    pub phone_hint: String,
    /// The other verified channel this account could use, if any.
    pub other_channel: Option<&'static str>,
    pub expires_in: u64,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeletionOtpVerifyRequest {
    pub code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeletionOtpVerifyResponse {
    pub proof_token: String,
    pub scope: String,
    pub action: String,
    pub expires_in: u64,
}

#[utoipa::path(
    post,
    path = "/v1/security/deletion-otp",
    tag = "Account deletion",
    operation_id = "start_deletion_otp",
    request_body = DeletionOtpStartRequest,
    responses(
        (status = 200, description = "Success", body = DeletionOtpStartResponse),
        (status = 201, description = "Success", body = DeletionOtpStartResponse),
        (status = 400, description = "Bad request", body = crate::openapi::CodedError),
        (status = 401, description = "Unauthorized", body = crate::openapi::CodedError),
        (status = 409, description = "Conflict", body = crate::openapi::CodedError),
        (status = 428, description = "Precondition required", body = crate::openapi::CodedError),
        (status = 429, description = "Too many requests", body = crate::openapi::CodedError),
        (status = 503, description = "Unavailable", body = crate::openapi::CodedError)
    ),
    security(("bearer" = []))
)]
pub async fn start_deletion_otp(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Json(request): Json<DeletionOtpStartRequest>,
) -> Result<(StatusCode, Json<DeletionOtpStartResponse>), CodedError> {
    reject_impersonation(&claims)?;
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let (scope, action) = validate_scope_action(&request.scope, &request.action)?;
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|_| CodedError::unavailable())?
        .filter(|user| user.status == lullaby_common::UserStatus::Active)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "account_disabled"))?;
    let (phone, email) = verified_contacts(&user);
    let wants_email = match request.channel.as_deref() {
        None => phone.is_none(),
        Some("sms") => false,
        Some("email") => true,
        Some(_) => return Err(CodedError::invalid_request()),
    };
    let (channel, other_channel) = match (wants_email, &phone, &email) {
        (false, Some(_), _) => ("sms", email.as_ref().map(|_| "email")),
        (true, _, Some(_)) => ("email", phone.as_ref().map(|_| "sms")),
        (_, None, None) => {
            return Err(error(
                StatusCode::PRECONDITION_REQUIRED,
                "verified_contact_required",
            ))
        }
        (false, None, Some(_)) => {
            return Err(error(
                StatusCode::PRECONDITION_REQUIRED,
                "verified_phone_required",
            ))
        }
        (true, Some(_), None) => {
            return Err(error(
                StatusCode::PRECONDITION_REQUIRED,
                "verified_email_required",
            ))
        }
    };
    let sending_email = channel == "email";
    // Test mode's fixed SMS code only for an account the code alone would sign in to
    // (`test_mode::reauth_may_use_test_code`); with it, SMS may be off, as at sign-in. The email
    // deletion code is this route's own and always real.
    let sms_test_mode = match (&phone, sending_email) {
        (Some(p), false) => {
            super::test_mode::reauth_may_use_test_code(&state, &user, p, true).await
        }
        _ => false,
    };
    if sending_email && !state.email_service.is_enabled()
        || !sending_email && !state.sms_service.is_enabled() && !sms_test_mode
    {
        return Err(CodedError::unavailable());
    }

    let challenge_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS as i64);
    let email_code = sending_email.then(generate_code);
    let destination = match (&email_code, &phone, &email) {
        (Some(code), _, Some(email)) => DeletionOtpDestination::Email {
            email: email.clone(),
            code_hash: code_digest(challenge_id, code),
        },
        (None, Some(phone), _) => DeletionOtpDestination::Sms {
            phone_e164: phone.clone(),
        },
        _ => return Err(CodedError::unavailable()),
    };
    let destination_value = match &destination {
        DeletionOtpDestination::Sms { phone_e164 } => phone_e164.clone(),
        DeletionOtpDestination::Email { email, .. } => email.clone(),
    };
    let reservation = state
        .storage
        .account_deletion()
        .reserve_otp_challenge(
            challenge_id,
            user_id,
            session_id,
            scope,
            action,
            &destination,
            &digest(&destination_value),
            &digest(&idempotency_key),
            expires_at,
        )
        .await
        .map_err(|_| CodedError::unavailable())?;

    match reservation {
        OtpReservation::RateLimited => {
            return Err(CodedError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many requests. Try again later.",
            )
            .retry_after(60))
        }
        OtpReservation::InProgress => return Err(CodedError::new(
            StatusCode::CONFLICT,
            "challenge_in_progress",
            "This OTP request is still being sent. Retry with the same idempotency key shortly.",
        )),
        OtpReservation::Conflict => {
            return Err(CodedError::new(
                StatusCode::CONFLICT,
                "idempotency_key_conflict",
                "This idempotency key belongs to a different request. Start with a new key.",
            ))
        }
        OtpReservation::RestartWithNewKey => {
            return Err(CodedError::new(
                StatusCode::CONFLICT,
                "new_idempotency_key_required",
                "This OTP request is no longer active. Start a new request with a new idempotency key.",
            ));
        }
        OtpReservation::Existing(existing) => {
            return Ok((
                StatusCode::OK,
                Json(start_response(&existing, other_channel)),
            ))
        }
        OtpReservation::Reserved(_) => {}
    }

    if let DeletionOtpDestination::Sms { phone_e164 } = &destination {
        if let Err(refusal) = crate::protection::admit_sms(&state, phone_e164).await {
            let _ = state
                .storage
                .account_deletion()
                .finish_otp_delivery(challenge_id, None)
                .await;
            return Err(match refusal.error_code() {
                ErrorCode::RateLimited => CodedError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "Too many requests. Try again later.",
                )
                .retry_after(60),
                _ => CodedError::unavailable(),
            });
        }
    }
    let delivered = match (&destination, email_code) {
        (DeletionOtpDestination::Sms { phone_e164 }, _) => state
            .sms_service
            .send_otp_with_test_mode(
                phone_e164,
                OtpAction::Verify,
                CHALLENGE_TTL_SECS,
                sms_test_mode,
            )
            .await
            .map(|pending| pending.request_id.to_string())
            .ok(),
        (DeletionOtpDestination::Email { email, .. }, Some(code)) => state
            .email_service
            .send(
                email,
                user.name.as_deref(),
                EmailTemplate::AccountDeletionCode {
                    user_name: user.name.clone(),
                    code,
                    expires_in_minutes: (CHALLENGE_TTL_SECS / 60) as u32,
                },
            )
            .await
            // Email has no provider-side code; the challenge id marks delivery.
            .map(|_| format!("email:{challenge_id}"))
            .ok(),
        (DeletionOtpDestination::Email { .. }, None) => None,
    };
    let Some(provider_request_id) = delivered else {
        let _ = state
            .storage
            .account_deletion()
            .finish_otp_delivery(challenge_id, None)
            .await;
        return Err(CodedError::unavailable());
    };
    if let DeletionOtpDestination::Sms { phone_e164 } = &destination {
        if sms_test_mode {
            super::test_mode::audit_sms_use(
                &state,
                Some(&headers),
                phone_e164,
                "account_deletion",
                "send",
            )
            .await;
        }
    }
    if !state
        .storage
        .account_deletion()
        .finish_otp_delivery(challenge_id, Some(&provider_request_id))
        .await
        .map_err(|_| CodedError::unavailable())?
    {
        return Err(CodedError::unavailable());
    }

    let hint = mask_destination(&destination_value);
    Ok((
        StatusCode::CREATED,
        Json(DeletionOtpStartResponse {
            challenge_id: challenge_id.to_string(),
            channel,
            destination_hint: hint.clone(),
            phone_hint: hint,
            other_channel,
            expires_in: CHALLENGE_TTL_SECS,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/security/deletion-otp/{challenge_id}/verify",
    tag = "Account deletion",
    operation_id = "verify_deletion_otp",
    request_body = DeletionOtpVerifyRequest,
    params(("challenge_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = DeletionOtpVerifyResponse),
        (status = 400, description = "Bad request", body = crate::openapi::CodedError),
        (status = 401, description = "Unauthorized", body = crate::openapi::CodedError),
        (status = 503, description = "Unavailable", body = crate::openapi::CodedError)
    ),
    security(("bearer" = []))
)]
pub async fn verify_deletion_otp(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(challenge_id): Path<String>,
    Json(request): Json<DeletionOtpVerifyRequest>,
) -> Result<Json<DeletionOtpVerifyResponse>, CodedError> {
    reject_impersonation(&claims)?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let challenge_id = Uuid::parse_str(&challenge_id).map_err(|_| CodedError::invalid_request())?;
    if !(4..=10).contains(&request.code.len())
        || !request.code.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_code"));
    }
    let challenge = state
        .storage
        .account_deletion()
        .begin_otp_verification(challenge_id, user_id, session_id)
        .await
        .map_err(|_| CodedError::unavailable())?
        .ok_or_else(CodedError::invalid_grant)?;
    let verified = match challenge.channel.as_str() {
        "email" => {
            let stored = challenge
                .code_hash
                .as_deref()
                .ok_or_else(CodedError::invalid_grant)?;
            constant_time_eq(
                stored.as_bytes(),
                code_digest(challenge.id, &request.code).as_bytes(),
            )
        }
        _ => {
            let provider_request_id = challenge
                .provider_request_id
                .as_deref()
                .ok_or_else(CodedError::invalid_grant)?;
            let phone = challenge
                .phone_e164
                .as_deref()
                .ok_or_else(CodedError::invalid_grant)?;
            let check = state
                .sms_service
                .verify_otp_checked(
                    provider_request_id,
                    phone,
                    &request.code,
                    &[OtpAction::Verify],
                )
                .await
                .map_err(|_| CodedError::invalid_grant())?;
            if check.test_mode {
                super::test_mode::audit_sms_use(&state, None, phone, "account_deletion", "verify")
                    .await;
            }
            check.verified
        }
    };
    if !verified {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid_code"));
    }

    let proof = opaque("dpr_");
    let proof_hash = digest(&proof);
    let stored = state
        .storage
        .account_deletion()
        .issue_proof(
            challenge.id,
            user_id,
            session_id,
            &proof_hash,
            Utc::now() + Duration::seconds(PROOF_TTL_SECS as i64),
        )
        .await
        .map_err(|_| CodedError::unavailable())?;
    if !stored {
        return Err(CodedError::invalid_grant());
    }
    Ok(Json(DeletionOtpVerifyResponse {
        proof_token: proof,
        scope: challenge.scope,
        action: challenge.action,
        expires_in: PROOF_TTL_SECS,
    }))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeletionMethodsResponse {
    /// The account has a password and can confirm by re-entering it.
    pub password: bool,
    /// Masked verified phone, if a code can go by SMS.
    pub sms_hint: Option<String>,
    /// Masked verified email, if a code can go by email.
    pub email_hint: Option<String>,
}

/// Which ways this account can confirm a deletion, so the client shows the
/// right first step without sending anything.
#[utoipa::path(
    get,
    path = "/v1/security/deletion-methods",
    tag = "Account deletion",
    operation_id = "deletion_methods",
    responses(
        (status = 200, description = "Success", body = DeletionMethodsResponse),
        (status = 401, description = "Refused", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn deletion_methods(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<DeletionMethodsResponse>, CodedError> {
    reject_impersonation(&claims)?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let user = active_user(&state, user_id).await?;
    let (phone, email) = verified_contacts(&user);
    let sms_test_mode = match &phone {
        Some(p) if super::test_mode::reauth_may_use_test_code(&state, &user, p, true).await => {
            Some(p.clone())
        }
        _ => None,
    };
    Ok(Json(DeletionMethodsResponse {
        password: user.has_password(),
        sms_hint: phone
            .filter(|p| state.sms_service.is_enabled() || sms_test_mode.as_ref() == Some(p))
            .as_deref()
            .map(mask_phone),
        email_hint: email
            .filter(|_| state.email_service.is_enabled())
            .as_deref()
            .map(mask_destination),
    }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeletionPasswordRequest {
    /// Always `account`.
    pub scope: String,
    /// Always `request`.
    pub action: String,
    pub password: String,
}

/// Confirms a deletion request or cancellation by re-entering the account
/// password. Returns the same single-use, session-bound proof as a code.
#[utoipa::path(
    post,
    path = "/v1/security/deletion-password",
    tag = "Account deletion",
    operation_id = "verify_deletion_password",
    request_body = DeletionPasswordRequest,
    responses(
        (status = 200, description = "Success", body = DeletionOtpVerifyResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::CodedError),
        (status = 428, description = "Precondition required", body = crate::openapi::CodedError),
        (status = 429, description = "Too many requests", body = crate::openapi::CodedError),
        (status = 503, description = "Unavailable", body = crate::openapi::CodedError)
    ),
    security(("bearer" = []))
)]
pub async fn verify_deletion_password(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(request): Json<DeletionPasswordRequest>,
) -> Result<Json<DeletionOtpVerifyResponse>, CodedError> {
    reject_impersonation(&claims)?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let (scope, action) = validate_scope_action(&request.scope, &request.action)?;
    let user = active_user(&state, user_id).await?;
    if !user.has_password() {
        return Err(error(StatusCode::PRECONDITION_REQUIRED, "password_not_set"));
    }
    if request.password.is_empty() || request.password.len() > 1024 {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid_password"));
    }
    let attempt_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS as i64);
    let recorded = state
        .storage
        .account_deletion()
        .record_password_attempt(
            attempt_id,
            user_id,
            session_id,
            scope,
            action,
            &digest(&format!("password:{user_id}")),
            expires_at,
        )
        .await
        .map_err(|_| CodedError::unavailable())?;
    if recorded.is_none() {
        return Err(CodedError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many tries. Wait 15 minutes, or confirm with a code instead.",
        )
        .retry_after(900));
    }
    let matches = PasswordService::verify_async(request.password, user.password_hash.clone())
        .await
        .map_err(|_| CodedError::unavailable())?;
    if !matches {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid_password"));
    }
    let proof = opaque("dpr_");
    let stored = state
        .storage
        .account_deletion()
        .issue_proof(
            attempt_id,
            user_id,
            session_id,
            &digest(&proof),
            Utc::now() + Duration::seconds(PROOF_TTL_SECS as i64),
        )
        .await
        .map_err(|_| CodedError::unavailable())?;
    if !stored {
        return Err(CodedError::invalid_grant());
    }
    Ok(Json(DeletionOtpVerifyResponse {
        proof_token: proof,
        scope: scope.to_string(),
        action: action.to_string(),
        expires_in: PROOF_TTL_SECS,
    }))
}

/// `DELETE /account`. `Debug` hides the proof.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct DeleteAccountRequest {
    /// The proof from `/v1/security/deletion-otp/{challenge_id}/verify` or
    /// `/v1/security/deletion-password` (scope `account`, action `request`).
    pub proof_token: String,
}

impl std::fmt::Debug for DeleteAccountRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeleteAccountRequest")
            .field("proof_token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeleteAccountResponse {
    /// The erasure job that ran.
    pub erasure_job_id: Uuid,
    /// The erasure proof (what was erased, when, and its hash), as
    /// `GET /internal/users/{user_id}/erasure` returns it.
    #[schema(value_type = Object)]
    pub proof: serde_json::Value,
}

/// Longest proof token accepted (`dpr_` and 43 characters of base64url).
const MAX_PROOF_LEN: usize = 128;

/// Delete the signed-in account, now, with a deletion proof.
///
/// The proof is spent first (single use, bound to this session and to the phone, email or
/// password that produced it), then the account is erased by the erasure engine: its sign-in
/// methods, sessions and personal data go, the `users` row becomes a tombstone, and the erasure
/// proof is stored and returned. A refusal (`admin_account`, `organization_owner`) changes nothing
/// but the spent proof; ask for a new one once the cause is gone.
#[utoipa::path(
    delete,
    path = "/account",
    tag = "Account deletion",
    operation_id = "delete_account",
    request_body = DeleteAccountRequest,
    responses(
        (status = 200, description = "The account was erased", body = DeleteAccountResponse),
        (status = 400, description = "Bad request", body = crate::openapi::CodedError),
        (status = 401, description = "The proof is invalid, used or expired", body = crate::openapi::CodedError),
        (status = 403, description = "Impersonation", body = crate::openapi::CodedError),
        (status = 409, description = "This account cannot be deleted by its owner (`admin_account`, `organization_owner`)", body = crate::openapi::CodedError),
        (status = 428, description = "The token has no session", body = crate::openapi::CodedError),
        (status = 503, description = "Unavailable", body = crate::openapi::CodedError)
    ),
    security(("bearer" = []))
)]
pub async fn delete_account(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Json(request): Json<DeleteAccountRequest>,
) -> Result<Json<DeleteAccountResponse>, CodedError> {
    reject_impersonation(&claims)?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    if request.proof_token.is_empty() || request.proof_token.len() > MAX_PROOF_LEN {
        return Err(CodedError::invalid_grant());
    }
    let proof_hash = digest(&request.proof_token);
    let spent = state
        .storage
        .account_deletion()
        .consume_proof(
            &proof_hash,
            user_id,
            session_id,
            SCOPE_ACCOUNT,
            ACTION_REQUEST,
        )
        .await
        .map_err(|_| CodedError::unavailable())?;
    if !spent {
        return Err(CodedError::invalid_grant());
    }

    // One erasure per proof: the key is the spent proof's hash.
    let outcome = state
        .storage
        .erasure()
        .erase_on_request(
            user_id,
            ErasureReason::UserRequest,
            &format!("self:{proof_hash}"),
            Utc::now(),
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, %user_id, "self-service erasure failed");
            CodedError::unavailable()
        })?;
    let done = match outcome {
        RequestOutcome::Erased(done) => {
            let event = AuditEvent::new(key::USER_DELETED)
                .actor(AuditActor::user(user_id))
                .target(AuditTarget::new("user", user_id))
                .metadata(serde_json::json!({
                    "reason": ErasureReason::UserRequest.as_str(),
                    "erasure_job_id": done.job_id,
                    "proof_hash": done.proof_hash(),
                    "requested_via": "self",
                }));
            let event = super::console_audit::with_request(event, &headers);
            // The erasure is committed; a lost audit write is logged, not answered as an error.
            if let Err(e) = state.storage.audit().record_event(&event).await {
                tracing::error!(error = %e, %user_id, erasure_job_id = %done.job_id, "Failed to write User.Deleted audit event");
            }
            tracing::info!(%user_id, erasure_job_id = %done.job_id, "account erased by its owner");
            done
        }
        RequestOutcome::AlreadyErased(done) => done,
        RequestOutcome::NotFound => {
            return Err(error(StatusCode::UNAUTHORIZED, "account_disabled"))
        }
        RequestOutcome::NotEligible { reason } => {
            tracing::info!(%user_id, reason, "self-service erasure refused");
            return Err(not_eligible(reason));
        }
        RequestOutcome::KeyConflict => {
            tracing::error!(%user_id, "self-service erasure key belongs to another account");
            return Err(CodedError::unavailable());
        }
    };
    Ok(Json(DeleteAccountResponse {
        erasure_job_id: done.job_id,
        proof: done.proof,
    }))
}

/// Why the erasure engine refused a deletion its owner asked for.
fn not_eligible(reason: &str) -> CodedError {
    match reason {
        "admin_account" => CodedError::new(
            StatusCode::CONFLICT,
            "admin_account",
            "A staff account cannot delete itself. Ask another administrator.",
        ),
        "organization_owner" => CodedError::new(
            StatusCode::CONFLICT,
            "organization_owner",
            "Transfer or delete the organizations you own first.",
        ),
        _ => CodedError::new(
            StatusCode::CONFLICT,
            "not_eligible",
            "This account cannot be deleted right now.",
        ),
    }
}

async fn active_user(state: &AppState, user_id: Uuid) -> Result<lullaby_common::User, CodedError> {
    state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|_| CodedError::unavailable())?
        .filter(|user| user.status == lullaby_common::UserStatus::Active)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "account_disabled"))
}

/// The verified phone and real verified email a code could go to.
fn verified_contacts(user: &lullaby_common::User) -> (Option<String>, Option<String>) {
    let phone = user
        .phone
        .as_deref()
        .filter(|phone| user.phone_verified && valid_verified_phone(phone))
        .map(str::to_string);
    let email = Some(user.email.trim().to_lowercase()).filter(|email| {
        user.email_verified
            && email.contains('@')
            && !PLACEHOLDER_EMAIL_DOMAINS
                .iter()
                .any(|domain| email.ends_with(domain))
    });
    (phone, email)
}

fn reject_impersonation(claims: &Claims) -> Result<(), CodedError> {
    if claims.act.is_some() || claims.impersonator_id.is_some() {
        return Err(error(StatusCode::FORBIDDEN, "impersonation_not_allowed"));
    }
    Ok(())
}

async fn ensure_live_session(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
) -> Result<(), CodedError> {
    let session = state
        .storage
        .sessions()
        .get(session_id)
        .await
        .map_err(|_| CodedError::unavailable())?
        .filter(|session| {
            session.user_id == user_id && !session.is_revoked && session.expires_at > Utc::now()
        })
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "session_invalid"))?;
    let _ = session;
    Ok(())
}

fn start_response(
    challenge: &DeletionOtpChallenge,
    other_channel: Option<&'static str>,
) -> DeletionOtpStartResponse {
    let destination = challenge
        .email
        .as_deref()
        .or(challenge.phone_e164.as_deref())
        .unwrap_or_default();
    let hint = mask_destination(destination);
    DeletionOtpStartResponse {
        challenge_id: challenge.id.to_string(),
        channel: if challenge.channel == "email" {
            "email"
        } else {
            "sms"
        },
        destination_hint: hint.clone(),
        phone_hint: hint,
        other_channel,
        expires_in: challenge
            .expires_at
            .signed_duration_since(Utc::now())
            .num_seconds()
            .max(0) as u64,
    }
}

fn subject(claims: &Claims) -> Result<Uuid, CodedError> {
    Uuid::parse_str(&claims.sub).map_err(|_| CodedError::invalid_request())
}

fn session_id(claims: &Claims) -> Result<Uuid, CodedError> {
    claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| {
            error(
                StatusCode::PRECONDITION_REQUIRED,
                "session_binding_required",
            )
        })
}

/// What a deletion proof confirms: deleting the whole account (`DELETE /account`). The only
/// scope and action there are; the fields stay on the wire so a proof names what it is for.
const SCOPE_ACCOUNT: &str = "account";
const ACTION_REQUEST: &str = "request";

fn validate_scope_action(
    scope: &str,
    action: &str,
) -> Result<(&'static str, &'static str), CodedError> {
    if scope != SCOPE_ACCOUNT || action != ACTION_REQUEST {
        return Err(CodedError::invalid_request());
    }
    Ok((SCOPE_ACCOUNT, ACTION_REQUEST))
}

fn valid_verified_phone(phone: &str) -> bool {
    phone.starts_with('+')
        && (8..=16).contains(&phone.len())
        && phone[1..].bytes().all(|byte| byte.is_ascii_digit())
}

fn mask_phone(phone: &str) -> String {
    let visible = phone
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect::<String>();
    format!("••••{visible}")
}

/// "c••••@gmail.com" for emails, "••••1234" for phones.
fn mask_destination(value: &str) -> String {
    match value.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().map(String::from).unwrap_or_default();
            format!("{first}••••@{domain}")
        }
        None => mask_phone(value),
    }
}

fn generate_code() -> String {
    use rand::Rng;
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000u32))
}

/// Salted with the challenge id so equal codes never share a hash.
fn code_digest(challenge_id: Uuid, code: &str) -> String {
    digest(&format!("deletion-email-code:{challenge_id}:{code}"))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn digest(value: &str) -> String {
    JwtService::hash_refresh_token(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_email_and_phone() {
        assert_eq!(mask_destination("chakra@gmail.com"), "c••••@gmail.com");
        assert_eq!(mask_destination("+919876543210"), "••••3210");
    }

    #[test]
    fn email_codes_are_six_digits_and_salted() {
        let code = generate_code();
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert_ne!(code_digest(a, "123456"), code_digest(b, "123456"));
        assert!(constant_time_eq(
            code_digest(a, "123456").as_bytes(),
            code_digest(a, "123456").as_bytes()
        ));
        assert!(!constant_time_eq(
            code_digest(a, "123456").as_bytes(),
            code_digest(a, "123457").as_bytes()
        ));
    }

    #[test]
    fn only_the_whole_account_can_be_confirmed() {
        assert_eq!(
            validate_scope_action("account", "request").ok(),
            Some(("account", "request"))
        );
        for (scope, action) in [
            ("account", "cancel"),
            ("health", "request"),
            ("family", "request"),
            ("everything", "request"),
        ] {
            assert!(
                validate_scope_action(scope, action).is_err(),
                "{scope} {action}"
            );
        }
    }
}
