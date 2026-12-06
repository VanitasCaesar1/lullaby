//! Attach a verified phone number to the **authenticated** account.
//!
//! Used after social (Google/Apple) sign-in, where the account has no phone but an app may
//! want a verified number. Distinct from `/otp/*`
//! (which is login/registration by phone) — these endpoints attach the phone to
//! the *current* user and never create or switch accounts.
//!
//! Re-authentication: the phone is a sign-in identifier, so replacing it is an account-takeover
//! step. Ownership is proved with `reauth::require_reauth` (the current password, or for a
//! passwordless account a code sent to its verified phone, else verified email, by
//! `POST /account/reauth/otp`). The proof is spent **once per attach**:
//! - `send` requires it only when the account already has a phone (changing a number); a success
//!   leaves a short-lived receipt bound to the user and the new number;
//! - `verify` accepts that receipt, or else requires the proof itself (first phone of an account
//!   that has a password or a verified email).
//!
//! An account with no password, no verified phone and no verified email has nothing to prove
//! with, so it attaches without proof. A verified phone credential row counts as a phone even
//! when `users.phone` is empty. `send` is also capped per user (5 per 10 minutes, fail closed) so
//! a signed-in account cannot spam or probe numbers.
//!
//! Collision policy: a phone that is a **verified** credential (or the legacy `users.phone`) of a
//! different account is refused with the same fixed `400` as any other unusable number, so a
//! signed-in caller learns nothing about who owns a number. We never merge (medical-record
//! safety). On success the old phone credential is detached, the change is audited and the
//! `users` row follows; any failure along the way is an error, not a silent skip.

use crate::protection;
use axum::{extract::State, Extension, Json};
use chrono::Utc;
use lullaby_common::factor::{AttachProof, PhoneAttachment};
use lullaby_common::{AuditAction, AuditLog, Credential, CredentialType, OtpAction, User};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::reauth::{can_reauth, require_reauth, ReauthMethod, ReauthProof};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// Temp-data prefix of the receipt a successful proof at `send` leaves for `verify`.
const RECEIPT_PREFIX: &str = "phone_attach_proof:";
/// `send` calls allowed per user per window.
const SEND_CAP_PREFIX: &str = "phone_attach_send:";
const SEND_CAP_WINDOW_SECS: u64 = 600;
const SEND_CAP_MAX: u64 = 5;

/// Fixed `400` text for a phone that cannot be used (invalid for this flow, or owned elsewhere).
/// Deliberately the same for every cause so it cannot be used to probe numbers.
pub(crate) const PHONE_UNUSABLE: &str =
    "We could not use that phone number. Check it and try again.";

// ============================================================================
// Shared checks
// ============================================================================

/// The signed-in, active user.
async fn load_user(state: &AppState, user_id: Uuid) -> Result<User, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;
    super::ensure_user_active(user)
}

/// The account as the proof check sees it, and whether it already has a phone.
struct AttachContext {
    /// The user, with a verified phone *credential* promoted onto `phone` when `users.phone` is
    /// empty or unverified, so the OTP channel choice sees it.
    subject: User,
    has_phone: bool,
}

async fn attach_context(state: &AppState, user: &User) -> Result<AttachContext, ApiError> {
    let phones: Vec<Credential> = state
        .storage
        .credentials()
        .list_by_user(user.id)
        .await?
        .into_iter()
        .filter(|c| c.credential_type == CredentialType::Phone)
        .collect();
    let column = user.phone.as_deref().is_some_and(|p| !p.trim().is_empty());
    let mut subject = user.clone();
    if !(column && user.phone_verified) {
        if let Some(cred) = phones.iter().find(|c| c.is_verified) {
            subject.phone = Some(cred.identifier_normalized.clone());
            subject.phone_verified = true;
        }
    }
    Ok(AttachContext {
        subject,
        has_phone: column || !phones.is_empty(),
    })
}

/// Proof that the caller owns the account, unless it has nothing to prove with (no password, no
/// verified phone, no verified email). Returns how it was proved, for the phone's provenance:
/// a password, a code to a phone, a code to the mailbox, or nothing.
async fn authorize_attach(
    state: &AppState,
    ctx: &AttachContext,
    proof: &ReauthProof,
) -> Result<AttachProof, ApiError> {
    if !can_reauth(&ctx.subject) {
        return Ok(AttachProof::None);
    }
    Ok(match require_reauth(state, &ctx.subject, proof).await? {
        ReauthMethod::Password => AttachProof::Password,
        ReauthMethod::PhoneOtp => AttachProof::Phone,
        ReauthMethod::EmailOtp => AttachProof::Email,
    })
}

fn receipt_key(user_id: Uuid) -> String {
    format!("{RECEIPT_PREFIX}{user_id}")
}

/// The receipt `send` leaves: how the caller proved it, then the phone. (A receipt written
/// before provenance existed is the bare phone: it proves the same, but not by what, so it reads
/// back as no proof.)
fn receipt_value(proof: AttachProof, phone: &str) -> String {
    format!("{}:{phone}", proof.as_str())
}

/// How the receipt proved it, when it is for `phone`.
fn receipt_proof(receipt: Option<&str>, phone: &str) -> Option<AttachProof> {
    let receipt = receipt?;
    if receipt == phone {
        return Some(AttachProof::None);
    }
    let (proof, for_phone) = receipt.split_once(':')?;
    (for_phone == phone).then(|| proof.parse().ok()).flatten()
}

/// Per-user cap on `send`: atomic counter in the cache. No cache, or a cache error, is `503`:
/// the cap must never silently stop.
async fn count_send(state: &AppState, user_id: Uuid) -> Result<(), ApiError> {
    let key = format!("{SEND_CAP_PREFIX}{user_id}");
    match state.cache.incr_with_ttl(&key, SEND_CAP_WINDOW_SECS).await {
        Ok(Some(n)) if n <= SEND_CAP_MAX => Ok(()),
        Ok(Some(_)) => Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many requests. Please wait a few minutes.",
        )
        .with_retry_after(SEND_CAP_WINDOW_SECS)),
        Ok(None) | Err(_) => {
            tracing::error!(user_id = %user_id, "phone attach send cap unavailable");
            Err(ApiError::from_code(
                ErrorCode::RateLimitUnavailable,
                "Phone verification is temporarily unavailable. Try again shortly.",
            ))
        }
    }
}

/// Whether `phone` already belongs to another account: a verified credential, or the legacy
/// `users.phone` column. A store error is an error, never "free".
async fn phone_taken_elsewhere(
    state: &AppState,
    user_id: Uuid,
    phone: &str,
) -> Result<bool, ApiError> {
    if let Some(existing) = state
        .storage
        .credentials()
        .find_by_identifier(CredentialType::Phone, phone)
        .await?
    {
        if existing.is_verified && existing.user_id != user_id {
            return Ok(true);
        }
    }
    Ok(state
        .storage
        .users()
        .get_by_phone(phone)
        .await?
        .is_some_and(|other| other.id != user_id))
}

// ============================================================================
// POST /phone/attach/send
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PhoneAttachSendRequest {
    /// Phone number in E.164 format (e.g. +14155552671).
    pub phone: String,
    /// Proof of account ownership (see the module docs).
    #[serde(flatten)]
    pub reauth: ReauthProof,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PhoneAttachSendResponse {
    pub request_id: String,
    pub message: String,
}

/// Send an OTP to a phone the authenticated user wants to attach.
///
/// Proof of ownership is required here only when the account already has a phone (it is being
/// changed); otherwise `verify` asks for it. Capped at 5 sends per user per 10 minutes.
///
/// # Errors
/// - `400` invalid phone, a phone owned by another account, or no proof sent
/// - `401` wrong proof
/// - `403` the account has no way to prove ownership
/// - `429` too many sends
/// - `503` SMS or the send cap not available
#[utoipa::path(
    post,
    path = "/phone/attach/send",
    tag = "Account",
    operation_id = "phone_attach_send",
    request_body = PhoneAttachSendRequest,
    responses(
        (status = 200, description = "Success", body = PhoneAttachSendResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 502, description = "Bad gateway", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn phone_attach_send(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<PhoneAttachSendRequest>,
) -> Result<Json<PhoneAttachSendResponse>, ApiError> {
    let phone = super::otp::phone_input(&req.phone);
    if !phone.starts_with('+') || !is_valid_phone(&phone) {
        return Err(bad(
            ErrorCode::InvalidPhoneNumber,
            "Enter a valid phone number in E.164 format (+14155552671)",
        ));
    }

    let user = load_user(&state, user_id).await?;

    // Changing a number needs proof now; a first phone is proved at `verify`. A success leaves
    // a receipt so `verify` does not spend a second code.
    let ctx = attach_context(&state, &user).await?;
    if ctx.has_phone {
        let proof = authorize_attach(&state, &ctx, &req.reauth).await?;
        if can_reauth(&ctx.subject) {
            state
                .storage
                .sessions()
                .store_temp(
                    &receipt_key(user_id),
                    &receipt_value(proof, &phone),
                    state.config.security.otp_ttl_secs,
                )
                .await?;
        }
    }

    // A test-mode number gets the fixed code, with SMS off too, as at sign-in. This code proves
    // the new number, not the account (the re-auth proof above does that), so the number's
    // pattern decides.
    let test_mode = state.sms_service.in_test_mode(&phone);
    if !state.sms_service.is_enabled() && !test_mode {
        return Err(ApiError::from_code(
            ErrorCode::PhoneNotConfigured,
            "Phone authentication is not configured",
        ));
    }

    // The destination policy depends on the number alone, so it tells nothing about accounts.
    protection::check_sms_destination(&state, &phone)?;

    // Before any lookup that distinguishes numbers, so probing is bounded.
    count_send(&state, user_id).await?;

    if phone_taken_elsewhere(&state, user_id, &phone).await? {
        return Err(bad(ErrorCode::PhoneNumberRejected, PHONE_UNUSABLE));
    }

    // Rate-limit per phone (10 / 5 min).
    let key = format!("phone_attach:{}", phone);
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&key, 300, 10)
        .await
        .map_err(ApiError::internal_from)?;
    if !allowed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many requests. Please wait a few minutes.",
        )
        .with_retry_after(300));
    }
    protection::admit_sms(&state, &phone).await?;
    match state
        .sms_service
        .send_otp_with_test_mode(
            &phone,
            OtpAction::Verify,
            state.config.security.otp_ttl_secs,
            test_mode,
        )
        .await
    {
        Ok(pending) => {
            if pending.test_mode {
                super::test_mode::audit_sms_use(&state, None, &phone, "phone_attach", "send").await;
            }
            Ok(Json(PhoneAttachSendResponse {
                request_id: pending.request_id.to_string(),
                message: "OTP sent".into(),
            }))
        }
        Err(e) => {
            tracing::error!(user_id = %user_id, "phone attach OTP send failed: {}", e);
            Err(ApiError::from_code(
                ErrorCode::OtpSendFailed,
                "Failed to send OTP. Please try again.",
            ))
        }
    }
}

// ============================================================================
// POST /phone/attach/verify
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PhoneAttachVerifyRequest {
    pub phone: String,
    /// The code sent to the **new** phone.
    pub code: String,
    /// Proof of account ownership (see the module docs). Its `otp` is the re-auth code, not
    /// `code`.
    #[serde(flatten)]
    pub reauth: ReauthProof,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PhoneAttachVerifyResponse {
    pub phone: String,
    pub phone_verified: bool,
}

/// Verify the OTP and attach the phone (verified) to the current account.
///
/// Requires proof of ownership unless `send` already took it for this number (receipt), or the
/// account has nothing to prove with.
///
/// # Errors
/// - `400` invalid phone, a phone owned by another account, or no proof sent
/// - `401` invalid/expired OTP, or wrong proof
/// - `403` the account has no way to prove ownership
#[utoipa::path(
    post,
    path = "/phone/attach/verify",
    tag = "Account",
    operation_id = "phone_attach_verify",
    request_body = PhoneAttachVerifyRequest,
    responses(
        (status = 200, description = "Success", body = PhoneAttachVerifyResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn phone_attach_verify(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<lullaby_core::Claims>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PhoneAttachVerifyRequest>,
) -> Result<Json<PhoneAttachVerifyResponse>, ApiError> {
    let phone = super::otp::phone_input(&req.phone);
    if !phone.starts_with('+') || !is_valid_phone(&phone) {
        return Err(bad(ErrorCode::InvalidPhoneNumber, "Invalid phone number"));
    }

    let user = load_user(&state, user_id).await?;
    let ctx = attach_context(&state, &user).await?;
    let receipt = state
        .storage
        .sessions()
        .get_temp(&receipt_key(user_id))
        .await?;
    let from_receipt = receipt_proof(receipt.as_deref(), &phone);
    let proved_at_send = from_receipt.is_some();
    let proof = match from_receipt {
        Some(proof) => proof,
        None => authorize_attach(&state, &ctx, &req.reauth).await?,
    };

    // Re-check collision at verify time, before the code is spent.
    if phone_taken_elsewhere(&state, user_id, &phone).await? {
        return Err(bad(ErrorCode::PhoneNumberRejected, PHONE_UNUSABLE));
    }

    // Verify the OTP.
    let request_id = match state.sms_service.find_pending_by_phone(&phone).await {
        Some(p) => p.request_id.to_string(),
        None => {
            return Err(ApiError::from_code(
                ErrorCode::OtpNotFound,
                "No pending OTP for this number. Request a new code.",
            ));
        }
    };
    let check = state
        .sms_service
        .verify_otp_checked(&request_id, &phone, &req.code, &[OtpAction::Verify])
        .await
        .map_err(|e| {
            tracing::warn!(user_id = %user_id, error = %e, "OTP verification failed during phone attach");
            super::otp::client_safe_verify_error(&e)
        })?;
    if !check.verified {
        return Err(ApiError::from_code(
            ErrorCode::InvalidCode,
            "Invalid OTP code",
        ));
    }
    if check.test_mode {
        super::test_mode::audit_sms_use(&state, Some(&headers), &phone, "phone_attach", "verify")
            .await;
    }

    let attachment = super::factor_anchor::phone_attachment(
        &state,
        claims.as_ref().map(|Extension(c)| c),
        proof,
    )
    .await;
    // The code proved the number: other accounts' unproven claims to it go (`proven_identifier`).
    super::proven_identifier::release_unproven_claims(
        &state,
        &headers,
        CredentialType::Phone,
        &phone,
        user_id,
    )
    .await?;
    commit_attach(&state, user, &phone, &attachment).await?;
    if proved_at_send {
        if let Err(e) = state
            .storage
            .sessions()
            .delete_temp(&receipt_key(user_id))
            .await
        {
            tracing::warn!(user_id = %user_id, error = %e, "could not delete phone attach receipt");
        }
    }

    tracing::info!(user_id = %user_id, "Phone attached + verified to account");

    Ok(Json(PhoneAttachVerifyResponse {
        phone,
        phone_verified: true,
    }))
}

/// Make `phone` the account's verified phone: create or verify its credential, point the
/// `users` row at it, detach every other phone credential and audit the change. Each step's
/// failure is returned; none is skipped. Re-running after a failure is safe (the same-user
/// credential is verified again and the old ones are detached again). `attachment` is how the
/// phone was proved; it is recorded only on a credential this creates. An existing credential of
/// the account (one added by `add_credential` and verified now) keeps the provenance it had.
pub(crate) async fn commit_attach(
    state: &AppState,
    mut user: User,
    phone: &str,
    attachment: &PhoneAttachment,
) -> Result<(), ApiError> {
    let user_id = user.id;
    let now = Utc::now();

    let mut created: Option<Uuid> = None;
    match state
        .storage
        .credentials()
        .find_by_identifier(CredentialType::Phone, phone)
        .await?
    {
        Some(cred) if cred.user_id == user_id => {
            state.storage.credentials().verify(cred.id).await?;
        }
        // Owned by someone else (a race since the check above): same fixed answer.
        Some(_) => return Err(bad(ErrorCode::PhoneNumberRejected, PHONE_UNUSABLE)),
        None => {
            let cred = Credential {
                id: Uuid::new_v4(),
                user_id,
                credential_type: CredentialType::Phone,
                identifier: phone.to_string(),
                identifier_normalized: phone.to_string(),
                is_verified: true,
                verified_at: Some(now),
                is_primary: true,
                metadata: serde_json::json!({}),
                created_at: now,
                updated_at: now,
                detached_at: None,
            };
            state
                .storage
                .credentials()
                .create_phone(&cred, attachment)
                .await?;
            created = Some(cred.id);
        }
    }

    // Reflect on the users table (legacy column + primary_identifier logic).
    let had_phone = user.phone.is_some();
    user.phone = Some(phone.to_string());
    user.phone_verified = true;
    user.updated_at = now;
    if let Err(e) = state.storage.users().update(&user).await {
        // Do not leave a verified credential the account row does not know about.
        if let Some(id) = created {
            if let Err(detach) = state.storage.credentials().detach(id).await {
                tracing::error!(user_id = %user_id, error = %detach, "could not roll back phone credential");
            }
        }
        return Err(ApiError::from(e));
    }

    // The old number must stop being a sign-in identifier.
    let credentials = state.storage.credentials().list_by_user(user_id).await?;
    for old in credentials
        .iter()
        .filter(|c| c.credential_type == CredentialType::Phone && c.identifier_normalized != phone)
    {
        state.storage.credentials().detach(old.id).await?;
    }

    let audit = AuditLog::new(user_id, AuditAction::PhoneChanged).with_details(if had_phone {
        "phone changed"
    } else {
        "phone attached"
    });
    if let Err(e) = state.storage.audit().record_audit(&audit).await {
        tracing::error!(user_id = %user_id, error = %e, "phone change audit write failed");
    }

    // A changed number is told to the account's email addresses: if someone else changed it (a
    // stolen session, a SIM swap), this is how the owner hears in time. The old number itself
    // can't be texted: the SMS service sends codes only.
    if had_phone {
        let detail = format!(
            "The phone number on your account was changed to one ending {}. If this wasn't you, \
             recover your account now from the sign-in page and tell the \
             app you use.",
            super::otp::phone_tail(phone)
        );
        super::security_alert::send_account_text(
            state,
            &user,
            "Your phone number was changed",
            &detail,
        )
        .await;
    }

    Ok(())
}

// ============================================================================
// Helpers
// ============================================================================

fn is_valid_phone(phone: &str) -> bool {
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

fn bad(code: ErrorCode, msg: &str) -> ApiError {
    ApiError::from_code(code, msg)
}

#[cfg(test)]
mod receipt_tests {
    use super::*;

    #[test]
    fn a_receipt_says_how_the_caller_proved_it_and_for_which_phone() {
        let phone = "+919876543210";
        for proof in [
            AttachProof::Password,
            AttachProof::Phone,
            AttachProof::Email,
            AttachProof::None,
        ] {
            let receipt = receipt_value(proof, phone);
            assert_eq!(receipt_proof(Some(&receipt), phone), Some(proof));
            // Not for another number.
            assert_eq!(receipt_proof(Some(&receipt), "+919876543211"), None);
        }
        assert_eq!(receipt_proof(None, phone), None);
        assert_eq!(receipt_proof(Some("password:"), phone), None);
        assert_eq!(receipt_proof(Some("nonsense:+919876543210"), phone), None);
    }

    /// A receipt written before provenance existed is the bare phone: it still spares the second
    /// code, and it reads back as no proof, so the phone it attaches never anchors.
    #[test]
    fn an_old_receipt_still_counts_and_proves_nothing() {
        let phone = "+919876543210";
        assert_eq!(receipt_proof(Some(phone), phone), Some(AttachProof::None));
        assert_eq!(receipt_proof(Some("+919876543211"), phone), None);
    }
}
