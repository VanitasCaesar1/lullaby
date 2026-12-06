//! Account merge (design §A.17 for the SSO links that leave with the donor's addresses).
//!
//! The signed-in account (survivor) absorbs another account (donor) in two calls:
//! - `POST /merge/initiate` finds the donor by a verified phone or email, stores a `pending`
//!   merge and sends a one-time code to the donor's own verified email (preferred) or verified
//!   phone, through the existing email OTP / SMS services. The code is bound to the merge id, the
//!   survivor, the donor, the channel and the address it went to (`merge_otp:{merge_id}`).
//! - `POST /merge/confirm` takes `{merge_id, otp}`. It checks the code with the service that sent
//!   it (attempt-capped, expiring, single use there), then spends the binding with one
//!   `DELETE ... RETURNING`, so a code works for one merge once and a second request with the same
//!   code is refused. Only then are the credentials moved.
//!
//! A donor that holds a console role is refused at both calls (`409`).
//!
//! The survivor re-proves itself first. A merge moves the donor's verified phone and email onto
//! the survivor, which is a way to sign in to it, so a stolen survivor token must not be enough
//! (an attacker could merge an account of their own into the victim's and sign in with it
//! afterwards). `initiate` therefore spends a fresh `account_merge` step-up proof
//! (`X-Lullaby-Step-Up`, minted by `POST /account/step-up`) bound to the survivor and to the
//! session of the token, before anything else happens. The proof may be a passkey, the
//! authenticator app or a code to the survivor's own verified phone or email, as for an email
//! change (not factor-only: the merge adds sign-in methods, it does not replace the factors, and
//! most accounts have no factor to prove with). The proof is spent on a transaction that
//! commits only when the merge is stored, so a typo in the donor's address does not burn it.
//! The code binding records the survivor's session; `confirm` is refused to any other session
//! (it needs the donor's code as well, which a token thief does not have, so it asks for no
//! second proof).
//!
//! When the merge completes the donor is set to `merged` (it can sign in no more) and its
//! sessions and stored tokens are ended.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::Utc;
use lullaby_common::{CredentialType, OtpAction};
use lullaby_core::{Claims, EmailOtpPurpose};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// The step-up purpose of starting a merge.
pub const PURPOSE: &str = "account_merge";

/// Temp-data prefix of the binding between a merge and the code sent for it.
const MERGE_OTP_PREFIX: &str = "merge_otp:";
/// Lifetime of that binding: the code's own lifetime.
const MERGE_OTP_TTL: u64 = 600;
/// Codes sent per survivor and per donor account in an hour (nobody can be mail-bombed through
/// this route).
const SEND_WINDOW_SECS: u64 = 3600;
const SEND_MAX_PER_SURVIVOR: u32 = 5;
const SEND_MAX_PER_DONOR: u32 = 3;
/// Confirm attempts per survivor in ten minutes, wrong codes included.
const CONFIRM_WINDOW_SECS: u64 = 600;
const CONFIRM_MAX: u32 = 10;

const CODE_REJECTED: &str = "Incorrect or expired code. Check it and try again.";
const SESSION_MISMATCH: &str =
    "This merge was started in another session. Start it again here to get a new code.";
const CODE_GONE: &str =
    "That code has expired or was already used. Start the merge again to get a new one.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodeChannel {
    Email,
    Sms,
}

/// Stored at send time: the code can only be used for this merge, by this survivor, against this
/// donor, on this channel, to this address.
#[derive(Debug, Serialize, Deserialize)]
struct MergeOtpBinding {
    merge_id: Uuid,
    survivor_id: Uuid,
    donor_id: Uuid,
    channel: CodeChannel,
    /// The lower-cased verified email or the verified phone the code went to.
    destination: String,
    request_id: String,
    /// The session of the survivor that started the merge (and spent the step-up proof): only it
    /// may confirm. A binding stored before this field existed has none and is refused.
    #[serde(default)]
    session_id: Option<Uuid>,
}

// ── Request/Response types ──

#[derive(Deserialize)]
pub struct InitiateMergeRequest {
    /// The donor account's verified phone or email.
    pub donor_identifier: String,
    /// "phone" or "email"
    pub identifier_type: String,
}

#[derive(Serialize)]
pub struct MergeInitiatedResponse {
    pub merge_id: String,
    pub donor_id: String,
    pub survivor_id: String,
    pub credentials_to_move: i32,
    /// `email` or `sms`: where the donor's code went. The address itself is not returned: the
    /// survivor only knows the identifier it typed.
    pub code_channel: CodeChannel,
    pub message: String,
}

#[derive(Deserialize)]
pub struct ConfirmMergeRequest {
    pub merge_id: String,
    /// OTP sent to the donor's phone/email to prove ownership.
    pub otp: String,
}

#[derive(Serialize)]
pub struct MergeConfirmedResponse {
    pub merge_id: String,
    pub credentials_moved: i32,
    pub donor_deactivated: bool,
    pub message: String,
}

/// `403 step_up_required` naming the purpose to mint a proof for.
fn step_up_required() -> ApiError {
    super::step_up::step_up_required_for(PURPOSE)
}

/// The session id of the caller's token; none (an impersonation or setup token) cannot step up.
fn session_of(claims: &Claims) -> Option<Uuid> {
    claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
}

/// `409`: a donor account is set to `merged`, which would retire a console team member (and
/// possibly the last active Owner). The role has to be removed first.
fn donor_holds_console_role() -> ApiError {
    ApiError::from_code(
        ErrorCode::MergeDonorHasConsoleRole,
        "That account holds a console role and cannot be merged. \
                    An owner must remove the role first.",
    )
}

/// Refuse a donor that holds a console role (`read_only`, `support`, `admin` or `owner`).
async fn refuse_console_donor(state: &AppState, donor_id: Uuid) -> Result<(), ApiError> {
    let donor = state.storage.users().get(donor_id).await.map_err(|e| {
        tracing::error!("Failed to read donor account: {}", e);
        ApiError::internal()
    })?;
    match donor {
        Some(d) if d.console_role().is_some() => Err(donor_holds_console_role()),
        _ => Ok(()),
    }
}

// ── Handlers ──

/// Initiate an account merge. The authenticated user (survivor) wants to absorb
/// another account (donor) identified by phone or email.
///
/// Flow:
/// 1. Survivor is logged in, provides donor's phone/email
/// 2. We look up the donor account via user_credentials
/// 3. Snapshot the donor for rollback
/// 4. Send a code to the donor's verified email (preferred) or phone for ownership proof,
///    bound to the merge (before the record exists, so a failed send leaves nothing pending)
/// 5. Create the pending merge record
pub async fn initiate_merge(
    State(state): State<AppState>,
    Extension(survivor_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Json(req): Json<InitiateMergeRequest>,
) -> Result<(StatusCode, Json<MergeInitiatedResponse>), ApiError> {
    // The survivor proves it is them again before anything else: no donor lookup, no code, no
    // rate-limit count for a bearer token alone. The proof is spent on `tx`, which commits when
    // the merge is stored; every early return drops it and leaves the proof unspent.
    let session_id = session_of(&claims).ok_or_else(step_up_required)?;
    let mut tx = state
        .storage
        .begin()
        .await
        .map_err(|e| internal("begin merge", e))?;
    super::step_up::spend_account_proof_in(
        &state,
        &mut tx,
        &headers,
        survivor_id,
        session_id,
        PURPOSE,
    )
    .await
    .map_err(|e| {
        if e.code() == super::console_guard::STEP_UP_REQUIRED {
            step_up_required()
        } else {
            e
        }
    })?;

    // Validate identifier type
    let cred_type: lullaby_common::CredentialType = req.identifier_type.parse().map_err(|_| {
        ApiError::from_code(
            ErrorCode::InvalidIdentifierType,
            "identifier_type must be 'phone' or 'email'",
        )
    })?;

    if !matches!(
        cred_type,
        lullaby_common::CredentialType::Phone | lullaby_common::CredentialType::Email
    ) {
        return Err(ApiError::from_code(
            ErrorCode::UnsupportedIdentifierType,
            "Only phone or email identifiers supported for merge",
        ));
    }

    let normalized = normalize_identifier(cred_type, &req.donor_identifier);

    // Find the donor: the account that proved the identifier (an unproven claim is no donor)
    let donor_cred = state
        .storage
        .credentials()
        .find_verified(cred_type, &normalized)
        .await
        .map_err(|e| {
            tracing::error!("Failed to find donor credential: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::NoAccount,
                "No account found with that identifier",
            )
        })?;

    let donor_id = donor_cred.user_id;

    // Can't merge with yourself
    if donor_id == survivor_id {
        return Err(ApiError::from_code(
            ErrorCode::CannotMergeWithSelf,
            "Cannot merge an account with itself",
        ));
    }

    refuse_console_donor(&state, donor_id).await?;

    // Where the donor proves it: its own verified email, else its verified phone.
    let (channel, destination, donor_name) = donor_destination(&state, donor_id).await?;
    let channel_up = match channel {
        CodeChannel::Email => state.email_otp_service.is_enabled(),
        CodeChannel::Sms => state.sms_service.is_enabled(),
    };
    if !channel_up {
        return Err(ApiError::from_code(
            ErrorCode::MergeCodeUnavailable,
            "Verification codes are temporarily unavailable. Try again shortly.",
        ));
    }
    for (key, max) in [
        (format!("merge_send:{survivor_id}"), SEND_MAX_PER_SURVIVOR),
        (format!("merge_send_donor:{donor_id}"), SEND_MAX_PER_DONOR),
    ] {
        count_attempt(&state, &key, SEND_WINDOW_SECS, max).await?;
    }

    // Count donor's credentials that will be moved
    let donor_creds = state
        .storage
        .credentials()
        .list_by_user(donor_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list donor credentials: {}", e);
            ApiError::internal()
        })?;

    // Snapshot donor for rollback
    let donor_snapshot = state
        .storage
        .merges()
        .snapshot_user(donor_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to snapshot donor: {}", e);
            ApiError::internal()
        })?;

    // Send the code before the record exists: a failed send leaves no pending merge behind.
    let merge_id = Uuid::new_v4();
    send_donor_code(
        &state,
        MergeOtpBinding {
            merge_id,
            survivor_id,
            donor_id,
            channel,
            destination,
            request_id: String::new(),
            session_id: Some(session_id),
        },
        donor_name.as_deref(),
    )
    .await?;

    let now = Utc::now();
    let merge = lullaby_common::AccountMerge {
        id: merge_id,
        survivor_id,
        donor_id,
        initiated_by: "user".into(),
        admin_id: None,
        credentials_moved: 0,
        records_migrated: serde_json::json!({}),
        donor_snapshot,
        status: "pending".into(),
        rolled_back_at: None,
        rollback_reason: None,
        created_at: now,
    };

    state.storage.merges().create(&merge).await.map_err(|e| {
        tracing::error!("Failed to create merge record: {}", e);
        ApiError::internal()
    })?;

    // The merge is stored: spend the proof for good.
    tx.commit()
        .await
        .map_err(|e| internal("commit merge proof", e))?;

    // Audit: account merge initiated
    let audit = lullaby_common::AuditLog::new(
        survivor_id,
        lullaby_common::AuditAction::AccountMergeInitiated,
    )
    .with_details(&format!("merge_id={}, donor_id={}", merge.id, donor_id));
    let _ = state.storage.audit().record_audit(&audit).await;

    tracing::info!(
        survivor_id = %survivor_id,
        donor_id = %donor_id,
        merge_id = %merge.id,
        "Account merge initiated"
    );

    Ok((
        StatusCode::CREATED,
        Json(MergeInitiatedResponse {
            merge_id: merge.id.to_string(),
            donor_id: donor_id.to_string(),
            survivor_id: survivor_id.to_string(),
            credentials_to_move: donor_creds.len() as i32,
            code_channel: channel,
            message: "We sent a code to the other account's verified email or phone. Enter it to complete the merge.".into(),
        }),
    ))
}

/// Confirm and execute the merge. Caller must prove ownership of the donor account
/// (e.g., via OTP sent to donor's phone/email).
///
/// This:
/// 1. Moves all credentials from donor → survivor
/// 2. Creates identity redirect (donor_id → survivor_id)
/// 3. Deactivates the donor account
/// 4. Logs the merge in credential_changes
pub async fn confirm_merge(
    State(state): State<AppState>,
    Extension(survivor_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Json(req): Json<ConfirmMergeRequest>,
) -> Result<Json<MergeConfirmedResponse>, ApiError> {
    let merge_id = Uuid::parse_str(&req.merge_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidMergeId, "Invalid merge_id"))?;

    // Get the pending merge
    let merge = state
        .storage
        .merges()
        .get(merge_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get merge: {}", e);
            ApiError::internal()
        })?
        .ok_or_else(|| ApiError::from_code(ErrorCode::MergeNotFound, "Merge not found"))?;

    // Verify the merge belongs to this survivor
    if merge.survivor_id != survivor_id {
        return Err(ApiError::from_code(
            ErrorCode::MergeNotYours,
            "This merge does not belong to you",
        ));
    }

    if merge.status != "pending" {
        return Err(ApiError::from_code(
            ErrorCode::MergeClosed,
            format!("Merge is already {}", merge.status),
        ));
    }

    // The donor may have been given a console role since the merge was initiated.
    refuse_console_donor(&state, merge.donor_id).await?;

    // Prove ownership of the donor with exactly the code `initiate_merge` sent for this merge.
    let otp = req.otp.trim();
    if otp.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::MergeCodeRequired,
            "A code is required to confirm the merge",
        ));
    }
    // Every attempt counts, wrong codes included.
    count_attempt(
        &state,
        &format!("merge_confirm:{survivor_id}"),
        CONFIRM_WINDOW_SECS,
        CONFIRM_MAX,
    )
    .await?;
    verify_donor_code(&state, &merge, session_of(&claims), otp).await?;

    // Execute the merge: move credentials from donor → survivor. The donor's e-mail addresses
    // leave it, so its SSO links on their domains go with them.
    let moved_credentials = state
        .storage
        .credentials()
        .move_to_user(merge.donor_id, survivor_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to move credentials: {}", e);
            ApiError::internal()
        })?;

    let moved = moved_credentials.moved;
    super::security_alert::raise_links_deleted(
        &state,
        &headers,
        merge.donor_id,
        &moved_credentials.unlinked_organizations,
        "merge",
        false,
    )
    .await;

    // Create identity redirect (90 days)
    state
        .storage
        .merges()
        .create_redirect(merge.donor_id, survivor_id, 90)
        .await
        .map_err(|e| {
            tracing::error!("Failed to create redirect: {}", e);
            ApiError::internal()
        })?;

    // Deactivate donor account. The store refuses a donor that holds a console role even if it
    // got one after the checks above.
    let deactivated = state
        .storage
        .merges()
        .deactivate_donor(merge.donor_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to deactivate donor: {}", e);
            ApiError::internal()
        })?;
    if !deactivated {
        return Err(donor_holds_console_role());
    }

    // The donor can sign in no more (`merged`), and what it already holds ends now: its
    // sessions and stored tokens. The merge is committed, so a failure
    // here is logged and not returned; the `merged` status already refuses those tokens.
    end_donor_grants(&state, merge.donor_id).await;

    // Enqueue an outbox row for downstream services, which move what they keep for the
    // donor to the survivor. Non-fatal on
    // failure: the merge itself is already committed; an operator can
    // re-enqueue manually from account_merges.
    if let Err(e) = state
        .storage
        .merges()
        .enqueue_outbox(merge_id, survivor_id, merge.donor_id)
        .await
    {
        tracing::warn!(
            merge_id = %merge_id,
            error = %e,
            "Failed to enqueue chat-stream outbox row; chat membership not migrated automatically"
        );
    }

    if let Err(e) = state.storage.merges().mark_completed(merge_id, moved).await {
        tracing::warn!(merge_id = %merge_id, error = %e, "Could not mark the merge completed");
    }

    // Log the merge in credential_changes
    let change = lullaby_common::CredentialChange {
        id: Uuid::new_v4(),
        user_id: survivor_id,
        credential_id: None,
        change_type: "account_merge".into(),
        old_value: Some(merge.donor_id.to_string()),
        new_value: Some(survivor_id.to_string()),
        reason: Some(format!("Merged {} credentials from donor account", moved)),
        performed_by: Some(survivor_id),
        ip_address: Some(super::login::extract_ip(&headers)).filter(|ip| !ip.is_empty()),
        user_agent: headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(String::from),
        created_at: Utc::now(),
    };
    let _ = state.storage.credentials().log_change(&change).await;

    // Audit: account merge completed
    let audit = lullaby_common::AuditLog::new(
        survivor_id,
        lullaby_common::AuditAction::AccountMergeCompleted,
    )
    .with_details(&format!(
        "merge_id={}, donor_id={}, credentials_moved={}",
        merge_id, merge.donor_id, moved
    ));
    let _ = state.storage.audit().record_audit(&audit).await;

    tracing::info!(
        merge_id = %merge_id,
        survivor_id = %survivor_id,
        donor_id = %merge.donor_id,
        credentials_moved = moved,
        "Account merge completed"
    );

    Ok(Json(MergeConfirmedResponse {
        merge_id: merge_id.to_string(),
        credentials_moved: moved,
        donor_deactivated: true,
        message: "Account merge completed. All credentials and data have been transferred.".into(),
    }))
}

// ── Helpers ──

/// Delete every session of the merged donor and revoke its tokens (one transaction).
async fn end_donor_grants(state: &AppState, donor_id: Uuid) {
    let ended = async {
        let mut tx = state.storage.begin().await?;
        let ended = super::grants::revoke_all_grants_in(state, &mut tx, donor_id).await?;
        tx.commit()
            .await
            .map_err(|e| lullaby_common::Error::Storage(format!("commit: {e}")))?;
        lullaby_common::Result::Ok(ended)
    }
    .await;
    if let Err(e) = ended {
        tracing::error!(donor_id = %donor_id, error = %e, "Could not end the merged donor's sessions and tokens");
    }
}

fn internal<E: std::fmt::Display>(what: &str, e: E) -> ApiError {
    tracing::error!("{what}: {e}");
    ApiError::internal()
}

/// Count one attempt under `key` in the shared rate-limit store; `429` over `max`.
async fn count_attempt(state: &AppState, key: &str, window: u64, max: u32) -> Result<(), ApiError> {
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(key, window, max)
        .await
        .map_err(|e| internal("merge rate limit", e))?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many attempts. Please wait a few minutes.",
        )
        .with_retry_after(window))
    }
}

/// Where `donor_id` is sent its merge code: its verified email (not a phone-only placeholder),
/// else its verified phone; with the donor's name for the mail. `400` when it has neither.
async fn donor_destination(
    state: &AppState,
    donor_id: Uuid,
) -> Result<(CodeChannel, String, Option<String>), ApiError> {
    let donor = state
        .storage
        .users()
        .get(donor_id)
        .await
        .map_err(|e| internal("read donor", e))?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::NoAccount,
                "No account found with that identifier",
            )
        })?;
    let creds = state
        .storage
        .credentials()
        .list_by_user(donor_id)
        .await
        .map_err(|e| internal("list donor credentials", e))?;
    let verified = |kind: CredentialType| {
        creds
            .iter()
            .find(|c| c.credential_type == kind && c.is_verified)
            .map(|c| c.identifier.trim().to_string())
    };
    let email = verified(CredentialType::Email)
        .filter(|e| !e.ends_with("@lullaby.local"))
        .or_else(|| {
            (donor.email_verified && !donor.is_phone_only()).then(|| donor.email.trim().to_string())
        })
        .filter(|e| !e.is_empty());
    let phone = verified(CredentialType::Phone).or_else(|| {
        donor
            .phone
            .as_deref()
            .map(str::trim)
            .filter(|p| donor.phone_verified && !p.is_empty())
            .map(str::to_string)
    });
    match (email, phone) {
        (Some(email), _) => Ok((CodeChannel::Email, email.to_lowercase(), donor.name)),
        (None, Some(phone)) => Ok((CodeChannel::Sms, phone, donor.name)),
        (None, None) => Err(ApiError::from_code(
            ErrorCode::MergeDonorUnverified,
            "That account has no verified email or phone to confirm the merge with",
        )),
    }
}

/// Send the merge code for `binding` (its `request_id` is filled in here) and store the binding.
async fn send_donor_code(
    state: &AppState,
    mut binding: MergeOtpBinding,
    donor_name: Option<&str>,
) -> Result<(), ApiError> {
    let sent = match binding.channel {
        CodeChannel::Email => state
            .email_otp_service
            .send_otp(&binding.destination, donor_name, EmailOtpPurpose::Merge)
            .await
            .map(|id| id.to_string()),
        CodeChannel::Sms => {
            crate::protection::admit_sms(state, &binding.destination).await?;
            state
                .sms_service
                .send_otp(
                    &binding.destination,
                    OtpAction::Verify,
                    state.config.security.otp_ttl_secs,
                )
                .await
                .map(|pending| pending.request_id.to_string())
        }
    };
    binding.request_id = sent.map_err(|e| {
        tracing::error!(merge_id = %binding.merge_id, error = %e, "merge code send failed");
        if e == lullaby_core::email_otp::OTP_STORAGE_UNAVAILABLE {
            ApiError::from_code(
                ErrorCode::MergeCodeUnavailable,
                "Verification codes are temporarily unavailable. Try again shortly.",
            )
        } else {
            ApiError::from_code(
                ErrorCode::OtpSendFailed,
                "Could not send the verification code. Please try again.",
            )
        }
    })?;
    let json = serde_json::to_string(&binding).map_err(|e| internal("merge binding", e))?;
    state
        .storage
        .sessions()
        .store_temp(
            &format!("{MERGE_OTP_PREFIX}{}", binding.merge_id),
            &json,
            MERGE_OTP_TTL,
        )
        .await
        .map_err(|e| internal("store merge binding", e))
}

/// Check `otp` against the code sent for `merge` and spend the binding. `401` for a missing,
/// foreign, wrong, expired or already used code.
async fn verify_donor_code(
    state: &AppState,
    merge: &lullaby_common::AccountMerge,
    session_id: Option<Uuid>,
    otp: &str,
) -> Result<(), ApiError> {
    let key = format!("{MERGE_OTP_PREFIX}{}", merge.id);
    let stored = state
        .storage
        .sessions()
        .get_temp(&key)
        .await
        .map_err(|e| internal("load merge binding", e))?
        .ok_or_else(|| ApiError::from_code(ErrorCode::MergeCodeExpired, CODE_GONE))?;
    let binding: MergeOtpBinding =
        serde_json::from_str(&stored).map_err(|e| internal("parse merge binding", e))?;
    if binding.merge_id != merge.id
        || binding.survivor_id != merge.survivor_id
        || binding.donor_id != merge.donor_id
    {
        tracing::warn!(merge_id = %merge.id, "merge code bound to another merge");
        return Err(ApiError::from_code(
            ErrorCode::MergeCodeRejected,
            CODE_REJECTED,
        ));
    }
    // Only the session that started the merge (and spent the proof) finishes it. Checked before
    // the code is tried, so another session cannot use up its attempts or spend it.
    if session_id.is_none() || binding.session_id != session_id {
        tracing::warn!(merge_id = %merge.id, "merge confirmed from another session");
        return Err(ApiError::from_code(
            ErrorCode::MergeSessionMismatch,
            SESSION_MISMATCH,
        ));
    }

    let verified = match binding.channel {
        CodeChannel::Email => {
            state
                .email_otp_service
                .verify_otp(
                    &binding.request_id,
                    &binding.destination,
                    otp,
                    EmailOtpPurpose::Merge,
                )
                .await
        }
        CodeChannel::Sms => {
            state
                .sms_service
                .verify_otp(
                    &binding.request_id,
                    &binding.destination,
                    otp,
                    &[OtpAction::Verify],
                )
                .await
        }
    };
    match verified {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            tracing::warn!(merge_id = %merge.id, "merge code rejected");
            return Err(ApiError::from_code(
                ErrorCode::MergeCodeRejected,
                CODE_REJECTED,
            ));
        }
    }

    // Spend it: of two concurrent confirms that both passed the check, one wins the binding.
    match state.storage.sessions().consume_temp(&key).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(ApiError::from_code(ErrorCode::MergeCodeExpired, CODE_GONE)),
        Err(e) => Err(internal("consume merge binding", e)),
    }
}

fn normalize_identifier(cred_type: lullaby_common::CredentialType, identifier: &str) -> String {
    match cred_type {
        lullaby_common::CredentialType::Email => identifier.trim().to_lowercase(),
        _ => identifier.trim().to_string(),
    }
}
