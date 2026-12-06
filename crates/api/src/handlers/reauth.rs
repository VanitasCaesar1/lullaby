//! Re-authentication for sensitive changes made with a bearer token alone.
//!
//! A stolen access token must not be enough to rewrite a credential. Callers prove it is the
//! account owner again:
//! - an account with a password presents the current `password`;
//! - a passwordless account presents a one-time code sent to its verified phone (SMS) or, when
//!   it has none, its verified email: `POST /account/reauth/otp` picks the channel, sends the
//!   code through the existing SMS / email OTP service and returns a `request_id`; the caller
//!   sends `request_id` + `otp` with the change. The code is bound to the user, the channel and
//!   the address it was sent to, and spent once.
//!
//! Failures use fixed messages: they say whether a proof is missing, wrong or impossible for this
//! account (information the caller already has) and never anything about another account.

use axum::{extract::State, Extension, Json};
use lullaby_common::{OtpAction, User};
use lullaby_core::PasswordService;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorCode},
    AppState,
};

/// Cache/temp-data prefix of the binding between an OTP request and the user who asked for it.
const REAUTH_OTP_PREFIX: &str = "reauth_otp:";
/// Lifetime of that binding (same as the email-change OTP binding).
const REAUTH_OTP_TTL: u64 = 600;
/// Cache key prefix of the single-use claim on a verified OTP request.
const REAUTH_CLAIM_PREFIX: &str = "reauth_claim:";

/// Proof attempts per user per window (password guesses and OTP guesses together).
const PROOF_WINDOW_SECS: u64 = 300;
const PROOF_MAX_ATTEMPTS: u32 = 10;
/// OTP sends per user per window.
const SEND_WINDOW_SECS: u64 = 600;
const SEND_MAX: u32 = 5;

pub(crate) const REAUTH_REQUIRED: &str = "Confirm it is you to continue.";
pub(crate) const REAUTH_FAILED: &str = "We could not verify it is you. Check and try again.";
pub(crate) const REAUTH_UNAVAILABLE: &str =
    "Set a password or verify a phone number or email before making this change.";
const TOO_MANY: &str = "Too many attempts. Please wait a few minutes.";

/// What the caller sends to prove it is the account owner. Flatten it into a request body when
/// the body has no `password` of its own.
#[derive(Debug, Default, Clone, Deserialize, utoipa::ToSchema)]
pub struct ReauthProof {
    /// Current password. Required when the account has one.
    #[serde(default)]
    pub password: Option<String>,
    /// From `POST /account/reauth/otp`. Required for a passwordless account.
    #[serde(default)]
    pub request_id: Option<String>,
    /// The code sent to the account's verified phone or email.
    #[serde(default)]
    pub otp: Option<String>,
}

/// How the caller proved it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReauthMethod {
    Password,
    PhoneOtp,
    EmailOtp,
}

/// Where a re-auth code goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ReauthChannel {
    Sms,
    Email,
}

/// Stored at send time so a proof can only use a code issued for this user, on this channel, to
/// this address.
#[derive(Debug, Serialize, Deserialize)]
struct ReauthOtpBinding {
    user_id: Uuid,
    channel: ReauthChannel,
    /// The verified phone (E.164) or the lower-cased verified email the code went to.
    destination: String,
    request_id: String,
}

fn required() -> ApiError {
    ApiError::from_code(ErrorCode::ReauthRequired, REAUTH_REQUIRED)
}

fn failed() -> ApiError {
    ApiError::from_code(ErrorCode::ReauthFailed, REAUTH_FAILED)
}

fn unavailable() -> ApiError {
    ApiError::from_code(ErrorCode::ReauthNotAvailable, REAUTH_UNAVAILABLE)
}

fn too_many(window: u64) -> ApiError {
    ApiError::from_code(ErrorCode::RateLimited, TOO_MANY).with_retry_after(window)
}

fn present(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Every channel and address a passwordless `user` can be sent a re-auth code on and prove with:
/// the verified phone, then the verified (non-placeholder) email.
fn reauth_destinations(user: &User) -> Vec<(ReauthChannel, String)> {
    let mut all = Vec::new();
    if let Some(phone) = user
        .phone
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty() && user.phone_verified)
    {
        all.push((ReauthChannel::Sms, phone.to_string()));
    }
    let email = user.email.trim();
    if user.email_verified && !email.is_empty() && !user.is_phone_only() {
        all.push((ReauthChannel::Email, email.to_lowercase()));
    }
    all
}

/// The channel and address a passwordless `user` is sent a re-auth code on by default: the
/// verified phone first, else the verified (non-placeholder) email.
pub(crate) fn reauth_destination(user: &User) -> Option<(ReauthChannel, String)> {
    reauth_destinations(user).into_iter().next()
}

/// Like [`reauth_destination`] but the verified email first, so an account with both is not sent
/// an SMS (email is preferred when both are verified).
pub(crate) fn reauth_destination_email_first(user: &User) -> Option<(ReauthChannel, String)> {
    let all = reauth_destinations(user);
    all.iter()
        .find(|(c, _)| *c == ReauthChannel::Email)
        .or_else(|| all.first())
        .cloned()
}

/// Whether `user` has any way to prove ownership: a password, a verified phone or a verified
/// email.
pub(crate) fn can_reauth(user: &User) -> bool {
    user.has_password() || reauth_destination(user).is_some()
}

/// Count one attempt for `user_id` under `scope`; `429` over the cap.
async fn count_attempt(
    state: &AppState,
    scope: &str,
    user_id: Uuid,
    window: u64,
    max: u32,
) -> Result<(), ApiError> {
    let key = format!("{scope}:{user_id}");
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&key, window, max)
        .await
        .map_err(ApiError::internal_from)?;
    if allowed {
        Ok(())
    } else {
        Err(too_many(window))
    }
}

/// Count one proof attempt of `user_id` against the shared window (password, code and
/// authenticator-app guesses together); `429` over the cap.
pub(crate) async fn count_proof_attempt(state: &AppState, user_id: Uuid) -> Result<(), ApiError> {
    count_attempt(
        state,
        "reauth",
        user_id,
        PROOF_WINDOW_SECS,
        PROOF_MAX_ATTEMPTS,
    )
    .await
}

/// Require proof that the caller is `user`.
///
/// # Errors
/// - `400` no proof sent
/// - `401` wrong password, wrong/expired/foreign code
/// - `403` the account has no password and no verified phone or email to prove with
/// - `429` too many attempts
pub(crate) async fn require_reauth(
    state: &AppState,
    user: &User,
    proof: &ReauthProof,
) -> Result<ReauthMethod, ApiError> {
    if user.has_password() {
        let password = proof
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(required)?;
        count_attempt(
            state,
            "reauth",
            user.id,
            PROOF_WINDOW_SECS,
            PROOF_MAX_ATTEMPTS,
        )
        .await?;
        let ok = PasswordService::verify_async(password.to_string(), user.password_hash.clone())
            .await
            .map_err(ApiError::internal_from)?;
        return if ok {
            Ok(ReauthMethod::Password)
        } else {
            tracing::warn!(user_id = %user.id, "re-auth password rejected");
            Err(failed())
        };
    }

    verify_code(state, user, &proof.request_id, &proof.otp).await
}

/// Check and spend a code sent by [`send_code`] to `user`'s verified phone or email,
/// whether or not the account has a password (step-up accepts a code from any account).
///
/// # Errors
/// - `400` no request id or code
/// - `401` wrong, expired, foreign or already spent code
/// - `403` the account has no verified phone or email
/// - `429` too many attempts
pub(crate) async fn verify_code(
    state: &AppState,
    user: &User,
    request_id: &Option<String>,
    otp: &Option<String>,
) -> Result<ReauthMethod, ApiError> {
    let allowed = reauth_destinations(user);
    if allowed.is_empty() {
        return Err(unavailable());
    }
    let request_id = present(request_id).ok_or_else(required)?;
    let otp = present(otp).ok_or_else(required)?;
    count_attempt(
        state,
        "reauth",
        user.id,
        PROOF_WINDOW_SECS,
        PROOF_MAX_ATTEMPTS,
    )
    .await?;

    let binding_key = format!("{REAUTH_OTP_PREFIX}{request_id}");
    let binding: ReauthOtpBinding = match state
        .storage
        .sessions()
        .get_temp(&binding_key)
        .await
        .map_err(ApiError::internal_from)?
    {
        Some(json) => serde_json::from_str(&json).map_err(ApiError::internal_from)?,
        None => return Err(failed()),
    };
    // Issued to this user, for this request, on a channel and to an address the account has
    // now.
    if binding.user_id != user.id
        || binding.request_id != request_id
        || !allowed.contains(&(binding.channel, binding.destination.clone()))
    {
        tracing::warn!(user_id = %user.id, "re-auth code bound to another request");
        return Err(failed());
    }
    let (channel, destination) = (binding.channel, binding.destination.clone());

    let verified = match channel {
        ReauthChannel::Sms => {
            state
                .sms_service
                .verify_otp_checked(request_id, &destination, otp, &[OtpAction::Verify])
                .await
        }
        ReauthChannel::Email => {
            state
                .email_otp_service
                .verify_otp_checked(
                    request_id,
                    &destination,
                    otp,
                    lullaby_core::EmailOtpPurpose::Reauth,
                )
                .await
        }
    };
    let test_mode = match verified {
        Ok(check) if check.verified => check.test_mode,
        Ok(_) | Err(_) => {
            tracing::warn!(user_id = %user.id, "re-auth code rejected");
            return Err(failed());
        }
    };

    // Spend it: of two concurrent requests that both passed verification, one wins the claim.
    // Without a cache there is no atomic claim, so refuse (the OTP services need one anyway).
    let claim_key = format!("{REAUTH_CLAIM_PREFIX}{request_id}");
    let claimed = state
        .cache
        .incr_with_ttl(&claim_key, REAUTH_OTP_TTL)
        .await
        .map_err(ApiError::internal_from)?;
    if claimed != Some(1) {
        tracing::warn!(user_id = %user.id, "re-auth code already spent");
        return Err(failed());
    }
    if let Err(e) = state.storage.sessions().delete_temp(&binding_key).await {
        // The claim already blocks reuse; the row expires on its own.
        tracing::warn!(user_id = %user.id, error = %e, "could not delete re-auth binding");
    }
    // Audited once, for the request that won the claim.
    if test_mode {
        audit_test_mode(state, channel, &destination, "verify").await;
    }
    Ok(match channel {
        ReauthChannel::Sms => ReauthMethod::PhoneOtp,
        ReauthChannel::Email => ReauthMethod::EmailOtp,
    })
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ReauthOtpResponse {
    pub request_id: String,
    /// `sms` or `email`.
    pub channel: ReauthChannel,
    /// Masked destination, e.g. `••••••3210` or `a••••@example.com`.
    pub destination_hint: String,
    pub message: String,
}

fn mask_phone(phone: &str) -> String {
    let digits: Vec<char> = phone.chars().filter(char::is_ascii_digit).collect();
    if digits.len() <= 4 {
        return "••••".to_string();
    }
    let tail: String = digits[digits.len() - 4..].iter().collect();
    format!("••••••{tail}")
}

fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}••••@{domain}")
        }
        None => "••••".to_string(),
    }
}

/// POST /account/reauth/otp — send a re-auth code to the caller's verified phone, else verified
/// email.
///
/// Only for accounts without a password (a password account re-authenticates with it).
///
/// # Errors
/// - `400` the account has a password
/// - `403` no verified phone or email
/// - `429` too many sends
/// - `502` the code could not be sent
/// - `503` the channel is not available
#[utoipa::path(
    post,
    path = "/account/reauth/otp",
    tag = "Account",
    operation_id = "send_reauth_otp",
    responses(
        (status = 200, description = "Success", body = ReauthOtpResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn send_reauth_otp(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<ReauthOtpResponse>, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;
    let user = super::ensure_user_active(user)?;

    if user.has_password() {
        return Err(ApiError::from_code(
            ErrorCode::ReauthPasswordAccount,
            "This account uses a password. Enter your password to continue.",
        ));
    }
    send_code(&state, &user).await.map(Json)
}

/// Send a re-auth code to `user`'s verified phone, else verified email, and bind it to the
/// user, channel and address so [`verify_code`] accepts it only for them.
///
/// # Errors
/// - `403` no verified phone or email
/// - `429` too many sends
/// - `502` the code could not be sent
/// - `503` the channel is not available
pub(crate) async fn send_code(
    state: &AppState,
    user: &User,
) -> Result<ReauthOtpResponse, ApiError> {
    let to = reauth_destination(user).ok_or_else(unavailable)?;
    send_code_to(state, user, to).await
}

/// [`send_code`] with the verified email preferred over the verified phone.
pub(crate) async fn send_code_email_first(
    state: &AppState,
    user: &User,
) -> Result<ReauthOtpResponse, ApiError> {
    let to = reauth_destination_email_first(user).ok_or_else(unavailable)?;
    send_code_to(state, user, to).await
}

/// `TestMode.CodeUsed` for a re-auth code to a test-mode address or number (`purpose`
/// `reauth`).
async fn audit_test_mode(state: &AppState, channel: ReauthChannel, destination: &str, step: &str) {
    match channel {
        ReauthChannel::Sms => {
            super::test_mode::audit_sms_use(state, None, destination, "reauth", step).await;
        }
        ReauthChannel::Email => {
            super::test_mode::audit_email_use(
                state,
                None,
                destination,
                lullaby_core::EmailOtpPurpose::Reauth,
                step,
            )
            .await;
        }
    }
}

async fn send_code_to(
    state: &AppState,
    user: &User,
    (channel, destination): (ReauthChannel, String),
) -> Result<ReauthOtpResponse, ApiError> {
    let user_id = user.id;

    let channel_down = || {
        ApiError::from_code(
            ErrorCode::ReauthChannelUnavailable,
            "Verification codes are temporarily unavailable. Try again shortly.",
        )
    };
    // A test-mode address or number gets the fixed code with its channel off, as at sign-in.
    // Test mode's fixed code only for an account the code alone would sign in to (see
    // `test_mode::reauth_may_use_test_code`); with it, the channel may be off, as at sign-in.
    let test_mode = super::test_mode::reauth_may_use_test_code(
        state,
        user,
        &destination,
        channel == ReauthChannel::Sms,
    )
    .await;
    let enabled = test_mode
        || match channel {
            ReauthChannel::Sms => state.sms_service.is_enabled(),
            ReauthChannel::Email => state.email_otp_service.is_enabled(),
        };
    if !enabled {
        return Err(channel_down());
    }
    count_attempt(state, "reauth_send", user_id, SEND_WINDOW_SECS, SEND_MAX).await?;

    let send_failed = |e: String| {
        tracing::error!(user_id = %user_id, error = %e, "re-auth OTP send failed");
        if e == lullaby_core::email_otp::OTP_STORAGE_UNAVAILABLE {
            channel_down()
        } else {
            ApiError::from_code(
                ErrorCode::OtpSendFailed,
                "Could not send verification code. Please try again.",
            )
        }
    };
    let (request_id, hint) = match channel {
        ReauthChannel::Sms => {
            crate::protection::admit_sms(state, &destination).await?;
            let pending = state
                .sms_service
                .send_otp_with_test_mode(
                    &destination,
                    OtpAction::Verify,
                    state.config.security.otp_ttl_secs,
                    test_mode,
                )
                .await
                .map_err(send_failed)?;
            (pending.request_id.to_string(), mask_phone(&destination))
        }
        ReauthChannel::Email => {
            let id = state
                .email_otp_service
                .send_otp_with_test_mode(
                    &destination,
                    user.name.as_deref(),
                    lullaby_core::EmailOtpPurpose::Reauth,
                    test_mode,
                )
                .await
                .map_err(send_failed)?;
            (id.to_string(), mask_email(&destination))
        }
    };
    if test_mode {
        audit_test_mode(state, channel, &destination, "send").await;
    }

    let binding = ReauthOtpBinding {
        user_id,
        channel,
        destination,
        request_id: request_id.clone(),
    };
    let json = serde_json::to_string(&binding)?;
    state
        .storage
        .sessions()
        .store_temp(
            &format!("{REAUTH_OTP_PREFIX}{request_id}"),
            &json,
            REAUTH_OTP_TTL,
        )
        .await
        .map_err(ApiError::internal_from)?;

    Ok(ReauthOtpResponse {
        request_id,
        channel,
        message: format!("Verification code sent to {hint}"),
        destination_hint: hint,
    })
}

#[cfg(test)]
mod tests {
    //! DB-backed (skipped without `LULLABY_TEST_DATABASE_URL`). The SMS provider is not
    //! reachable from tests, so a code that verifies is covered by the checks that run before
    //! the provider is called (binding, owner, phone) and by the handler tests that use this.

    use axum::{body::Body, http::Request, routing::post, Router};
    use lullaby_common::User;
    use uuid::Uuid;

    use super::*;
    use crate::test_support::{send, test_database_url, test_redis, test_state};

    const PASSWORD: &str = "Current-Password-4711!";

    async fn make_user(
        state: &AppState,
        password: Option<&str>,
        phone: Option<(&str, bool)>,
    ) -> User {
        let hash = match password {
            Some(p) => PasswordService::hash_async(p.to_string()).await.unwrap(),
            None => String::new(),
        };
        let mut user = User::new(format!("reauth-{}@example.invalid", Uuid::new_v4()), hash);
        user.phone = phone.map(|(p, _)| p.to_string());
        user.phone_verified = phone.is_some_and(|(_, v)| v);
        state.storage.users().create(&user).await.unwrap();
        user
    }

    /// A passwordless user with a verified email and no phone.
    async fn email_user(state: &AppState, email_verified: bool) -> User {
        let mut user = User::new(
            format!("reauth-mail-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.email_verified = email_verified;
        state.storage.users().create(&user).await.unwrap();
        user
    }

    fn proof(password: Option<&str>, request_id: Option<&str>, otp: Option<&str>) -> ReauthProof {
        ReauthProof {
            password: password.map(str::to_string),
            request_id: request_id.map(str::to_string),
            otp: otp.map(str::to_string),
        }
    }

    fn unique_phone() -> String {
        format!("+9195{:08}", Uuid::new_v4().as_u128() % 100_000_000)
    }

    #[test]
    fn mask_phone_keeps_only_the_last_four_digits() {
        assert_eq!(mask_phone("+919876543210"), "••••••3210");
        assert_eq!(mask_phone("+123"), "••••");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_account_must_present_its_password() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = make_user(&state, Some(PASSWORD), None).await;

        let missing = require_reauth(&state, &user, &proof(None, None, None))
            .await
            .unwrap_err();
        assert_eq!(
            (missing.status(), missing.message()),
            (axum::http::StatusCode::BAD_REQUEST, REAUTH_REQUIRED)
        );

        let wrong = require_reauth(&state, &user, &proof(Some("nope"), None, None))
            .await
            .unwrap_err();
        assert_eq!(
            (wrong.status(), wrong.message()),
            (axum::http::StatusCode::UNAUTHORIZED, REAUTH_FAILED)
        );

        let ok = require_reauth(&state, &user, &proof(Some(PASSWORD), None, None))
            .await
            .unwrap();
        assert_eq!(ok, ReauthMethod::Password);
        state.storage.users().delete(user.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn passwordless_proof_is_bound_to_the_user_the_request_and_the_phone() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let phone = unique_phone();
        let user = make_user(&state, None, Some((&phone, true))).await;
        let other = make_user(&state, None, Some((&unique_phone(), true))).await;

        // No request id / no code.
        let err = require_reauth(&state, &user, &proof(None, None, None))
            .await
            .unwrap_err();
        assert_eq!(err.message(), REAUTH_REQUIRED);

        // Nobody issued this request id.
        let ghost = Uuid::new_v4().to_string();
        let err = require_reauth(&state, &user, &proof(None, Some(&ghost), Some("123456")))
            .await
            .unwrap_err();
        assert_eq!(err.message(), REAUTH_FAILED);

        // Bindings that exist but for someone/something else.
        let store = |request_id: String, owner: Uuid, bound_phone: String, bound_id: String| {
            let state = state.clone();
            async move {
                let binding = ReauthOtpBinding {
                    user_id: owner,
                    channel: ReauthChannel::Sms,
                    destination: bound_phone,
                    request_id: bound_id,
                };
                state
                    .storage
                    .sessions()
                    .store_temp(
                        &format!("{REAUTH_OTP_PREFIX}{request_id}"),
                        &serde_json::to_string(&binding).unwrap(),
                        60,
                    )
                    .await
                    .unwrap();
                request_id
            }
        };
        let foreign_user = Uuid::new_v4().to_string();
        let foreign_user = store(foreign_user.clone(), other.id, phone.clone(), foreign_user).await;
        let old_phone = Uuid::new_v4().to_string();
        let old_phone = store(old_phone.clone(), user.id, unique_phone(), old_phone).await;
        let wrong_id = Uuid::new_v4().to_string();
        let wrong_id = store(wrong_id, user.id, phone.clone(), "someone-else".to_string()).await;

        for rid in [&foreign_user, &old_phone, &wrong_id] {
            let err = require_reauth(&state, &user, &proof(None, Some(rid), Some("123456")))
                .await
                .unwrap_err();
            assert_eq!(
                (err.status(), err.message()),
                (axum::http::StatusCode::UNAUTHORIZED, REAUTH_FAILED),
                "{rid}"
            );
        }
        for rid in [&foreign_user, &old_phone, &wrong_id] {
            let _ = state
                .storage
                .sessions()
                .delete_temp(&format!("{REAUTH_OTP_PREFIX}{rid}"))
                .await;
        }
        state.storage.users().delete(user.id).await.unwrap();
        state.storage.users().delete(other.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_account_with_neither_password_nor_verified_phone_cannot_prove() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let none = make_user(&state, None, None).await;
        let unverified = make_user(&state, None, Some((&unique_phone(), false))).await;
        for user in [&none, &unverified] {
            let err = require_reauth(&state, user, &proof(Some("x"), Some("r"), Some("1")))
                .await
                .unwrap_err();
            assert_eq!(
                (err.status(), err.message()),
                (axum::http::StatusCode::FORBIDDEN, REAUTH_UNAVAILABLE)
            );
        }
        state.storage.users().delete(none.id).await.unwrap();
        state.storage.users().delete(unverified.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wrong_passwords_are_capped_per_user() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = make_user(&state, Some(PASSWORD), None).await;

        for _ in 0..PROOF_MAX_ATTEMPTS {
            let err = require_reauth(&state, &user, &proof(Some("nope"), None, None))
                .await
                .unwrap_err();
            assert_eq!(err.status(), axum::http::StatusCode::UNAUTHORIZED);
        }
        // Over the cap even the right password waits.
        let err = require_reauth(&state, &user, &proof(Some(PASSWORD), None, None))
            .await
            .unwrap_err();
        assert_eq!(err.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        state.storage.users().delete(user.id).await.unwrap();
    }

    /// The send handler on a throwaway router (the real route is wired in `routes.rs`).
    async fn call_send(state: &AppState, user_id: Uuid) -> crate::test_support::TestResponse {
        let app = Router::new()
            .route("/account/reauth/otp", post(send_reauth_otp))
            .layer(Extension(user_id))
            .with_state(state.clone());
        let req = Request::builder()
            .method("POST")
            .uri("/account/reauth/otp")
            .body(Body::empty())
            .unwrap();
        send(&app, req).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_otp_sender_refuses_accounts_that_cannot_use_it() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let with_password = make_user(&state, Some(PASSWORD), Some((&unique_phone(), true))).await;
        let no_phone = make_user(&state, None, None).await;
        let unverified = make_user(&state, None, Some((&unique_phone(), false))).await;
        let ok = make_user(&state, None, Some((&unique_phone(), true))).await;

        assert_eq!(
            call_send(&state, with_password.id).await.status,
            axum::http::StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call_send(&state, no_phone.id).await.status,
            axum::http::StatusCode::FORBIDDEN
        );
        assert_eq!(
            call_send(&state, unverified.id).await.status,
            axum::http::StatusCode::FORBIDDEN
        );
        // Eligible, but SMS is not configured in tests.
        assert_eq!(
            call_send(&state, ok.id).await.status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        for u in [&with_password, &no_phone, &unverified, &ok] {
            state.storage.users().delete(u.id).await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_verified_email_proves_through_the_email_otp_service_once() {
        if test_database_url().is_none() {
            return;
        }
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
            return;
        };
        let stub = test_helpers::MailStub::start().await;
        let state = test_helpers::mail_state(&stub, &redis).await;
        let user = email_user(&state, true).await;

        let res = call_send(&state, user.id).await;
        assert_eq!(res.status, axum::http::StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["channel"], "email");
        let hint = body["destination_hint"].as_str().unwrap();
        assert!(
            hint.ends_with("@example.invalid") && hint.contains("••••"),
            "{hint}"
        );
        assert!(!hint.contains("reauth-mail"), "the local part is masked");
        let request_id = body["request_id"].as_str().unwrap().to_string();
        let code = stub.last_code().expect("the stub saw the code");

        // A wrong code does not prove, and does not spend the request.
        let err = require_reauth(
            &state,
            &user,
            &proof(None, Some(&request_id), Some("000000")),
        )
        .await;
        if code != "000000" {
            assert_eq!(err.unwrap_err().message(), REAUTH_FAILED);
        }
        let method = require_reauth(&state, &user, &proof(None, Some(&request_id), Some(&code)))
            .await
            .unwrap();
        assert_eq!(method, ReauthMethod::EmailOtp);

        // Spent: the same request and code are refused.
        let err = require_reauth(&state, &user, &proof(None, Some(&request_id), Some(&code)))
            .await
            .unwrap_err();
        assert_eq!(err.message(), REAUTH_FAILED);
        state.storage.users().delete(user.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_email_code_is_bound_to_its_channel_and_address() {
        if test_database_url().is_none() {
            return;
        }
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
            return;
        };
        let stub = test_helpers::MailStub::start().await;
        let state = test_helpers::mail_state(&stub, &redis).await;
        let user = email_user(&state, true).await;
        let other = email_user(&state, true).await;

        // A real code issued to `other`, presented by `user`.
        let res = call_send(&state, other.id).await;
        let request_id = res.json()["request_id"].as_str().unwrap().to_string();
        let code = stub.last_code().unwrap();
        let err = require_reauth(&state, &user, &proof(None, Some(&request_id), Some(&code)))
            .await
            .unwrap_err();
        assert_eq!(err.message(), REAUTH_FAILED);

        // A binding on the wrong channel for this account.
        let sms_id = Uuid::new_v4().to_string();
        let binding = ReauthOtpBinding {
            user_id: user.id,
            channel: ReauthChannel::Sms,
            destination: user.email.to_lowercase(),
            request_id: sms_id.clone(),
        };
        state
            .storage
            .sessions()
            .store_temp(
                &format!("{REAUTH_OTP_PREFIX}{sms_id}"),
                &serde_json::to_string(&binding).unwrap(),
                60,
            )
            .await
            .unwrap();
        let err = require_reauth(&state, &user, &proof(None, Some(&sms_id), Some("123456")))
            .await
            .unwrap_err();
        assert_eq!(err.message(), REAUTH_FAILED);
        state.storage.users().delete(user.id).await.unwrap();
        state.storage.users().delete(other.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unverified_email_is_no_proof_and_a_disabled_channel_is_503() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let unverified = email_user(&state, false).await;
        let verified = email_user(&state, true).await;

        let err = require_reauth(&state, &unverified, &proof(None, Some("r"), Some("1")))
            .await
            .unwrap_err();
        assert_eq!(err.message(), REAUTH_UNAVAILABLE);
        assert_eq!(
            call_send(&state, unverified.id).await.status,
            axum::http::StatusCode::FORBIDDEN
        );
        // Verified email but no email provider in this state.
        assert_eq!(
            call_send(&state, verified.id).await.status,
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        state.storage.users().delete(unverified.id).await.unwrap();
        state.storage.users().delete(verified.id).await.unwrap();
    }

    #[test]
    fn mask_email_hides_the_local_part() {
        assert_eq!(mask_email("alice@example.com"), "a••••@example.com");
        assert_eq!(mask_email("nonsense"), "••••");
    }
}

/// Shared by the handler tests that need a working email OTP channel.
#[cfg(test)]
pub(crate) mod test_helpers {
    use std::sync::{Arc, Mutex};

    use axum::{extract::State, routing::post, Json, Router};

    use crate::test_support::{test_state_with_cache, TestRedis};
    use crate::AppState;

    /// A local stand-in for the Resend API that records every request body.
    pub(crate) struct MailStub {
        pub base: String,
        bodies: Arc<Mutex<Vec<String>>>,
    }

    impl MailStub {
        pub(crate) async fn start() -> Self {
            let bodies: Arc<Mutex<Vec<String>>> = Arc::default();
            let app = Router::new()
                .route(
                    "/emails",
                    post(
                        |State(b): State<Arc<Mutex<Vec<String>>>>, body: String| async move {
                            if let Ok(mut all) = b.lock() {
                                all.push(body);
                            }
                            Json(serde_json::json!({ "id": "stub" }))
                        },
                    ),
                )
                .with_state(Arc::clone(&bodies));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            Self { base, bodies }
        }

        /// Every request body the stub has received, oldest first.
        pub(crate) fn sent(&self) -> Vec<String> {
            self.bodies.lock().map(|b| b.clone()).unwrap_or_default()
        }

        /// The first run of exactly six digits in the text of the latest mail.
        pub(crate) fn last_code(&self) -> Option<String> {
            let body = self.bodies.lock().ok()?.last()?.clone();
            let text = serde_json::from_str::<serde_json::Value>(&body)
                .ok()?
                .get("text")?
                .as_str()?
                .to_string();
            let bytes = text.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i].is_ascii_digit() {
                    let start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i - start == 6 {
                        return Some(text[start..i].to_string());
                    }
                } else {
                    i += 1;
                }
            }
            None
        }
    }

    /// A state with a live cache and an email provider that is the stub.
    pub(crate) async fn mail_state(stub: &MailStub, redis: &TestRedis) -> AppState {
        let base = stub.base.clone();
        test_state_with_cache(redis.cache.clone(), move |c| {
            c.email.api_key = "test-key".to_string();
            c.email.api_base = base;
        })
        .await
    }
}
