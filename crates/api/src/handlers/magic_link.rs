//! Magic link: passwordless email sign-in by link, additive to the email OTP.
//!
//! - `POST /magic-link/send`   `{email, client_id?, app_source?, captcha_token?}` -> `{"sent": true}`
//! - `POST /magic-link/verify` `{token, client_id?, app_source?}` -> the email OTP verify response
//!
//! `send` answers 200 `{"sent": true}` whether or not an account exists, so it cannot be used
//! to find out which addresses are registered. Gates, in order: captcha, the `magic_link` flag
//! of the email sign-in method (`403 method_disabled`), the address shape, then the per-email
//! limit of 5 sends per hour (`429`; the counter is bumped for every request, not only for
//! deliveries, so it reveals nothing either) on top of the public per-IP limiter. The token is
//! created and mailed after the response is decided, in a spawned task, so response time does
//! not depend on whether a mail went out.
//!
//! The token (256 random bits, 15 minutes) is stored only as its SHA-256 in `one_time_tokens`.
//! `verify` consumes it with one atomic UPDATE; a replayed, expired or unknown token is
//! `401 {"error":"invalid_or_expired_link"}`. A `sign_in` token logs in the account that owns
//! the address (active accounts only). A `sign_up` token creates a passwordless account with a
//! verified email (when sign-up with email is still enabled) and then logs it in. Both finish
//! through `email_otp::complete_email_login`, so the session, tokens, JIT organization join and
//! login hooks are identical to the email OTP.
//!
//! Audit: the login is recorded by `fire_login_events` once (`Interaction.SignIn.Submit`, login
//! history method `magic_link`), and a first login or a sign-up also records
//! `Interaction.Register.Submit` with `{channel: "magic_link"}`.

use super::org_sign_in::SignInError;
use std::time::Duration;

use axum::http::HeaderMap;
use axum::{extract::State, Json};
use lullaby_common::{CredentialType, EmailTemplate, SignInExperience, User, UserStatus};
use lullaby_storage::{NewOneTimeToken, OneTimeTokenPurpose};
use serde::{Deserialize, Serialize};

use super::email_otp::{complete_email_login, EmailOtpVerifyResponse, EmailProof};
use super::mfa_policy::SignInOutcome;
use super::sign_in_experience::{is_allowed, Identifier, Method};
use crate::error::{ApiError, ErrorCode};
use crate::protection::{self, Who};
use crate::AppState;

/// How long a link works.
const LINK_TTL: Duration = Duration::from_secs(15 * 60);
/// Sends allowed per address per window.
const SENDS_PER_WINDOW: u32 = 5;
/// The per-address window, in seconds.
const SEND_WINDOW_SECS: u64 = 3600;
/// Longest address accepted (RFC 5321 limit).
const MAX_EMAIL_LEN: usize = 254;
/// Longest token accepted; real ones are 43 characters.
const MAX_TOKEN_LEN: usize = 128;

type HandlerError = ApiError;

fn internal() -> HandlerError {
    ApiError::internal()
}

fn invalid_link() -> HandlerError {
    ApiError::from_code(
        ErrorCode::InvalidOrExpiredLink,
        "This link is invalid or has expired",
    )
}

/// The sign-in experience row, or the 503 every gate answers when it cannot be read.
async fn load_experience(state: &AppState) -> Result<SignInExperience, ApiError> {
    state.storage.sign_in_experience().get().await.map_err(|e| {
        tracing::error!(error = %e, "sign_in_experience unavailable; refusing magic link");
        ApiError::from_code(
            ErrorCode::SignInExperienceUnavailable,
            "Service unavailable",
        )
    })
}

fn require_enabled(exp: &SignInExperience) -> Result<(), ApiError> {
    if is_allowed(exp, Method::MagicLink) {
        Ok(())
    } else {
        tracing::info!("Sign-in method is disabled: magic link");
        Err(ApiError::from_code(
            ErrorCode::MethodDisabled,
            "This sign-in method is turned off",
        ))
    }
}

fn is_valid_email(email: &str) -> bool {
    if email.len() > MAX_EMAIL_LEN {
        return false;
    }
    let mut parts = email.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            !local.is_empty() && domain.contains('.') && domain.len() >= 3
        }
        _ => false,
    }
}

/// The account that owns `email`: its verified email credential first, then the legacy
/// `users.email` column (an unverified row never answers: `proven_identifier`). A storage failure is an error, never "no account", so an outage cannot turn an
/// existing user into a sign-up.
async fn find_user_by_email(state: &AppState, email: &str) -> Result<Option<User>, HandlerError> {
    let db_error = |e: lullaby_common::Error| {
        tracing::error!(error = %e, "magic link user lookup failed");
        internal()
    };
    if let Some(cred) = state
        .storage
        .credentials()
        .find_verified(CredentialType::Email, email)
        .await
        .map_err(db_error)?
    {
        if let Some(user) = state
            .storage
            .users()
            .get(cred.user_id)
            .await
            .map_err(db_error)?
        {
            return Ok(Some(user));
        }
    }
    state
        .storage
        .users()
        .get_by_email(email)
        .await
        .map_err(db_error)
}

// ============================================================================
// POST /magic-link/send
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct MagicLinkSendRequest {
    pub email: String,
    /// Registered client the sign-in is for; carried to `verify` and lets native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
    /// App source for per-app session limits; carried to `verify`.
    #[serde(default)]
    pub app_source: Option<String>,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MagicLinkSendResponse {
    pub sent: bool,
}

/// `{base_url}/magic/{token}`: the hosted page that posts the token to `/magic-link/verify`.
pub(crate) fn magic_link_url(base_url: &str, token: &str) -> String {
    format!("{}/magic/{}", base_url.trim_end_matches('/'), token)
}

/// What a send does for `email`.
enum SendPlan {
    /// An active account owns the address.
    SignIn { user_name: Option<String> },
    /// No account, and sign-up with email is on.
    SignUp,
    /// Nothing is mailed (suspended or deleted account, or no account and sign-up is off).
    Nothing,
}

async fn plan_send(
    state: &AppState,
    exp: &SignInExperience,
    email: &str,
) -> Result<SendPlan, HandlerError> {
    Ok(match find_user_by_email(state, email).await? {
        Some(user) if user.status == UserStatus::Active => SendPlan::SignIn {
            user_name: user.name,
        },
        Some(_) => SendPlan::Nothing,
        None if is_allowed(exp, Method::SignUp(Identifier::Email)) => SendPlan::SignUp,
        None => SendPlan::Nothing,
    })
}

/// What rides in a link besides its address: the client and app source it was asked for (both
/// carried to `verify`) and the requesting IP (kept only as a salted hash).
#[derive(Debug, Default)]
pub(crate) struct LinkOrigin {
    pub client_id: Option<String>,
    pub app_source: Option<String>,
    pub request_ip: Option<String>,
    /// The language of the mail (`lullaby_common::i18n`): the asking page's, else English.
    pub locale: &'static str,
}

/// Create the token and mail the link to `email`, the one function every send ends in: the
/// public route, the console route and the internal route. `email` is already resolved (the
/// address the caller typed, or the account's verified one). Failures are logged and answered
/// with `false`; the public route ignores it so its response is the same whether or not a mail
/// went out, the other two report it.
async fn issue_and_mail(
    state: AppState,
    email: String,
    plan: SendPlan,
    origin: LinkOrigin,
) -> bool {
    let (purpose, user_name) = match plan {
        SendPlan::SignIn { user_name } => (OneTimeTokenPurpose::SignIn, user_name),
        SendPlan::SignUp => (OneTimeTokenPurpose::SignUp, None),
        SendPlan::Nothing => return false,
    };
    let token = match state
        .storage
        .one_time_tokens()
        .create(NewOneTimeToken {
            email: &email,
            purpose,
            client_id: origin.client_id.as_deref().filter(|c| !c.is_empty()),
            app_source: origin.app_source.as_deref().filter(|a| !a.is_empty()),
            request_ip: origin.request_ip.as_deref(),
            ttl: LINK_TTL,
        })
        .await
    {
        Ok(token) => token,
        Err(e) => {
            tracing::error!(error = %e, "Failed to create magic link token");
            return false;
        }
    };
    let link = magic_link_url(&state.config.email.base_url, &token);
    let expires_in_minutes = (LINK_TTL.as_secs() / 60) as u32;
    let template = match purpose {
        OneTimeTokenPurpose::SignIn => EmailTemplate::MagicLink {
            user_name: user_name.clone(),
            link,
            expires_in_minutes,
        },
        OneTimeTokenPurpose::SignUp => EmailTemplate::MagicLinkSignUp {
            link,
            expires_in_minutes,
        },
    };
    protection::count_email_send(&state).await;
    if let Err(e) = state
        .email_service
        .send_in(&email, user_name.as_deref(), template, origin.locale)
        .await
    {
        tracing::error!(error = %e, "Failed to send magic link email");
        return false;
    }
    true
}

/// Why a send is refused before anything is created. Shared by the three routes.
enum SendGate {
    NotConfigured,
    RateLimited,
    Internal,
}

impl SendGate {
    fn into_handler(self) -> HandlerError {
        match self {
            Self::NotConfigured => ApiError::from_code(
                ErrorCode::EmailNotConfigured,
                "Email authentication is not configured",
            ),
            Self::RateLimited => ApiError::from_code(
                ErrorCode::RateLimited,
                "Too many sign-in links were sent to this address. Try again later.",
            )
            .with_retry_after(SEND_WINDOW_SECS),
            Self::Internal => internal(),
        }
    }

    fn into_api(self) -> ApiError {
        match self {
            Self::NotConfigured => ApiError::from_code(
                ErrorCode::EmailNotConfigured,
                "Email sending is not configured",
            ),
            Self::RateLimited => ApiError::from_code(
                ErrorCode::RateLimited,
                "Too many sign-in links were sent to this address. Try again later.",
            )
            .with_retry_after(SEND_WINDOW_SECS),
            Self::Internal => ApiError::internal(),
        }
    }
}

/// The gates every send passes once the address is known, in this order: the wrong-code pre-check
/// (a soft delay, never a refusal), email delivery configured, then the per-address limit of
/// 5 sends an hour. The counter is bumped for every request, so hitting the limit says nothing
/// about the account.
async fn gate_send(state: &AppState, email: &str) -> Result<(), SendGate> {
    // Many wrong codes for this address make the next send wait (S4); a send is never refused.
    protection::precheck_send(state, Who::Identifier(email)).await;

    if !state.email_service.is_enabled() {
        return Err(SendGate::NotConfigured);
    }

    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(
            &format!("magic_link:{email}"),
            SEND_WINDOW_SECS,
            SENDS_PER_WINDOW,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Magic link rate limit check failed");
            SendGate::Internal
        })?;
    if !allowed {
        super::phone::audit_message_rate_limited(state, "email").await;
        return Err(SendGate::RateLimited);
    }
    Ok(())
}

/// Send a sign-in link to an email address.
///
/// POST /magic-link/send
///
/// # Errors
/// - `403` `captcha_required` / `captcha_failed` / `method_disabled`
/// - `400` malformed address
/// - `429` more than 5 sends for this address in an hour
/// - `503` email delivery is not configured
#[utoipa::path(
    post,
    path = "/magic-link/send",
    tag = "Sign in",
    operation_id = "magic_link_send",
    request_body = MagicLinkSendRequest,
    responses(
        (status = 200, description = "Success (the same answer whether or not the address is registered)", body = MagicLinkSendResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 403, description = "Captcha required or failed, or the method is disabled", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody)
    )
)]
pub async fn magic_link_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MagicLinkSendRequest>,
) -> Result<Json<MagicLinkSendResponse>, HandlerError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    super::sign_in_experience::require_captcha(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await?;
    let exp = load_experience(&state).await?;
    require_enabled(&exp)?;

    let email = req.email.trim().to_lowercase();
    if !is_valid_email(&email) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidEmail,
            "Invalid email address",
        ));
    }
    gate_send(&state, &email)
        .await
        .map_err(SendGate::into_handler)?;

    let plan = plan_send(&state, &exp, &email).await?;
    let origin = LinkOrigin {
        client_id: req.client_id,
        app_source: req.app_source,
        request_ip: Some(super::login::extract_ip(&headers)),
        locale: crate::brand_page::request_locale(&state, &headers),
    };
    tokio::spawn(async move {
        issue_and_mail(state, email, plan, origin).await;
    });

    Ok(Json(MagicLinkSendResponse { sent: true }))
}

// ============================================================================
// Sign-in links sent for an account (console and machine clients)
// ============================================================================

/// The account's own verified address, lower-cased, or `None`: its verified e-mail credential
/// first, then a legacy `users.email` the account has verified. Never a phone-only placeholder.
/// The address must lead back to this very account (the lookup the link's `verify` makes), so a
/// link can never open another person's account.
async fn verified_email_of(state: &AppState, user: &User) -> Result<Option<String>, ApiError> {
    let credentials = state
        .storage
        .credentials()
        .list_by_user(user.id)
        .await
        .map_err(ApiError::internal_from)?;
    let address = credentials
        .into_iter()
        .find(|c| c.credential_type == CredentialType::Email && c.is_verified)
        .map(|c| c.identifier_normalized)
        .or_else(|| {
            (user.email_verified && !user.is_phone_only()).then(|| user.email.trim().to_lowercase())
        })
        .filter(|email| is_valid_email(email));
    let Some(address) = address else {
        return Ok(None);
    };
    let owner = find_user_by_email(state, &address)
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(owner.filter(|o| o.id == user.id).map(|_| address))
}

/// Send `user` the existing magic link, to their own verified address only. For the console
/// (`POST /admin/users/:id/sign-in-link`) and a machine client (`POST /internal/sign-in-links`); the
/// caller has authorised the request and audits it. Nothing about the link or the address is
/// returned: only the person's mailbox sees it.
///
/// # Errors
/// - `403 method_disabled`: magic link is off in the sign-in experience
/// - `403 account_not_active`: suspended, merged or deleted
/// - `409 no_verified_email`: the account has no verified address that opens it
/// - `503 email_not_configured`, `429 rate_limited` (the public per-address limit), `502 send_failed`
pub(crate) async fn send_sign_in_link(
    state: &AppState,
    user: &User,
    client_id: Option<String>,
    app_source: Option<String>,
) -> Result<(), ApiError> {
    let exp = load_experience(state).await?;
    require_enabled(&exp)?;
    if user.status != UserStatus::Active {
        return Err(ApiError::from_code(
            ErrorCode::AccountNotActive,
            "This account is not active",
        ));
    }
    let Some(email) = verified_email_of(state, user).await? else {
        return Err(ApiError::from_code(
            ErrorCode::NoVerifiedEmail,
            "This account has no verified email address",
        ));
    };
    gate_send(state, &email).await.map_err(SendGate::into_api)?;
    let plan = SendPlan::SignIn {
        user_name: user.name.clone(),
    };
    let origin = LinkOrigin {
        client_id,
        app_source,
        request_ip: None,
        locale: lullaby_common::i18n::FALLBACK,
    };
    if !issue_and_mail(state.clone(), email, plan, origin).await {
        return Err(ApiError::from_code(
            ErrorCode::SendFailed,
            "The sign-in link could not be sent",
        ));
    }
    Ok(())
}

// ============================================================================
// POST /magic-link/verify
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct MagicLinkVerifyRequest {
    /// The token from the emailed link.
    pub token: String,
    /// OAuth client id; defaults to the one the link was requested for.
    #[serde(default)]
    pub client_id: Option<String>,
    /// App source for per-app session limits; defaults to the one the link was requested for.
    #[serde(default)]
    pub app_source: Option<String>,
}

/// Create the passwordless account a `sign_up` link stands for. Returns the account and
/// whether it was created now (false when it appeared in the meantime: the holder has proved
/// control of the address, so they sign in to it).
async fn create_account(state: &AppState, email: &str) -> Result<(User, bool), HandlerError> {
    let mut user = User::new(email.to_string(), String::new());
    user.email_verified = true;
    match state.storage.users().create(&user).await {
        Ok(()) => {
            let audit =
                lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::AccountCreated)
                    .with_details("Registered via magic link");
            let _ = state.storage.audit().record_audit(&audit).await;
            Ok((user, true))
        }
        Err(lullaby_common::Error::UserAlreadyExists) => find_user_by_email(state, email)
            .await?
            .map(|u| (u, false))
            .ok_or_else(internal),
        Err(e) => {
            tracing::error!(error = %e, "Failed to create user from magic link");
            Err(ApiError::internal())
        }
    }
}

/// Exchange a magic-link token for a session.
///
/// POST /magic-link/verify
///
/// # Errors
/// - `401` `invalid_or_expired_link`: unknown, replayed or expired token
/// - `403` `method_disabled`: magic link (or, for a sign-up link, email sign-up) is off
/// - `403` `account_unavailable`: the account is suspended or deleted
#[utoipa::path(
    post,
    path = "/magic-link/verify",
    tag = "Sign in",
    operation_id = "magic_link_verify",
    request_body = MagicLinkVerifyRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<EmailOtpVerifyResponse>),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unknown, replayed or expired link", body = crate::openapi::ErrorBody),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn magic_link_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MagicLinkVerifyRequest>,
) -> Result<Json<SignInOutcome<EmailOtpVerifyResponse>>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    let exp = load_experience(&state).await?;
    require_enabled(&exp)?;

    let token = req.token.trim();
    if token.is_empty() || token.len() > MAX_TOKEN_LEN {
        return Err(invalid_link().into());
    }
    let row = state
        .storage
        .one_time_tokens()
        .consume(token)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Magic link consume failed");
            internal()
        })?
        .ok_or_else(invalid_link)?;

    let email = row.email.as_str();
    // Settle who owns the address before looking it up: no unproven claim may answer.
    super::proven_identifier::settle_proven(&state, &headers, CredentialType::Email, email, email)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "settle proven email failed");
            internal()
        })?;
    let (user, is_new_user) = match row.purpose {
        OneTimeTokenPurpose::SignIn => {
            let user = find_user_by_email(&state, email)
                .await?
                .ok_or_else(invalid_link)?;
            (user, false)
        }
        OneTimeTokenPurpose::SignUp => {
            if !is_allowed(&exp, Method::SignUp(Identifier::Email)) {
                return Err(ApiError::from_code(
                    ErrorCode::MethodDisabled,
                    "This sign-in method is turned off",
                )
                .into());
            }
            match find_user_by_email(&state, email).await? {
                Some(user) => (user, false),
                None => create_account(&state, email).await?,
            }
        }
    };
    if user.status != UserStatus::Active {
        return Err(
            ApiError::from_code(ErrorCode::AccountNotActive, "Account is not active").into(),
        );
    }

    let client_id = req.client_id.as_deref().or(row.client_id.as_deref());
    let app_source = req.app_source.as_deref().or(row.app_source.as_deref());
    let mut outcome = complete_email_login(
        &state,
        &headers,
        user,
        email,
        client_id,
        app_source,
        EmailProof::Link,
    )
    .await?;
    if let SignInOutcome::Tokens(ref mut response) = outcome {
        response.is_new_user = is_new_user;
    }
    Ok(Json(outcome))
}

#[cfg(test)]
mod tests {
    //! Handler tests. Those marked "DB-backed" return at once without
    //! `LULLABY_TEST_DATABASE_URL`. The sign-in experience row is global, so they hold
    //! `ROW_LOCK` and put the original row back before releasing it (also when an assertion
    //! fails: the scenario runs in its own task).

    use std::future::Future;
    use std::sync::{Arc, Mutex};

    use axum::http::StatusCode;
    use axum::{extract::State as AxState, http::Method as HttpMethod, routing::post, Router};
    use lullaby_common::{SignInExperience, User, UserStatus};
    use lullaby_storage::{NewOneTimeToken, OneTimeTokenPurpose};
    use serde_json::{json, Value};
    use uuid::Uuid;

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token, ROW_LOCK};
    use crate::middleware::{SCOPE_INTERNAL_READ, SCOPE_SIGN_IN_LINKS_SEND};
    use crate::test_http::TEST_MACHINE_CLIENT;
    use crate::test_support::{app_for, request_json, send, test_database_url, test_state_with};
    use lullaby_common::audit::{key as audit_key, AuditActorType};
    use lullaby_common::UserRole;

    type Mails = Arc<Mutex<Vec<Value>>>;

    /// A local stand-in for the Resend API that records every `POST /emails` body.
    async fn stub_mail_provider() -> (String, Mails) {
        let mails: Mails = Default::default();
        async fn emails(AxState(mails): AxState<Mails>, Json(body): Json<Value>) -> StatusCode {
            if let Ok(mut m) = mails.lock() {
                m.push(body);
            }
            StatusCode::OK
        }
        let app = Router::new()
            .route("/emails", post(emails))
            .with_state(mails.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), mails)
    }

    async fn state_with_mail() -> (AppState, Mails) {
        let (api_base, mails) = stub_mail_provider().await;
        let state = test_state_with(|c| {
            c.email.api_key = "test-key".to_string();
            c.email.api_base = api_base;
            c.email.base_url = "https://auth.example.test".to_string();
        })
        .await;
        (state, mails)
    }

    /// Wait (up to 5 s) until `mails` holds `n` messages: sending runs in a spawned task.
    async fn wait_for_mails(mails: &Mails, n: usize) {
        for _ in 0..100 {
            if mails.lock().unwrap().len() >= n {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("expected {n} mails, got {}", mails.lock().unwrap().len());
    }

    fn unique_email(tag: &str) -> String {
        format!("magic-{tag}-{}@example.invalid", Uuid::new_v4())
    }

    async fn make_user(state: &AppState, email: &str, status: UserStatus) -> User {
        let mut user = User::new(email.to_string(), "not-a-real-hash".to_string());
        user.status = status;
        user.name = Some("Magic Tester".to_string());
        state.storage.users().create(&user).await.unwrap();
        user
    }

    /// The row with email magic link on and email sign-up on or off.
    fn row(original: &SignInExperience, magic_link: bool, email_sign_up: bool) -> SignInExperience {
        let mut exp = original.clone();
        for m in exp.sign_in.iter_mut().filter(|m| m.identifier == "email") {
            m.magic_link = magic_link;
        }
        exp.sign_up.identifiers = if email_sign_up {
            vec!["phone".to_string(), "email".to_string()]
        } else {
            vec!["phone".to_string()]
        };
        exp
    }

    /// Run `scenario` with the sign-in experience set to `row(.., magic_link, email_sign_up)`,
    /// then put the original row back.
    async fn with_row<F, Fut>(state: &AppState, magic_link: bool, email_sign_up: bool, scenario: F)
    where
        F: FnOnce(AppState) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let _row = ROW_LOCK.lock().await;
        let store = state.storage.sign_in_experience();
        let original = store.get().await.unwrap();
        store
            .update(&row(&original, magic_link, email_sign_up), None)
            .await
            .unwrap();
        let outcome = tokio::spawn(scenario(state.clone())).await;
        store.update(&original, None).await.unwrap();
        outcome.unwrap();
    }

    fn token_in(mail: &Value) -> String {
        let text = mail["text"].as_str().unwrap();
        let rest = text
            .split("https://auth.example.test/magic/")
            .nth(1)
            .expect("link in the mail text");
        rest.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect()
    }

    async fn call(app: &Router, uri: &str, body: Value) -> crate::test_support::TestResponse {
        request_json(app, HttpMethod::POST, uri, &body).await
    }

    #[test]
    fn link_is_base_url_magic_token() {
        assert_eq!(
            magic_link_url("https://auth.example.test/", "abc"),
            "https://auth.example.test/magic/abc"
        );
        assert_eq!(
            magic_link_url("https://auth.example.test", "abc"),
            "https://auth.example.test/magic/abc"
        );
    }

    #[test]
    fn address_shape() {
        assert!(is_valid_email("a@b.co"));
        assert!(!is_valid_email("nope"));
        assert!(!is_valid_email("a@b@c.co"));
        assert!(!is_valid_email("@b.co"));
        assert!(!is_valid_email(&format!("{}@b.co", "a".repeat(260))));
    }

    #[test]
    fn method_gate_follows_the_email_flag() {
        let mut exp = SignInExperience::default();
        assert!(!is_allowed(&exp, Method::MagicLink), "off in the seed");
        exp.sign_in[1].magic_link = true;
        assert!(is_allowed(&exp, Method::MagicLink));
        // The flag on the phone method does not count.
        exp.sign_in[1].magic_link = false;
        exp.sign_in[0].magic_link = true;
        assert!(!is_allowed(&exp, Method::MagicLink));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn disabled_method_is_403_on_send_and_verify() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        with_row(&state, false, true, |_| async move {
            let email = unique_email("off");
            let res = call(&app, "/magic-link/send", json!({"email": email})).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
            assert_eq!(res.json()["error"], "method_disabled");
            let res = call(&app, "/magic-link/verify", json!({"token": "x"})).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
            assert_eq!(res.json()["error"], "method_disabled");
        })
        .await;
        assert!(mails.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_email_gets_200_and_no_mail_when_sign_up_is_off() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        let known = unique_email("known");
        let user = make_user(&state, &known, UserStatus::Active).await;
        let suspended_email = unique_email("suspended");
        let suspended = make_user(&state, &suspended_email, UserStatus::Suspended).await;

        let (known2, mails2) = (known.clone(), mails.clone());
        with_row(&state, true, false, |_| async move {
            // Same answer for an unknown address and a suspended account.
            for email in [unique_email("unknown"), suspended_email] {
                let res = call(&app, "/magic-link/send", json!({"email": email})).await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                assert_eq!(res.json(), json!({"sent": true}));
            }
            // A known address answers the same and is the only one mailed.
            let res = call(&app, "/magic-link/send", json!({"email": known2})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json(), json!({"sent": true}));
            wait_for_mails(&mails2, 1).await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let received = mails2.lock().unwrap().clone();
            assert_eq!(received.len(), 1, "only the known account is mailed");
            assert_eq!(received[0]["to"], json!([known2]));
        })
        .await;
        let _ = state.storage.users().delete(user.id).await;
        let _ = state.storage.users().delete(suspended.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_authenticator_app_is_asked_for_after_the_link() {
        // DB-backed. Before W1.1c the link signed in without the authenticator code.
        if test_database_url().is_none() {
            return;
        }
        let (mut state, mails) = state_with_mail().await;
        // `/login/mfa` counts its attempts in the cache.
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let email = unique_email("totp");
        let secret = lullaby_core::TotpService::generate_secret().unwrap();
        let mut user = User::new(email.clone(), "not-a-real-hash".to_string());
        // An account that set up an authenticator app proved its address; one that proved
        // nothing is taken over and stripped by the link (`proven_identifier`).
        user.email_verified = true;
        user.totp_secret = Some(secret.clone());
        user.totp_enabled = true;
        state.storage.users().create(&user).await.unwrap();

        let (e2, m2) = (email.clone(), mails.clone());
        with_row(&state, true, false, |_| async move {
            let res = call(&app, "/magic-link/send", json!({"email": e2})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            wait_for_mails(&m2, 1).await;
            let token = token_in(&m2.lock().unwrap()[0]);

            let res = call(&app, "/magic-link/verify", json!({"token": token})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let body = res.json();
            assert_eq!(body["requires_mfa"], json!(true), "{body}");
            assert!(body.get("access_token").is_none(), "no tokens yet: {body}");
            assert!(body.get("refresh_token").is_none(), "no tokens yet: {body}");
            assert_eq!(body["mfa_methods"], json!(["totp"]));

            // `/login/mfa` finishes it, as after a password.
            let code =
                lullaby_core::TotpService::generate_current(&secret, &e2, "Lullaby").unwrap();
            let res = call(
                &app,
                "/login/mfa",
                json!({"mfa_token": body["mfa_token"], "code": code}),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert!(res.json()["access_token"].is_string());
        })
        .await;
        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn known_email_gets_a_link_that_logs_in_once() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        let email = unique_email("login");
        let user = make_user(&state, &email, UserStatus::Active).await;

        let (e2, m2, uid) = (email.clone(), mails.clone(), user.id);
        let st = state.clone();
        with_row(&state, true, false, |_| async move {
            let res = call(
                &app,
                "/magic-link/send",
                json!({"email": e2.to_uppercase()}),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            wait_for_mails(&m2, 1).await;
            let mail = m2.lock().unwrap()[0].clone();
            assert_eq!(mail["to"], json!([e2]));
            assert_eq!(mail["subject"], "Your Lullaby sign-in link");
            let token = token_in(&mail);
            assert_eq!(token.len(), 43);
            assert!(mail["html"].as_str().unwrap().contains(&token));

            let res = call(&app, "/magic-link/verify", json!({"token": token})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let body = res.json();
            assert_eq!(body["user_id"], uid.to_string());
            assert_eq!(body["token_type"], "Bearer");
            assert_eq!(body["is_new_user"], false);
            assert!(!body["access_token"].as_str().unwrap().is_empty());
            assert!(!body["refresh_token"].as_str().unwrap().is_empty());
            assert!(!body["session_id"].as_str().unwrap().is_empty());

            // The login is audited and the address is now verified.
            let log = st
                .storage
                .audit()
                .get_user_audit_logs(uid, 20)
                .await
                .unwrap();
            assert!(log
                .iter()
                .any(|l| l.action == lullaby_common::AuditAction::Login));
            let reloaded = st.storage.users().get(uid).await.unwrap().unwrap();
            assert!(reloaded.email_verified);

            // One login-history row, recorded as a magic-link login (not an email OTP), and
            // exactly one sign-in event, so the PostSignIn hook fires once.
            let history = st
                .storage
                .audit()
                .get_user_login_history(uid, 20)
                .await
                .unwrap();
            assert_eq!(history.len(), 1, "{history:?}");
            assert!(history[0].success);
            assert_eq!(
                history[0].login_method,
                Some(lullaby_common::LoginMethod::MagicLink)
            );
            let events = st
                .storage
                .audit()
                .list_events(&lullaby_storage::audit::AuditEventFilter {
                    key_prefix: Some("Interaction.SignIn.Submit".to_string()),
                    actor_id: Some(uid.to_string()),
                    limit: 50,
                    ..Default::default()
                })
                .await
                .unwrap()
                .events;
            assert_eq!(events.len(), 1, "{events:?}");

            // Replay and garbage are the same 401.
            for token in [token.as_str(), "not-a-token", ""] {
                let res = call(&app, "/magic-link/verify", json!({"token": token})).await;
                assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
                assert_eq!(res.json()["error"], "invalid_or_expired_link");
            }
        })
        .await;
        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn expired_link_and_suspended_account_are_refused() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, _mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        let active_email = unique_email("expired");
        let active = make_user(&state, &active_email, UserStatus::Active).await;
        let suspended_email = unique_email("banned");
        let suspended = make_user(&state, &suspended_email, UserStatus::Suspended).await;

        with_row(&state, true, false, |st| async move {
            let store = st.storage.one_time_tokens();
            let expired = store
                .create(NewOneTimeToken {
                    email: &active_email,
                    purpose: OneTimeTokenPurpose::SignIn,
                    client_id: None,
                    app_source: None,
                    request_ip: None,
                    ttl: std::time::Duration::ZERO,
                })
                .await
                .unwrap();
            let res = call(&app, "/magic-link/verify", json!({"token": expired})).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
            assert_eq!(res.json()["error"], "invalid_or_expired_link");

            let banned = store
                .create(NewOneTimeToken {
                    email: &suspended_email,
                    purpose: OneTimeTokenPurpose::SignIn,
                    client_id: None,
                    app_source: None,
                    request_ip: None,
                    ttl: std::time::Duration::from_secs(900),
                })
                .await
                .unwrap();
            let res = call(&app, "/magic-link/verify", json!({"token": banned})).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
            assert_eq!(res.json()["error"], "account_not_active");
        })
        .await;
        let _ = state.storage.users().delete(active.id).await;
        let _ = state.storage.users().delete(suspended.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_email_signs_up_through_the_link_when_sign_up_is_on() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        let email = unique_email("signup");

        let (e2, m2) = (email.clone(), mails.clone());
        let st = state.clone();
        with_row(&state, true, true, |_| async move {
            let res = call(&app, "/magic-link/send", json!({"email": e2})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json(), json!({"sent": true}));
            wait_for_mails(&m2, 1).await;
            let mail = m2.lock().unwrap()[0].clone();
            assert_eq!(mail["subject"], "Finish creating your Lullaby account");
            let token = token_in(&mail);

            let res = call(&app, "/magic-link/verify", json!({"token": token})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let body = res.json();
            assert_eq!(body["is_new_user"], true);
            let user = st.storage.users().get_by_email(&e2).await.unwrap().unwrap();
            assert_eq!(body["user_id"], user.id.to_string());
            assert!(user.email_verified);
            assert!(!user.has_password());

            // The registration is audited with the magic_link channel.
            let log = st
                .storage
                .audit()
                .get_user_audit_logs(user.id, 20)
                .await
                .unwrap();
            assert!(log
                .iter()
                .any(|l| l.action == lullaby_common::AuditAction::AccountCreated));
            let _ = st.storage.users().delete(user.id).await;

            let res = call(&app, "/magic-link/verify", json!({"token": token})).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sixth_send_in_an_hour_is_429_for_known_and_unknown_addresses() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, _mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        let known = unique_email("limit");
        let user = make_user(&state, &known, UserStatus::Active).await;
        let unknown = unique_email("limit-unknown");

        with_row(&state, true, false, |_| async move {
            for email in [known, unknown] {
                for _ in 0..5 {
                    let res = call(&app, "/magic-link/send", json!({"email": email})).await;
                    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                }
                let res = call(&app, "/magic-link/send", json!({"email": email})).await;
                assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
            }
        })
        .await;
        let _ = state.storage.users().delete(user.id).await;
    }

    // ── Sign-in links sent by the console and by a machine client ────────────────────────────
    // (`site/content/docs/clients/machine-clients.mdx`)

    const MACHINE_SECRET: &str = crate::test_http::TEST_MACHINE_SECRET;

    /// The `User.SignInLink.Sent` rows that name `user` as their target.
    async fn sent_events(
        state: &AppState,
        user: Uuid,
    ) -> Vec<lullaby_common::audit::StoredAuditEvent> {
        state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some(audit_key::USER_SIGN_IN_LINK_SENT.to_string()),
                target_id: Some(user.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn verified_user(state: &AppState, email: &str, status: UserStatus) -> User {
        let mut user = User::new(email.to_string(), "not-a-real-hash".to_string());
        user.status = status;
        user.name = Some("Link Tester".to_string());
        user.email_verified = true;
        state.storage.users().create(&user).await.unwrap();
        user
    }

    async fn console_send(
        app: &Router,
        token: &str,
        user: Uuid,
    ) -> crate::test_support::TestResponse {
        authed(
            app,
            HttpMethod::POST,
            &format!("/admin/users/{user}/sign-in-link"),
            token,
            None,
        )
        .await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_console_mails_the_link_to_the_verified_address_and_to_no_one_else() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        let email = unique_email("console");
        let user = verified_user(&state, &email, UserStatus::Active).await;
        let (support, support_token) = user_with_token(&state, UserRole::Support).await;
        let (reader, reader_token) = user_with_token(&state, UserRole::ReadOnly).await;
        // The refusals: an address nobody verified, a suspended and a merged account.
        let unverified = make_user(&state, &unique_email("unverified"), UserStatus::Active).await;
        let suspended =
            verified_user(&state, &unique_email("suspended"), UserStatus::Suspended).await;
        let merged = verified_user(&state, &unique_email("merged"), UserStatus::Merged).await;

        let (m2, st, uid, sid) = (mails.clone(), state.clone(), user.id, support.id);
        let refused = [
            (unverified.id, StatusCode::CONFLICT, "no_verified_email"),
            (suspended.id, StatusCode::FORBIDDEN, "account_not_active"),
            (merged.id, StatusCode::FORBIDDEN, "account_not_active"),
        ];
        let email2 = email.clone();
        with_row(&state, true, false, |_| async move {
            // A read-only console role is refused, and nothing is mailed.
            let res = console_send(&app, &reader_token, uid).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
            assert!(m2.lock().unwrap().is_empty());

            // Support sends exactly one mail, to the verified address, and learns nothing else.
            let res = console_send(&app, &support_token, uid).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json(), json!({"sent": true}));
            assert_eq!(m2.lock().unwrap().len(), 1);
            let mail = m2.lock().unwrap()[0].clone();
            assert_eq!(mail["to"], json!([email2.clone()]));
            assert_eq!(mail["subject"], "Your Lullaby sign-in link");
            let token = token_in(&mail);
            assert!(!res.text().contains(&token), "the link is never returned");
            assert!(
                !res.text().contains(&email2),
                "the address is never returned"
            );

            // The link signs the person in through the existing verify.
            let res = call(&app, "/magic-link/verify", json!({"token": token})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json()["user_id"], uid.to_string());

            // The audit row names the admin and the person, and holds no address or token.
            let events = sent_events(&st, uid).await;
            assert_eq!(events.len(), 1, "{events:?}");
            let actor = events[0].actor.as_ref().unwrap();
            assert_eq!(actor.id, sid.to_string());
            assert_eq!(actor.kind, AuditActorType::Admin);
            let row = format!("{:?}", events[0]);
            assert!(!row.contains(&email2), "no address in the audit row: {row}");
            assert!(!row.contains(&token), "no token in the audit row: {row}");

            // Refused, with a code each, and no further mail or audit row.
            for (id, status, code) in refused {
                let res = console_send(&app, &support_token, id).await;
                assert_eq!(res.status, status, "{code}: {}", res.text());
                assert_eq!(res.json()["error"], code, "{}", res.text());
                assert!(sent_events(&st, id).await.is_empty());
            }
            let res = console_send(&app, &support_token, Uuid::new_v4()).await;
            assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
            assert_eq!(m2.lock().unwrap().len(), 1);
        })
        .await;
        for id in [
            user.id,
            unverified.id,
            suspended.id,
            merged.id,
            support.id,
            reader.id,
        ] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_console_refuses_when_magic_links_are_off_and_counts_the_public_limit() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, mails) = state_with_mail().await;
        let app = app_for(state.clone()).await;
        let user = verified_user(&state, &unique_email("off"), UserStatus::Active).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;

        let (app2, token2, uid) = (app.clone(), token.clone(), user.id);
        with_row(&state, false, false, |_| async move {
            let res = console_send(&app2, &token2, uid).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
            assert_eq!(res.json()["error"], "method_disabled");
        })
        .await;
        assert!(mails.lock().unwrap().is_empty());

        // The sixth send in an hour to one address is the public route's 429.
        let m2 = mails.clone();
        with_row(&state, true, false, |_| async move {
            for _ in 0..5 {
                let res = console_send(&app, &token, uid).await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            }
            let res = console_send(&app, &token, uid).await;
            assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
            assert_eq!(m2.lock().unwrap().len(), 5);
        })
        .await;
        for id in [user.id, admin.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    /// A client-credentials token of `client` for `scope`.
    async fn service_token(app: &Router, client: &str, secret: &str, scope: &str) -> String {
        let body = format!(
            "grant_type=client_credentials&client_id={client}&client_secret={secret}&scope={}",
            scope.replace(':', "%3A")
        );
        let req = axum::http::Request::builder()
            .method(HttpMethod::POST)
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(body))
            .unwrap();
        let res = send(app, req).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["access_token"].as_str().unwrap().to_string()
    }

    async fn internal_send(
        app: &Router,
        token: &str,
        body: Value,
    ) -> crate::test_support::TestResponse {
        let req = axum::http::Request::builder()
            .method(HttpMethod::POST)
            .uri("/internal/sign-in-links")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        send(app, req).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_machine_route_needs_the_scope_opens_to_any_holder_and_carries_the_client_id() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let (state, mails) = state_with_mail().await;
        let machine = crate::test_http::machine_client();
        state.storage.clients().upsert(&machine).await.unwrap();
        state.jwt_service.add_expected_audience(&machine.id);
        // Another machine client that holds only this scope: the route is open to it too.
        let other_id = format!("test-machine-{}", Uuid::new_v4().simple());
        let other = crate::test_http::machine_client_with(&other_id, &[SCOPE_SIGN_IN_LINKS_SEND]);
        state.storage.clients().upsert(&other).await.unwrap();
        state.jwt_service.add_expected_audience(&other_id);
        let app = app_for(state.clone()).await;

        let email = unique_email("internal");
        let user = verified_user(&state, &email, UserStatus::Active).await;
        let unverified = make_user(&state, &unique_email("unverified"), UserStatus::Active).await;
        let suspended =
            verified_user(&state, &unique_email("suspended"), UserStatus::Suspended).await;

        let (m2, st, uid) = (mails.clone(), state.clone(), user.id);
        let (unverified_id, suspended_id) = (unverified.id, suspended.id);
        let email2 = email.clone();
        let other2 = other_id.clone();
        with_row(&state, true, false, |_| async move {
            let good = service_token(
                &app,
                TEST_MACHINE_CLIENT,
                MACHINE_SECRET,
                SCOPE_SIGN_IN_LINKS_SEND,
            )
            .await;
            // Without the scope, and without a token, the route is closed.
            let wrong_scope = service_token(
                &app,
                TEST_MACHINE_CLIENT,
                MACHINE_SECRET,
                SCOPE_INTERNAL_READ,
            )
            .await;
            let res = internal_send(&app, &wrong_scope, json!({"user_id": uid})).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
            let res = call(&app, "/internal/sign-in-links", json!({"user_id": uid})).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
            assert!(m2.lock().unwrap().is_empty());

            // The machine client sends one mail to the verified address; client_id rides in the link.
            let res = internal_send(
                &app,
                &good,
                json!({"user_id": uid, "client_id": "test-web", "app_source": "example-web"}),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json(), json!({"sent": true}));
            assert_eq!(m2.lock().unwrap().len(), 1);
            let mail = m2.lock().unwrap()[0].clone();
            assert_eq!(mail["to"], json!([email2.clone()]));
            let token = token_in(&mail);
            assert!(!res.text().contains(&token) && !res.text().contains(&email2));
            let row = st
                .storage
                .one_time_tokens()
                .consume(&token)
                .await
                .unwrap()
                .expect("the token row");
            assert_eq!(row.client_id.as_deref(), Some("test-web"));
            assert_eq!(row.app_source.as_deref(), Some("example-web"));
            assert_eq!(row.purpose, OneTimeTokenPurpose::SignIn);

            // The audit row names the machine client and holds no address.
            let events = sent_events(&st, uid).await;
            assert_eq!(events.len(), 1, "{events:?}");
            let actor = events[0].actor.as_ref().unwrap();
            assert_eq!(actor.kind, AuditActorType::Client);
            assert_eq!(actor.id, TEST_MACHINE_CLIENT);
            let dump = format!("{:?}", events[0]);
            assert!(!dump.contains(&email2) && !dump.contains(&token), "{dump}");

            // A second link signs in through the existing verify.
            let res = internal_send(&app, &good, json!({"user_id": uid})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let mail = m2.lock().unwrap()[1].clone();
            let res = call(
                &app,
                "/magic-link/verify",
                json!({"token": token_in(&mail)}),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json()["user_id"], uid.to_string());

            // Refusals carry their codes and mail nothing.
            for (id, status, code) in [
                (unverified_id, StatusCode::CONFLICT, "no_verified_email"),
                (suspended_id, StatusCode::FORBIDDEN, "account_not_active"),
                (Uuid::new_v4(), StatusCode::NOT_FOUND, "user_not_found"),
            ] {
                let res = internal_send(&app, &good, json!({"user_id": id})).await;
                assert_eq!(res.status, status, "{code}: {}", res.text());
                assert_eq!(res.json()["error"], code);
            }
            let res = internal_send(&app, &good, json!({"user_id": uid, "extra": 1})).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
            assert_eq!(m2.lock().unwrap().len(), 2);

            // No client id is special: another machine client holding the scope sends too, and
            // the audit row names it.
            let theirs =
                service_token(&app, &other2, MACHINE_SECRET, SCOPE_SIGN_IN_LINKS_SEND).await;
            let res = internal_send(&app, &theirs, json!({"user_id": uid})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(m2.lock().unwrap().len(), 3);
            let events = sent_events(&st, uid).await;
            assert!(
                events
                    .iter()
                    .any(|e| e.actor.as_ref().is_some_and(|a| a.id == other2)),
                "{events:?}"
            );
        })
        .await;
        // And with magic links off the route is refused as the method is.
        let good = {
            let app = app_for(state.clone()).await;
            service_token(
                &app,
                TEST_MACHINE_CLIENT,
                MACHINE_SECRET,
                SCOPE_SIGN_IN_LINKS_SEND,
            )
            .await
        };
        let app = app_for(state.clone()).await;
        with_row(&state, false, false, |_| async move {
            let res = internal_send(&app, &good, json!({"user_id": uid})).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
            assert_eq!(res.json()["error"], "method_disabled");
        })
        .await;
        let _ = state.storage.clients().delete(&other_id).await;
        for id in [user.id, unverified.id, suspended.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_sign_in_that_owed_an_authenticator_code_is_recorded_as_a_link_sign_in() {
        // DB-backed and Redis-backed (`/login/mfa` counts its attempts in the cache). Before the
        // fix `/login/mfa` recorded every sign-in it finished as a password sign-in.
        if test_database_url().is_none() {
            return;
        }
        let (mut state, mails) = state_with_mail().await;
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let email = unique_email("method");
        let secret = lullaby_core::TotpService::generate_secret().unwrap();
        let mut user = User::new(email.clone(), "not-a-real-hash".to_string());
        user.email_verified = true;
        user.totp_secret = Some(secret.clone());
        user.totp_enabled = true;
        state.storage.users().create(&user).await.unwrap();

        let (e2, m2, st, uid) = (email.clone(), mails.clone(), state.clone(), user.id);
        with_row(&state, true, false, |_| async move {
            let res = call(&app, "/magic-link/send", json!({"email": e2})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            wait_for_mails(&m2, 1).await;
            let token = token_in(&m2.lock().unwrap()[0]);
            let res = call(&app, "/magic-link/verify", json!({"token": token})).await;
            let body = res.json();
            assert_eq!(body["requires_mfa"], json!(true), "{body}");

            let code =
                lullaby_core::TotpService::generate_current(&secret, &e2, "Lullaby").unwrap();
            let res = call(
                &app,
                "/login/mfa",
                json!({"mfa_token": body["mfa_token"], "code": code}),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());

            let history = st
                .storage
                .audit()
                .get_user_login_history(uid, 20)
                .await
                .unwrap();
            assert_eq!(history.len(), 1, "{history:?}");
            assert!(history[0].success);
            assert_eq!(
                history[0].login_method,
                Some(lullaby_common::LoginMethod::MagicLink),
                "recorded as the first factor that was used, not as a password"
            );
        })
        .await;
        let _ = state.storage.users().delete(user.id).await;
    }
}
