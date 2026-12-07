//! Sign in with an upstream OpenID Connect provider (Microsoft first). The protocol runs in
//! `lullaby_core::UpstreamOidc` (the `openidconnect` crate); this module is the HTTP side.
//!
//! Public routes:
//! - `GET  /upstream/:provider/authorize?client_id=&redirect_uri=&state=[&mode=link]`
//!   browser flow, step 1: redirects to the provider.
//! - `GET  /upstream/:provider/callback?code=&state=` step 2: signs the user in and redirects to
//!   the app's `redirect_uri` with a one-time `code` (exchanged at `POST /token`, like every
//!   web social login) and the app's own `state`.
//! - `POST /upstream/:provider/token` `{id_token, nonce, client_id?, app_source?}` for native
//!   apps that got an ID token from the platform SDK; answers like `POST /social/token`.
//!
//! Admin routes (admin role): `GET /admin/upstream-providers`,
//! `PUT|DELETE /admin/upstream-providers/:id`.
//!
//! # Browser flow state
//!
//! `authorize` parks `{csrf, nonce, PKCE verifier, app client_id, app redirect_uri, app state,
//! link user}` in `temp_data` under a random key for 10 minutes and sends the same key to the
//! provider as `state`. `callback` takes it with one `DELETE ... RETURNING`, so a state works
//! once, replays and expiry both read as "invalid or expired state". The CSRF token is also
//! set as an `HttpOnly` cookie named after the state; the callback refuses a browser that
//! does not hold it, which stops an attacker from pushing their own provider login into a
//! victim's browser. The app's `redirect_uri` must match one registered for its `client_id`
//! exactly, checked at `authorize` and again when the code is exchanged.
//!
//! # Account resolution ([`resolve`], Rauthy's rules)
//!
//! 1. `allowed_domains`, when set, must contain the email's domain. Always first.
//! 2. A link for `(provider, sub)` exists: sign in as that user.
//! 3. The user started the flow from a session (`mode=link`): link to that user.
//! 4. The token's email is verified and an account owns that email: link to it only if the
//!    provider has `auto_link` and that account's own email is verified too (an unverified
//!    local account could belong to an attacker who signed up with the address); otherwise
//!    `403 account_not_linked`.
//! 5. Otherwise, with `auto_onboarding` and a verified email: create the account. With
//!    onboarding off: `403 account_not_linked`; no email: `400 email_required`; unverified:
//!    `403 email_not_verified`.
//!
//! "Verified" is the `email_verified` claim. A provider that never sends the claim
//! (Microsoft Entra) counts as verified only when the row says `trust_email`, which the admin
//! API refuses for multi-tenant endpoints. An explicit `email_verified: false` always wins.
//!
//! # Audit
//!
//! `Interaction.SignIn.Submit` with `{channel: "upstream", provider}` on every sign-in and
//! `Interaction.Register.Submit` with the same metadata when an account is created. The
//! admin writes are `SignInExperience.Updated` rows (`upstream_provider.put|delete`).
//! Sign-ins run `login::fire_login_events_with` (with the metadata above), the same code as
//! every other login, so the login-history row (method `sso`), the single
//! `Interaction.SignIn.Submit` and the new-device and new-IP alert emails come from one place.

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap},
    response::{IntoResponse, Redirect, Response},
    Extension, Json,
};
use chrono::Utc;
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{AuditAction, LoginMethod, User, UserStatus};
use lullaby_core::{PkceCodes, UpstreamConfig, UpstreamError, UpstreamIdentity, UpstreamOidc};
use lullaby_storage::{is_valid_provider_id, is_valid_secret_ref, LinkProfile, UpstreamProvider};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::adaptive_mfa::SignInContext;
use super::authorize::AuthorizeRequest;
use super::mfa_policy::{passwordless_second_factor, SignInOutcome};
use super::org_sign_in::{require_org_sign_in, SignInError, SignInMethod};
use super::sign_in_experience::{require_method, Method};
use super::social::{
    check_app_request, complete_social_web_login, issue_social_session, SocialTokenResponse,
};
use crate::cookies::{cookie_value, with_cookie};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

const STATE_PREFIX: &str = "upstream_flow:";
const STATE_TTL_SECS: i64 = 600;
const CSRF_COOKIE_PREFIX: &str = "upstream_csrf_";
const MAX_STATE_LEN: usize = 512;
const MAX_ID_TOKEN_LEN: usize = 16 * 1024;
/// Provider ids that name the native Google and Apple flows in `handlers/social.rs`.
const RESERVED_IDS: &[&str] = &["google", "apple"];

// ============================================================================
// Account resolution (pure)
// ============================================================================

/// What the lookups found, and the provider's policy.
#[derive(Debug, Clone)]
pub(crate) struct ResolveInput<'a> {
    /// The user linked to `(provider, sub)`, if any.
    pub linked_user: Option<Uuid>,
    /// The token's email, trimmed and lowercased.
    pub email: Option<&'a str>,
    /// See [`effective_email_verified`].
    pub email_verified: bool,
    /// The user that owns `email`, if any.
    pub email_user: Option<Uuid>,
    /// Whether that user's own email is verified. An unverified local account may have been
    /// created by someone who does not own the address, so it is never linked to.
    pub email_user_verified: bool,
    /// The signed-in user who started a `mode=link` flow.
    pub session_user: Option<Uuid>,
    pub auto_link: bool,
    pub auto_onboarding: bool,
    pub allowed_domains: &'a [String],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    DomainNotAllowed,
    AccountNotLinked,
    EmailRequired,
    EmailNotVerified,
    AlreadyLinked,
}

impl Refusal {
    fn into_error(self) -> ApiError {
        match self {
            Self::DomainNotAllowed => ApiError::from_code(
                ErrorCode::DomainNotAllowed,
                "This email domain is not allowed to sign in with this provider",
            ),
            Self::AccountNotLinked => ApiError::from_code(
                ErrorCode::AccountNotLinked,
                "No account is linked to this provider identity",
            ),
            Self::EmailRequired => ApiError::from_code(
                ErrorCode::EmailRequired,
                "The provider did not return an email address",
            ),
            Self::EmailNotVerified => ApiError::from_code(
                ErrorCode::EmailNotVerified,
                "Verify your email address before signing in",
            ),
            Self::AlreadyLinked => ApiError::from_code(
                ErrorCode::AlreadyLinked,
                "This identity is already linked to another account",
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// Sign in as this user; the identity is already linked.
    SignIn(Uuid),
    /// Link the identity to this user (and sign in as them, unless in a link flow).
    Link(Uuid),
    /// Create an account from the token's verified email, link it, sign in.
    Create,
    Refuse(Refusal),
}

/// Whether the provider vouches for the email: the claim when present, else the row's
/// `trust_email`.
pub(crate) fn effective_email_verified(claim: Option<bool>, trust_email: bool) -> bool {
    claim.unwrap_or(trust_email)
}

fn domain_allowed(email: Option<&str>, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let Some((_, domain)) = email.and_then(|e| e.rsplit_once('@')) else {
        return false;
    };
    let domain = domain.trim().to_lowercase();
    allowed.iter().any(|d| d.trim().to_lowercase() == domain)
}

/// Decide what to do with a verified upstream identity. No I/O, so every rule is tested
/// without a database.
pub(crate) fn resolve(input: &ResolveInput<'_>) -> Resolution {
    if !domain_allowed(input.email, input.allowed_domains) {
        return Resolution::Refuse(Refusal::DomainNotAllowed);
    }
    if let Some(session_user) = input.session_user {
        return match input.linked_user {
            Some(linked) if linked != session_user => Resolution::Refuse(Refusal::AlreadyLinked),
            _ => Resolution::Link(session_user),
        };
    }
    if let Some(linked) = input.linked_user {
        return Resolution::SignIn(linked);
    }
    if let (Some(_), Some(owner)) = (input.email, input.email_user) {
        return if input.email_verified && input.email_user_verified && input.auto_link {
            Resolution::Link(owner)
        } else {
            Resolution::Refuse(Refusal::AccountNotLinked)
        };
    }
    if !input.auto_onboarding {
        return Resolution::Refuse(Refusal::AccountNotLinked);
    }
    match (input.email, input.email_verified) {
        (None, _) => Resolution::Refuse(Refusal::EmailRequired),
        (Some(_), false) => Resolution::Refuse(Refusal::EmailNotVerified),
        (Some(_), true) => Resolution::Create,
    }
}

// ============================================================================
// Shared helpers
// ============================================================================

fn generate_token() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

async fn load_provider(state: &AppState, id: &str) -> Result<UpstreamProvider, ApiError> {
    let unknown = || ApiError::from_code(ErrorCode::UnknownProvider, "Unknown provider");
    if !is_valid_provider_id(id) {
        return Err(unknown());
    }
    match state.storage.upstream_providers().get(id).await? {
        Some(p) if p.enabled => Ok(p),
        _ => Err(unknown()),
    }
}

fn oidc_config(p: &UpstreamProvider) -> UpstreamConfig {
    UpstreamConfig {
        id: p.id.clone(),
        issuer: p.issuer.clone(),
        client_id: p.client_id.clone(),
        client_secret: p.client_secret(),
        scopes: p.scopes.clone(),
        use_pkce: p.use_pkce,
        // Platform-level providers are set up by a platform admin: no manual endpoints, and
        // no address restrictions beyond the shared client's.
        endpoints: None,
        untrusted: false,
    }
}

/// Discover the provider. A row that names a secret whose variable is unset is
/// "not configured" (503) rather than a confusing token-endpoint failure later.
async fn connect(p: &UpstreamProvider) -> Result<UpstreamOidc, ApiError> {
    if p.client_secret_ref.is_some() && p.client_secret().is_none() {
        tracing::error!(provider = %p.id, "client secret variable is not set");
        return Err(ApiError::from_code(
            ErrorCode::ProviderNotConfigured,
            format!("{} login is not configured", p.display_name),
        ));
    }
    UpstreamOidc::discover(oidc_config(p)).await.map_err(|e| {
        tracing::warn!(provider = %p.id, error = %e, "Upstream discovery failed");
        ApiError::from_code(
            ErrorCode::ProviderUnavailable,
            "The identity provider is unavailable",
        )
    })
}

/// The URL registered with the provider as this service's redirect URI.
fn callback_url(state: &AppState, provider_id: &str) -> String {
    format!(
        "{}/upstream/{}/callback",
        state.config.jwt.issuer.trim_end_matches('/'),
        provider_id
    )
}

pub(super) fn secure_cookies(state: &AppState) -> bool {
    state.config.jwt.issuer.starts_with("https://")
}

fn csrf_cookie(state: &AppState, state_id: &str, value: &str, max_age: i64) -> String {
    format!(
        "{CSRF_COOKIE_PREFIX}{state_id}={value}; Path=/upstream; Max-Age={max_age}; HttpOnly; SameSite=Lax{}",
        if secure_cookies(state) { "; Secure" } else { "" }
    )
}

async fn session_user_from_bearer(state: &AppState, headers: &HeaderMap) -> Result<Uuid, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::BearerTokenRequiredForMode,
                "Bearer token required for mode=link",
            )
        })?;
    let claims = state
        .verify_own_bearer(token)
        .await
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidAccessToken, "Invalid access token"))?;
    // A session signed in through an organization's IdP cannot link a provider.
    let (user, binding) = super::require_user_subject(state, &claims).await?;
    crate::sso_binding::refuse_if_bound(&binding)?;
    Ok(user.id)
}

/// A registered app and one of its registered redirect URIs.
async fn check_client(
    state: &AppState,
    client_id: &str,
    redirect_uri: Option<&str>,
) -> Result<(), ApiError> {
    if client_id.is_empty() || client_id.len() > 128 {
        return Err(ApiError::from_code(
            ErrorCode::InvalidClient,
            "Unknown client",
        ));
    }
    let client = state
        .storage
        .clients()
        .get(client_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::InvalidClient, "Unknown client"))?;
    if let Some(uri) = redirect_uri {
        if !client.is_redirect_uri_valid(uri) {
            return Err(ApiError::from_code(
                ErrorCode::InvalidRedirectUri,
                "redirect_uri is not registered for this client",
            ));
        }
    }
    Ok(())
}

fn upstream_error(e: &UpstreamError, provider: &str) -> ApiError {
    tracing::warn!(provider = %provider, error = %e, "Upstream sign-in failed");
    match e {
        UpstreamError::IdToken(_) | UpstreamError::NonceMismatch => ApiError::from_code(
            ErrorCode::IdTokenValidationFailed,
            "ID token validation failed",
        ),
        UpstreamError::Exchange(_) => {
            ApiError::from_code(ErrorCode::TokenExchangeFailed, "Token exchange failed")
        }
        UpstreamError::NoIdToken => ApiError::from_code(
            ErrorCode::IdTokenMissing,
            "The provider returned no ID token",
        ),
        UpstreamError::Config(_) | UpstreamError::Discovery(_) => ApiError::from_code(
            ErrorCode::ProviderUnavailable,
            "The identity provider is unavailable",
        ),
    }
}

// ============================================================================
// Audit
// ============================================================================

async fn audit_event(state: &AppState, key: &str, user: &User, provider: &str) {
    let event = AuditEvent::new(key)
        .actor(AuditActor::user(user.id))
        .target(AuditTarget::new("user", user.id))
        .metadata(serde_json::json!({ "channel": "upstream", "provider": provider }));
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(user_id = %user.id, error = %e, "Failed to audit upstream event");
    }
}

/// A finished sign-in goes through `fire_login_events_with` like every other login: one
/// login-history row, one `Interaction.SignIn.Submit` event carrying
/// `{channel: "upstream", provider}`, and the new-device and new-IP alert emails.
async fn record_sign_in(
    state: &AppState,
    user: &User,
    provider: &str,
    headers: &HeaderMap,
    client_id: Option<&str>,
    app_source: Option<&str>,
    adaptive: Option<super::adaptive_mfa::AdaptiveReason>,
) {
    let ip = super::login::extract_ip(headers);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mut metadata = serde_json::Map::new();
    metadata.insert("channel".to_string(), "upstream".into());
    metadata.insert("provider".to_string(), provider.into());
    super::login::fire_login_events_with(
        state,
        user,
        super::login::LoginEvent {
            ip: &ip,
            ua,
            method: LoginMethod::Sso,
            client_id,
            app_source,
            metadata: Some(metadata),
            new_account: false,
            adaptive_reason: adaptive,
            unchallenged: adaptive.is_some(),
        },
    )
    .await;
    tracing::info!(user_id = %user.id, provider = %provider, "User signed in with an upstream provider");
}

// ============================================================================
// Applying a resolution
// ============================================================================

struct Outcome {
    user: User,
    is_new: bool,
}

fn normalize_email(identity: &UpstreamIdentity) -> Option<String> {
    identity
        .email
        .as_deref()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
}

fn profile<'a>(identity: &'a UpstreamIdentity, email: Option<&'a str>) -> LinkProfile<'a> {
    LinkProfile {
        email,
        name: identity.name.as_deref(),
        avatar_url: identity.picture.as_deref(),
        raw_claims: Some(&identity.raw_claims),
    }
}

async fn usable_user(state: &AppState, user_id: Uuid) -> Result<User, ApiError> {
    let user = state.storage.users().get(user_id).await?.ok_or_else(|| {
        tracing::error!(user_id = %user_id, "upstream link points to a missing user");
        ApiError::internal()
    })?;
    if user.status != UserStatus::Active {
        return Err(ApiError::from_code(
            ErrorCode::AccountUnavailable,
            "Account is unavailable",
        ));
    }
    Ok(user)
}

/// Look the identity up, decide with [`resolve`], and carry the decision out: touch the
/// link, link, or create the account. `session_user` is set only in a `mode=link` flow.
async fn resolve_and_apply(
    state: &AppState,
    provider: &UpstreamProvider,
    identity: &UpstreamIdentity,
    session_user: Option<Uuid>,
    headers: &HeaderMap,
) -> Result<Outcome, ApiError> {
    let store = state.storage.upstream_providers();
    let users = state.storage.users();
    let email = normalize_email(identity);
    let email_verified = effective_email_verified(identity.email_verified, provider.trust_email);

    let link = store.find_link(&provider.id, &identity.subject).await?;
    let email_owner = match (&link, &email) {
        (None, Some(e)) => users.get_by_email(e).await?,
        _ => None,
    };
    let allowed_domains = provider.allowed_domains.clone().unwrap_or_default();
    let resolution = resolve(&ResolveInput {
        linked_user: link.as_ref().map(|l| l.user_id),
        email: email.as_deref(),
        email_verified,
        email_user: email_owner.as_ref().map(|u| u.id),
        email_user_verified: email_owner.as_ref().is_some_and(|u| u.email_verified),
        session_user,
        auto_link: provider.auto_link,
        auto_onboarding: provider.auto_onboarding,
        allowed_domains: &allowed_domains,
    });
    let prof = profile(identity, email.as_deref());

    match resolution {
        Resolution::Refuse(refusal) => {
            tracing::info!(provider = %provider.id, reason = ?refusal, "Upstream sign-in refused");
            Err(refusal.into_error())
        }
        Resolution::SignIn(user_id) => {
            let mut user = usable_user(state, user_id).await?;
            if let Some(l) = &link {
                store.touch_link(l.id, &prof).await?;
            }
            let first_login = user.last_login.is_none();
            user.last_login = Some(Utc::now());
            users.update(&user).await?;
            if first_login {
                super::jit::apply_jit_membership(state, &user).await;
            }
            Ok(Outcome {
                user,
                is_new: false,
            })
        }
        Resolution::Link(user_id) => {
            let mut user = usable_user(state, user_id).await?;
            if link.is_some() {
                // Already this user's link (a repeat of a link flow).
                if let Some(l) = &link {
                    store.touch_link(l.id, &prof).await?;
                }
            } else {
                if session_user.is_some() && store.user_has_link(user_id, &provider.id).await? {
                    return Err(ApiError::from_code(
                        ErrorCode::ProviderAlreadyLinked,
                        "Another account from this provider is already linked. Unlink it first.",
                    ));
                }
                if !store
                    .create_link(user_id, &provider.id, &identity.subject, &prof)
                    .await?
                {
                    // A concurrent sign-in linked the pair first.
                    return Err(ApiError::from_code(
                        ErrorCode::AlreadyLinked,
                        "This identity is already linked to another account",
                    ));
                }
            }
            if session_user.is_none() {
                user.last_login = Some(Utc::now());
                users.update(&user).await?;
            }
            Ok(Outcome {
                user,
                is_new: false,
            })
        }
        Resolution::Create => {
            let Some(email) = email else {
                return Err(Refusal::EmailRequired.into_error());
            };
            create_user(state, provider, identity, &email, headers).await
        }
    }
}

async fn create_user(
    state: &AppState,
    provider: &UpstreamProvider,
    identity: &UpstreamIdentity,
    email: &str,
    headers: &HeaderMap,
) -> Result<Outcome, ApiError> {
    // Account creation is rate limited per IP, as in the other social flows.
    let creation_key = format!("account_create_ip:{}", super::login::extract_ip(headers));
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&creation_key, 3600, 5)
        .await?;
    if !allowed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many new accounts created. Please try again later.",
        )
        .with_retry_after(3600));
    }

    let mut user = User::new(email.to_string(), String::new());
    user.email_verified = true;
    user.name = identity.name.clone();
    user.avatar_url = identity.picture.clone();
    user.last_login = Some(Utc::now());
    state.storage.users().create(&user).await?;

    let store = state.storage.upstream_providers();
    let prof = profile(identity, Some(email));
    if !store
        .create_link(user.id, &provider.id, &identity.subject, &prof)
        .await?
    {
        // A concurrent first sign-in won the link; this account would be an orphan.
        if let Err(e) = state.storage.users().delete(user.id).await {
            tracing::error!(user_id = %user.id, error = %e, "Failed to remove orphan account");
        }
        return Err(ApiError::from_code(
            ErrorCode::AlreadyLinked,
            "This identity is already linked to another account",
        ));
    }
    audit_event(
        state,
        audit_key::INTERACTION_REGISTER_SUBMIT,
        &user,
        &provider.id,
    )
    .await;
    tracing::info!(user_id = %user.id, provider = %provider.id, "New user registered via upstream provider");
    super::jit::apply_jit_membership(state, &user).await;
    Ok(Outcome { user, is_new: true })
}

// ============================================================================
// GET /upstream/:provider/authorize
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    /// The calling app's OAuth client.
    pub client_id: String,
    /// Where to send the browser afterwards; must be registered for `client_id`.
    pub redirect_uri: String,
    /// The app's own `state`, echoed back on the final redirect.
    #[serde(default)]
    pub state: Option<String>,
    /// `link`: attach the provider to the signed-in user (Bearer token required).
    #[serde(default)]
    pub mode: Option<String>,
    /// The scopes the app asks for, as for `/authorize` (default: `openid profile email
    /// offline_access`, limited to the client's registered scopes).
    #[serde(default)]
    pub scope: Option<String>,
    /// PKCE challenge, as for `/authorize`; required for a public client.
    #[serde(default)]
    pub code_challenge: Option<String>,
    /// `S256`, the only method.
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    /// The OpenID Connect `nonce` the app wants in the ID token.
    #[serde(default)]
    pub nonce: Option<String>,
    /// As for `/authorize`: `consent` asks again; `none` and `select_account` are refused.
    #[serde(default)]
    pub prompt: Option<String>,
}

/// What the callback needs, parked server-side between the two redirects.
#[derive(Debug, Serialize, Deserialize)]
struct Flow {
    provider: String,
    csrf: String,
    nonce: String,
    pkce_verifier: Option<String>,
    client_id: String,
    redirect_uri: String,
    downstream_state: Option<String>,
    link_user_id: Option<Uuid>,
    /// What the app asked for, held for the authorize checks at the callback. A flow parked before
    /// these existed has none, which is the bare request.
    #[serde(default)]
    scope: String,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    app_nonce: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
}

impl Flow {
    /// The app's request, as `/authorize` would have received it.
    fn app_request(&self) -> AuthorizeRequest {
        AuthorizeRequest {
            response_type: "code".to_string(),
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scope: self.scope.clone(),
            state: self.downstream_state.clone(),
            code_challenge: self.code_challenge.clone(),
            code_challenge_method: self.code_challenge_method.clone(),
            nonce: self.app_nonce.clone(),
            prompt: self.prompt.clone(),
            ..Default::default()
        }
    }
}

/// GET /upstream/:provider/authorize
///
/// # Errors
/// `404` unknown or disabled provider, `403 method_disabled`, `400` unknown client or
/// unregistered `redirect_uri`, `401` `mode=link` without a valid Bearer token,
/// `502` provider unreachable, `503` provider secret not configured.
pub async fn upstream_authorize(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Response, ApiError> {
    let provider = load_provider(&state, &provider_id).await?;
    require_method(&state, Method::Social(&provider.id)).await?;

    if q.redirect_uri.len() > 2048 || q.state.as_deref().is_some_and(|s| s.len() > MAX_STATE_LEN) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidRequest,
            "Parameter too long",
        ));
    }
    check_client(&state, &q.client_id, Some(&q.redirect_uri)).await?;

    let link_user_id = match q.mode.as_deref() {
        None => None,
        Some("link") => Some(session_user_from_bearer(&state, &headers).await?),
        Some(_) => return Err(ApiError::from_code(ErrorCode::InvalidMode, "Unknown mode")),
    };

    // A sign-in that ends in a code for the app is held to what `/authorize` holds its own
    // requests to, here and again at the callback; a refusal goes back to the app.
    let mut app = AuthorizeRequest {
        response_type: "code".to_string(),
        client_id: q.client_id.clone(),
        redirect_uri: q.redirect_uri.clone(),
        scope: q.scope.clone().unwrap_or_default(),
        state: q.state.clone().filter(|s| !s.is_empty()),
        code_challenge: q.code_challenge.clone().filter(|s| !s.is_empty()),
        code_challenge_method: q.code_challenge_method.clone().filter(|s| !s.is_empty()),
        nonce: q.nonce.clone().filter(|s| !s.is_empty()),
        prompt: q.prompt.clone().filter(|s| !s.is_empty()),
        ..Default::default()
    };
    if link_user_id.is_none() {
        if let Some(refusal) = check_app_request(&state, &mut app).await? {
            return Ok(refusal);
        }
    }

    let oidc = connect(&provider).await?;
    let state_id = generate_token();
    let flow = Flow {
        provider: provider.id.clone(),
        csrf: generate_token(),
        nonce: generate_token(),
        pkce_verifier: None,
        client_id: q.client_id,
        redirect_uri: q.redirect_uri,
        downstream_state: q.state.filter(|s| !s.is_empty()),
        link_user_id,
        scope: app.scope,
        code_challenge: app.code_challenge,
        code_challenge_method: app.code_challenge_method,
        app_nonce: app.nonce,
        prompt: app.prompt,
    };
    let pkce = provider.use_pkce.then(PkceCodes::generate);
    let flow = Flow {
        pkce_verifier: pkce.as_ref().map(|p| p.verifier.clone()),
        ..flow
    };

    let url = oidc
        .authorize_url(
            &state_id,
            &flow.nonce,
            pkce.as_ref(),
            &callback_url(&state, &provider.id),
            None,
            None,
        )
        .map_err(|e| upstream_error(&e, &provider.id))?;

    let json = serde_json::to_string(&flow).map_err(ApiError::internal_from)?;
    state
        .storage
        .upstream_providers()
        .put_state(&format!("{STATE_PREFIX}{state_id}"), &json, STATE_TTL_SECS)
        .await?;

    let cookie = csrf_cookie(&state, &state_id, &flow.csrf, STATE_TTL_SECS);
    with_cookie(Redirect::temporary(&url).into_response(), &cookie)
}

// ============================================================================
// GET /upstream/:provider/callback
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

fn redirect_with(base: &str, params: &[(&str, &str)]) -> Response {
    let mut url = base.to_string();
    let mut sep = if base.contains('?') { '&' } else { '?' };
    for (k, v) in params {
        url.push(sep);
        url.push_str(k);
        url.push('=');
        url.push_str(&urlencoding::encode(v));
        sep = '&';
    }
    Redirect::to(&url).into_response()
}

/// GET /upstream/:provider/callback
///
/// # Errors
/// `400` missing, replayed, expired or foreign state, CSRF cookie mismatch, provider error
/// or ID token validation failure; `403` `account_not_linked` / `domain_not_allowed` /
/// `email_not_verified`; `502` token exchange or provider failure.
pub async fn upstream_callback(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    let state_id = q
        .state
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| ApiError::from_code(ErrorCode::MissingState, "Missing state"))?;

    // The state is spent here, whatever happens next.
    let raw = state
        .storage
        .upstream_providers()
        .take_state(&format!("{STATE_PREFIX}{state_id}"))
        .await?
        .ok_or_else(invalid_state)?;
    let flow: Flow = serde_json::from_str(&raw).map_err(|_| invalid_state())?;
    if flow.provider != provider_id {
        return Err(ApiError::from_code(
            ErrorCode::StateProviderMismatch,
            "State/provider mismatch",
        ));
    }
    let cookie_name = format!("{CSRF_COOKIE_PREFIX}{state_id}");
    let csrf_ok = cookie_value(&headers, &cookie_name)
        .is_some_and(|c| bool::from(c.as_bytes().ct_eq(flow.csrf.as_bytes())));
    if !csrf_ok {
        return Err(ApiError::from_code(
            ErrorCode::CsrfMismatch,
            "This sign-in was not started in this browser",
        ));
    }
    let clear = csrf_cookie(&state, &state_id, "", 0);

    if let Some(err) = q.error {
        tracing::warn!(provider = %provider_id, error = %err, "Upstream provider returned an error");
        return Err(ApiError::from_code(
            ErrorCode::ProviderError,
            "Sign-in was not completed",
        ));
    }
    let code = q
        .code
        .filter(|c| !c.is_empty() && c.len() <= 4096)
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::MissingAuthorizationCode,
                "Missing authorization code",
            )
        })?;

    let provider = load_provider(&state, &provider_id).await?;
    let oidc = connect(&provider).await?;
    let (claims, user_info) = oidc
        .exchange_code(
            &code,
            flow.pkce_verifier.as_deref(),
            &callback_url(&state, &provider.id),
            &flow.nonce,
        )
        .await
        .map_err(|e| upstream_error(&e, &provider.id))?;
    let identity = UpstreamIdentity::from_claims(&claims, user_info.as_ref());

    // The redirect target was registered when the flow started; check it still is.
    check_client(&state, &flow.client_id, Some(&flow.redirect_uri)).await?;
    let app_state = flow.downstream_state.as_deref();

    if let Some(link_user) = flow.link_user_id {
        let result =
            resolve_and_apply(&state, &provider, &identity, Some(link_user), &headers).await;
        let mut params: Vec<(&str, &str)> = Vec::new();
        match &result {
            Ok(_) => params.push(("linked", provider.id.as_str())),
            Err(e) => params.push(("error", e.code())),
        }
        if let Some(s) = app_state {
            params.push(("state", s));
        }
        return with_cookie(redirect_with(&flow.redirect_uri, &params), &clear);
    }

    let outcome = resolve_and_apply(&state, &provider, &identity, None, &headers).await?;
    record_sign_in(
        &state,
        &outcome.user,
        &provider.id,
        &headers,
        Some(&flow.client_id),
        None,
        None,
    )
    .await;
    let response =
        complete_social_web_login(&state, &outcome.user, &flow.app_request(), &headers).await?;
    with_cookie(response, &clear)
}

fn invalid_state() -> ApiError {
    ApiError::from_code(ErrorCode::InvalidOrExpiredState, "Invalid or expired state")
}

// ============================================================================
// POST /upstream/:provider/token
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct UpstreamTokenRequest {
    /// The ID token the platform SDK returned.
    pub id_token: String,
    /// The nonce the app gave the SDK; the ID token must carry it.
    pub nonce: String,
    /// The app's OAuth client (session tracking and token audience).
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub app_source: Option<String>,
}

/// POST /upstream/:provider/token
///
/// # Errors
/// `400` malformed body, or an ID token that fails verification; `403` as the callback;
/// `404`/`502`/`503` as `authorize`.
pub async fn upstream_token(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpstreamTokenRequest>,
) -> Result<Json<SignInOutcome<SocialTokenResponse>>, SignInError> {
    crate::sign_in_counters::note_client(req.client_id.as_deref());
    let provider = load_provider(&state, &provider_id).await?;
    require_method(&state, Method::Social(&provider.id)).await?;

    if req.id_token.is_empty() || req.id_token.len() > MAX_ID_TOKEN_LEN {
        return Err(ApiError::from_code(ErrorCode::InvalidRequest, "Invalid id_token").into());
    }
    if req.nonce.is_empty() || req.nonce.len() > 512 {
        return Err(ApiError::from_code(ErrorCode::InvalidRequest, "nonce is required").into());
    }
    if let Some(client_id) = req.client_id.as_deref() {
        check_client(&state, client_id, None).await?;
    }

    let oidc = connect(&provider).await?;
    let claims = oidc
        .verify_id_token(&req.id_token, &req.nonce)
        .await
        .map_err(|e| upstream_error(&e, &provider.id))?;
    let identity = UpstreamIdentity::from_claims(&claims, None);

    let outcome = resolve_and_apply(&state, &provider, &identity, None, &headers).await?;
    require_org_sign_in(&state, &outcome.user, SignInMethod::Social).await?;
    let step = passwordless_second_factor(
        &state,
        &outcome.user,
        &SignInContext::from_headers(&headers, lullaby_common::amr::method::FEDERATED),
    )
    .await?;
    if let Some(challenge) = step.challenge {
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }
    let issued = issue_social_session(
        &state,
        &headers,
        &outcome.user,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
        outcome.is_new,
    )
    .await?;
    record_sign_in(
        &state,
        &outcome.user,
        &provider.id,
        &headers,
        req.client_id.as_deref(),
        Some(issued.app_source.as_str()),
        step.adaptive,
    )
    .await;
    Ok(Json(SignInOutcome::Tokens(issued.response)))
}

// ============================================================================
// Admin: /admin/upstream-providers
// ============================================================================

/// A provider as the admin API shows it. The secret is never here, only whether the named
/// variable is set in this process.
#[derive(Debug, Serialize)]
pub struct ProviderView {
    pub id: String,
    pub display_name: String,
    pub kind: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret_ref: Option<String>,
    pub client_secret_configured: bool,
    pub scopes: Vec<String>,
    pub use_pkce: bool,
    pub auto_link: bool,
    pub auto_onboarding: bool,
    pub trust_email: bool,
    pub allowed_domains: Option<Vec<String>>,
    pub enabled: bool,
    /// Register this URL with the provider as the redirect URI.
    pub redirect_uri: String,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

impl ProviderView {
    fn new(state: &AppState, p: UpstreamProvider) -> Self {
        Self {
            redirect_uri: callback_url(state, &p.id),
            client_secret_configured: p.client_secret().is_some(),
            id: p.id,
            display_name: p.display_name,
            kind: p.kind,
            issuer: p.issuer,
            client_id: p.client_id,
            client_secret_ref: p.client_secret_ref,
            scopes: p.scopes,
            use_pkce: p.use_pkce,
            auto_link: p.auto_link,
            auto_onboarding: p.auto_onboarding,
            trust_email: p.trust_email,
            allowed_domains: p.allowed_domains,
            enabled: p.enabled,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

fn yes() -> bool {
    true
}

/// Body of `PUT /admin/upstream-providers/:id`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PutProvider {
    display_name: String,
    issuer: String,
    client_id: String,
    /// Name of the environment variable holding the client secret (`UPSTREAM_SECRET_...`).
    #[serde(default)]
    client_secret_ref: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default = "yes")]
    use_pkce: bool,
    #[serde(default)]
    auto_link: bool,
    #[serde(default = "yes")]
    auto_onboarding: bool,
    #[serde(default)]
    trust_email: bool,
    #[serde(default)]
    allowed_domains: Option<Vec<String>>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn invalid(msg: &'static str) -> ApiError {
    ApiError::from_code(ErrorCode::InvalidProvider, msg)
}

fn valid_scope(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
}

fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && !d.starts_with('.')
        && !d.ends_with('.')
        && !d.contains("..")
        && d.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

/// Check and normalise a PUT body into the row to store. No I/O.
fn validate_put(id: &str, body: serde_json::Value) -> Result<UpstreamProvider, ApiError> {
    if !is_valid_provider_id(id) || RESERVED_IDS.contains(&id) {
        return Err(invalid(
            "id must be lowercase letters, digits and '-' (max 40) and not google or apple",
        ));
    }
    let b: PutProvider = serde_json::from_value(body)
        .map_err(|_| invalid("Body is not a valid upstream provider"))?;

    let display_name = b.display_name.trim().to_string();
    if display_name.is_empty() || display_name.len() > 80 {
        return Err(invalid("display_name must be 1 to 80 characters"));
    }
    let client_id = b.client_id.trim().to_string();
    if client_id.is_empty() || client_id.len() > 256 {
        return Err(invalid("client_id must be 1 to 256 characters"));
    }
    let issuer = b.issuer.trim().trim_end_matches('/').to_string();
    if !lullaby_core::is_https_issuer(&issuer) || issuer.len() > 512 {
        return Err(invalid(
            "issuer must be an https URL without query or fragment",
        ));
    }
    if let Some(r) = b.client_secret_ref.as_deref() {
        if !is_valid_secret_ref(r) {
            return Err(invalid(
                "client_secret_ref must name an environment variable like UPSTREAM_SECRET_MICROSOFT",
            ));
        }
    }
    if b.trust_email && lullaby_core::is_microsoft_multi_tenant(&issuer) {
        return Err(invalid(
            "trust_email is not allowed for a multi-tenant issuer: any tenant could assert any email",
        ));
    }

    let mut scopes = b
        .scopes
        .unwrap_or_else(|| vec!["openid".into(), "profile".into(), "email".into()]);
    if scopes.len() > 20 || scopes.iter().any(|s| !valid_scope(s)) {
        return Err(invalid("scopes must be at most 20 plain scope names"));
    }
    if !scopes.iter().any(|s| s == "openid") {
        scopes.insert(0, "openid".to_string());
    }
    scopes.dedup();

    let allowed_domains = match b.allowed_domains {
        None => None,
        Some(list) if list.is_empty() => None,
        Some(list) => {
            let domains: Vec<String> = list.iter().map(|d| d.trim().to_lowercase()).collect();
            if domains.len() > 50 || domains.iter().any(|d| !valid_domain(d)) {
                return Err(invalid("allowed_domains must be at most 50 domain names"));
            }
            Some(domains)
        }
    };

    let now = Utc::now();
    Ok(UpstreamProvider {
        id: id.to_string(),
        display_name,
        kind: "oidc".to_string(),
        issuer,
        client_id,
        client_secret_ref: b.client_secret_ref,
        scopes,
        use_pkce: b.use_pkce,
        auto_link: b.auto_link,
        auto_onboarding: b.auto_onboarding,
        trust_email: b.trust_email,
        allowed_domains,
        enabled: b.enabled,
        created_at: now,
        updated_at: now,
    })
}

async fn admin_audit(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    admin_id: Uuid,
    provider_id: &str,
    details: &str,
) {
    let event =
        super::console_audit::admin_event(admin_id, headers, AuditAction::SignInExperienceUpdated)
            .target(lullaby_common::audit::AuditTarget::new(
                "upstream_provider",
                provider_id,
            ))
            .details(details);
    super::console_audit::record(state, event).await;
}

/// GET /admin/upstream-providers
///
/// # Errors
/// `500` when the table cannot be read.
pub async fn list_upstream_providers(
    State(state): State<AppState>,
) -> Result<Json<Vec<ProviderView>>, ApiError> {
    let rows = state.storage.upstream_providers().list().await?;
    Ok(Json(
        rows.into_iter()
            .map(|p| ProviderView::new(&state, p))
            .collect(),
    ))
}

/// PUT /admin/upstream-providers/:id (create or replace)
///
/// Validates the body, then performs discovery once against the issuer; a provider that
/// cannot be discovered is a `400 discovery_failed` and nothing is stored.
///
/// # Errors
/// `400` invalid body, non-https issuer, `trust_email` on a multi-tenant issuer, or failed
/// discovery.
pub async fn put_upstream_provider(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<ProviderView>, ApiError> {
    let provider = validate_put(&id, body)?;
    UpstreamOidc::discover_fresh(oidc_config(&provider))
        .await
        .map_err(|e| {
            tracing::warn!(provider = %id, error = %e, "Discovery failed while saving provider");
            ApiError::from_code(
                ErrorCode::DiscoveryFailed,
                "Could not read the provider's OpenID configuration",
            )
        })?;
    store_provider(&state, &headers, admin_id, &provider)
        .await
        .map(Json)
}

async fn store_provider(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    admin_id: Uuid,
    provider: &UpstreamProvider,
) -> Result<ProviderView, ApiError> {
    let saved = state.storage.upstream_providers().upsert(provider).await?;
    admin_audit(
        state,
        headers,
        admin_id,
        &saved.id,
        &format!("upstream_provider.put id={}", saved.id),
    )
    .await;
    tracing::info!(admin_id = %admin_id, provider = %saved.id, "Upstream provider saved");
    Ok(ProviderView::new(state, saved))
}

/// DELETE /admin/upstream-providers/:id
///
/// # Errors
/// `404` when there is no such provider.
pub async fn delete_upstream_provider(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> Result<axum::http::StatusCode, ApiError> {
    if !state.storage.upstream_providers().delete(&id).await? {
        return Err(ApiError::from_code(
            ErrorCode::UnknownProvider,
            "Unknown provider",
        ));
    }
    admin_audit(
        &state,
        &headers,
        admin_id,
        &id,
        &format!("upstream_provider.delete id={id}"),
    )
    .await;
    tracing::info!(admin_id = %admin_id, provider = %id, "Upstream provider deleted");
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    //! Pure rules and request validation run everywhere. The flow test is DB-backed: it
    //! returns at once when `LULLABY_TEST_DATABASE_URL` is unset. It talks to a stub OpenID
    //! provider on 127.0.0.1 (discovery document, JWKS, token endpoint) and signs ID tokens
    //! with the test state's RSA key, whose JWK the stub serves.

    use axum::http::HeaderValue;
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use lullaby_common::{LoginAttempt, OAuthClient, SignInExperience, User, UserRole};
    use lullaby_core::keys::sign_claims;
    use serde_json::{json, Value};

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token, ROW_LOCK};
    use crate::test_support::TestResponse;
    use crate::test_support::{
        app_for, request_json, send, spawn_stub, test_database_url, test_state, Stub,
    };

    // ------------------------------------------------------------------
    // Account resolution
    // ------------------------------------------------------------------

    fn input<'a>() -> ResolveInput<'a> {
        ResolveInput {
            linked_user: None,
            email: Some("asha@acme.example"),
            email_verified: true,
            email_user: None,
            email_user_verified: true,
            session_user: None,
            auto_link: false,
            auto_onboarding: true,
            allowed_domains: &[],
        }
    }

    #[test]
    fn found_by_subject_signs_in_without_looking_at_the_email() {
        let u = Uuid::new_v4();
        let other = Uuid::new_v4();
        let r = resolve(&ResolveInput {
            linked_user: Some(u),
            email_user: Some(other),
            email_verified: false,
            auto_onboarding: false,
            ..input()
        });
        assert_eq!(r, Resolution::SignIn(u));
    }

    #[test]
    fn verified_email_links_only_with_auto_link() {
        let owner = Uuid::new_v4();
        let linking = resolve(&ResolveInput {
            email_user: Some(owner),
            auto_link: true,
            ..input()
        });
        assert_eq!(linking, Resolution::Link(owner));
        let not_allowed = resolve(&ResolveInput {
            email_user: Some(owner),
            auto_link: false,
            ..input()
        });
        assert_eq!(not_allowed, Resolution::Refuse(Refusal::AccountNotLinked));
        // A local account whose own email was never verified may belong to whoever signed up
        // with the address: not linked to, whatever the provider says.
        let squatted = resolve(&ResolveInput {
            email_user: Some(owner),
            email_user_verified: false,
            auto_link: true,
            ..input()
        });
        assert_eq!(squatted, Resolution::Refuse(Refusal::AccountNotLinked));
    }

    #[test]
    fn unverified_email_never_links_or_creates() {
        let owner = Uuid::new_v4();
        // Even with auto_link, an unverified email does not take over the account.
        let r = resolve(&ResolveInput {
            email_user: Some(owner),
            email_verified: false,
            auto_link: true,
            ..input()
        });
        assert_eq!(r, Resolution::Refuse(Refusal::AccountNotLinked));
        // No account owns it: onboarding still needs a verified email.
        let r = resolve(&ResolveInput {
            email_verified: false,
            ..input()
        });
        assert_eq!(r, Resolution::Refuse(Refusal::EmailNotVerified));
        let r = resolve(&ResolveInput {
            email: None,
            email_verified: false,
            ..input()
        });
        assert_eq!(r, Resolution::Refuse(Refusal::EmailRequired));
    }

    #[test]
    fn domain_allowlist_applies_to_every_path() {
        let allowed = vec!["acme.example".to_string()];
        let ok = resolve(&ResolveInput {
            allowed_domains: &allowed,
            ..input()
        });
        assert_eq!(ok, Resolution::Create);
        for (email, linked, session) in [
            (Some("x@gmail.example"), None, None),
            (Some("x@gmail.example"), Some(Uuid::new_v4()), None),
            (Some("x@gmail.example"), None, Some(Uuid::new_v4())),
            (None, Some(Uuid::new_v4()), None),
            // A look-alike suffix is not the domain.
            (Some("x@evilacme.example"), None, None),
            (Some("x@acme.example.evil"), None, None),
        ] {
            let r = resolve(&ResolveInput {
                email,
                linked_user: linked,
                session_user: session,
                allowed_domains: &allowed,
                ..input()
            });
            assert_eq!(
                r,
                Resolution::Refuse(Refusal::DomainNotAllowed),
                "{email:?}"
            );
        }
        // Case does not matter.
        let r = resolve(&ResolveInput {
            email: Some("X@Acme.Example"),
            allowed_domains: &allowed,
            ..input()
        });
        assert_eq!(r, Resolution::Create);
    }

    #[test]
    fn onboarding_off_refuses_a_new_identity() {
        let r = resolve(&ResolveInput {
            auto_onboarding: false,
            ..input()
        });
        assert_eq!(r, Resolution::Refuse(Refusal::AccountNotLinked));
        let err = Refusal::AccountNotLinked.into_error();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert_eq!(err.code(), "account_not_linked");
    }

    #[test]
    fn a_session_link_goes_to_the_session_user() {
        let me = Uuid::new_v4();
        let r = resolve(&ResolveInput {
            session_user: Some(me),
            email_verified: false,
            email_user: Some(Uuid::new_v4()),
            ..input()
        });
        assert_eq!(r, Resolution::Link(me));
        let taken = resolve(&ResolveInput {
            session_user: Some(me),
            linked_user: Some(Uuid::new_v4()),
            ..input()
        });
        assert_eq!(taken, Resolution::Refuse(Refusal::AlreadyLinked));
    }

    #[test]
    fn email_verified_claim_beats_trust_email() {
        assert!(effective_email_verified(Some(true), false));
        assert!(!effective_email_verified(Some(false), true));
        assert!(effective_email_verified(None, true));
        assert!(!effective_email_verified(None, false));
    }

    // ------------------------------------------------------------------
    // Request parsing
    // ------------------------------------------------------------------

    fn put_body() -> Value {
        json!({
            "display_name": "Microsoft",
            "issuer": "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0/",
            "client_id": "abc",
            "client_secret_ref": "UPSTREAM_SECRET_MICROSOFT",
            "allowed_domains": [" Acme.Example "],
        })
    }

    #[test]
    fn put_body_is_validated_and_normalised() {
        let p = validate_put("microsoft", put_body()).unwrap();
        assert_eq!(
            p.issuer,
            "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0"
        );
        assert_eq!(p.scopes, ["openid", "profile", "email"]);
        assert_eq!(p.allowed_domains, Some(vec!["acme.example".to_string()]));
        assert!(p.use_pkce && p.auto_onboarding && p.enabled);
        assert!(!p.auto_link && !p.trust_email);

        let bad = |f: fn(&mut Value)| {
            let mut b = put_body();
            f(&mut b);
            validate_put("microsoft", b).unwrap_err()
        };
        assert_eq!(
            bad(|b| b["issuer"] = json!("http://login.example.com")).status(),
            StatusCode::BAD_REQUEST
        );
        bad(|b| b["issuer"] = json!("https://login.example.com/?x=1"));
        bad(|b| b["issuer"] = json!("not a url"));
        bad(|b| b["client_secret_ref"] = json!("DATABASE_URL"));
        bad(|b| b["scopes"] = json!(["openid", "bad scope"]));
        bad(|b| b["allowed_domains"] = json!(["not a domain"]));
        bad(|b| b["surprise"] = json!(true));
        bad(|b| b["display_name"] = json!(" "));
        // trust_email is for single-tenant issuers only.
        bad(|b| {
            b["issuer"] = json!("https://login.microsoftonline.com/common/v2.0");
            b["trust_email"] = json!(true);
        });
        let mut single = put_body();
        single["trust_email"] = json!(true);
        assert!(validate_put("microsoft", single).unwrap().trust_email);

        for id in ["google", "apple", "Microsoft", "", "a_b", "1x"] {
            assert!(validate_put(id, put_body()).is_err(), "{id:?}");
        }
        assert!(validate_put("google-oidc", put_body()).is_ok());

        // An empty allowlist means no restriction; openid is always requested.
        let mut b = put_body();
        b["allowed_domains"] = json!([]);
        b["scopes"] = json!(["email"]);
        let p = validate_put("microsoft", b).unwrap();
        assert_eq!(p.allowed_domains, None);
        assert_eq!(p.scopes, ["openid", "email"]);
    }

    #[test]
    fn cookie_and_redirect_helpers() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            "a=1; upstream_csrf_xyz=tok; b=2".parse().unwrap(),
        );
        h.append(header::COOKIE, "upstream_csrf_other=nope".parse().unwrap());
        assert_eq!(
            cookie_value(&h, "upstream_csrf_xyz").as_deref(),
            Some("tok")
        );
        assert_eq!(
            cookie_value(&h, "upstream_csrf_other").as_deref(),
            Some("nope")
        );
        assert_eq!(cookie_value(&h, "upstream_csrf_missing"), None);

        let r = redirect_with(
            "https://app.example/cb?x=1",
            &[("code", "a b"), ("state", "s&1")],
        );
        let loc = r.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        assert_eq!(loc, "https://app.example/cb?x=1&code=a%20b&state=s%261");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn routes_are_public_and_admin_routes_are_not() {
        // Without a database the handlers fail after routing, which is all this checks.
        let app = app_for(test_state().await).await;
        for uri in [
            "/upstream/microsoft/authorize?client_id=x&redirect_uri=https://x.example/cb",
            "/upstream/microsoft/callback",
        ] {
            let res = send(
                &app,
                Request::builder().uri(uri).body(Body::empty()).unwrap(),
            )
            .await;
            assert_ne!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
            // With a database the handler itself answers 404 for a provider that is not set up.
            assert!(
                res.status != StatusCode::NOT_FOUND || res.json()["error"] == "unknown_provider",
                "{uri}"
            );
            assert_ne!(res.status, StatusCode::METHOD_NOT_ALLOWED, "{uri}");
        }
        let res = request_json(&app, Method::POST, "/upstream/microsoft/token", &json!({})).await;
        assert_ne!(res.status, StatusCode::UNAUTHORIZED);

        for (method, uri) in [
            (Method::GET, "/admin/upstream-providers"),
            (Method::PUT, "/admin/upstream-providers/microsoft"),
            (Method::DELETE, "/admin/upstream-providers/microsoft"),
        ] {
            let res = request_json(&app, method.clone(), uri, &json!({})).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }

    // ------------------------------------------------------------------
    // The flow, end to end
    // ------------------------------------------------------------------

    const APP_REDIRECT: &str = "https://app.example.invalid/cb";
    /// The PKCE challenge the test apps send (a public client must).
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    struct Started {
        state_id: String,
        nonce: String,
        cookie: String,
        location: String,
    }

    async fn call(
        app: &Router,
        uri: &str,
        cookie: Option<&str>,
        ip: &str,
        bearer: Option<&str>,
    ) -> TestResponse {
        let mut b = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header("cf-connecting-ip", ip);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        if let Some(t) = bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        send(app, b.body(Body::empty()).unwrap()).await
    }

    fn query_of(location: &str) -> HashMap<String, String> {
        reqwest::Url::parse(location)
            .unwrap()
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    /// Run `authorize` and pick the state, nonce and CSRF cookie out of the answer.
    async fn start(
        app: &Router,
        client: &str,
        ip: &str,
        extra: &str,
        bearer: Option<&str>,
    ) -> Started {
        let uri = format!(
            "/upstream/microsoft/authorize?client_id={client}&redirect_uri={}&state=app-state-1&code_challenge={CHALLENGE}&code_challenge_method=S256{extra}",
            urlencoding::encode(APP_REDIRECT)
        );
        let res = call(app, &uri, None, ip, bearer).await;
        assert_eq!(res.status, StatusCode::TEMPORARY_REDIRECT, "{}", res.text());
        let location = res
            .headers
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let q = query_of(&location);
        let state_id = q["state"].clone();
        let set_cookie = res
            .headers
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Lax"));
        assert!(set_cookie.contains("Max-Age=600"));
        let cookie = set_cookie.split(';').next().unwrap().to_string();
        assert!(cookie.starts_with(&format!("upstream_csrf_{state_id}=")));
        Started {
            nonce: q["nonce"].clone(),
            state_id,
            cookie,
            location,
        }
    }

    fn callback_uri(state_id: &str, code: &str) -> String {
        format!("/upstream/microsoft/callback?code={code}&state={state_id}")
    }

    fn provider_row(stub: &Stub, client_id: &str) -> UpstreamProvider {
        let now = Utc::now();
        UpstreamProvider {
            id: "microsoft".to_string(),
            display_name: "Microsoft".to_string(),
            kind: "oidc".to_string(),
            issuer: stub.base.clone(),
            client_id: client_id.to_string(),
            client_secret_ref: None,
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            use_pkce: true,
            auto_link: false,
            auto_onboarding: true,
            trust_email: false,
            allowed_domains: None,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn browser_and_native_flows_against_a_stub_provider() {
        // DB-backed: skipped without LULLABY_TEST_DATABASE_URL.
        if test_database_url().is_none() {
            return;
        }
        // The sign-in experience is one global row; this test adds `microsoft` to it.
        let _guard = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        // The row is put back to the seed (what every test expects), not to what was read:
        // another test process sharing the database may have it half changed right now.
        let original = SignInExperience::default();

        let tag = Uuid::new_v4().simple().to_string();
        let client_id = format!("ups-client-{tag}");
        let client = OAuthClient::new(
            client_id.clone(),
            "Upstream test".into(),
            vec![APP_REDIRECT.to_string()],
            vec!["openid".into()],
        )
        .as_first_party();
        state.storage.clients().upsert(&client).await.unwrap();

        let stub = spawn_stub(crate::test_support::stub_idp_key()).await;
        let mut user_ids: Vec<Uuid> = Vec::new();

        let scenario = {
            let (state, app, stub, client_id, tag) = (
                state.clone(),
                app.clone(),
                stub.clone(),
                client_id.clone(),
                tag.clone(),
            );
            let original = original.clone();
            tokio::spawn(
                async move { flow_scenario(state, app, stub, client_id, tag, original).await },
            )
        };
        let outcome = scenario.await;

        // Put everything back, pass or fail.
        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state
            .storage
            .upstream_providers()
            .delete("microsoft")
            .await
            .unwrap();
        state.storage.clients().delete(&client_id).await.unwrap();
        match outcome {
            Ok(ids) => user_ids.extend(ids),
            Err(e) => {
                cleanup_users(&state, &tag).await;
                std::panic::resume_unwind(e.into_panic());
            }
        }
        for id in user_ids {
            state.storage.users().delete(id).await.unwrap();
        }
    }

    /// A browser sign-in through an upstream provider ends in a code for the app only through
    /// the checks `/authorize` applies: the scope allowlist, PKCE, consent, and the app's nonce
    /// reaching the code.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_third_party_app_gets_the_authorize_checks_on_an_upstream_sign_in() {
        // DB-backed: skipped without LULLABY_TEST_DATABASE_URL.
        if test_database_url().is_none() {
            return;
        }
        let _guard = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let original = SignInExperience::default();
        let tag = Uuid::new_v4().simple().to_string();
        let client_id = format!("ups-tp-{tag}");
        state
            .storage
            .clients()
            .upsert(&OAuthClient::new(
                client_id.clone(),
                "Third-party upstream test".into(),
                vec![APP_REDIRECT.to_string()],
                vec!["openid".into(), "profile".into()],
            ))
            .await
            .unwrap();
        let stub = spawn_stub(crate::test_support::stub_idp_key()).await;
        let mut with_ms = original.clone();
        with_ms.social.push("microsoft".to_string());
        state
            .storage
            .sign_in_experience()
            .update(&with_ms, None)
            .await
            .unwrap();
        state
            .storage
            .upstream_providers()
            .upsert(&provider_row(&stub, &client_id))
            .await
            .unwrap();

        let scenario = {
            let (state, app, stub, client_id, tag) = (
                state.clone(),
                app.clone(),
                stub.clone(),
                client_id.clone(),
                tag.clone(),
            );
            tokio::spawn(
                async move { third_party_scenario(state, app, stub, client_id, tag).await },
            )
        };
        let outcome = scenario.await;

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state
            .storage
            .upstream_providers()
            .delete("microsoft")
            .await
            .unwrap();
        state.storage.clients().delete(&client_id).await.unwrap();
        cleanup_users(&state, &tag).await;
        if let Err(e) = outcome {
            std::panic::resume_unwind(e.into_panic());
        }
    }

    async fn third_party_scenario(
        state: AppState,
        app: Router,
        stub: Stub,
        client_id: String,
        tag: String,
    ) {
        let ip = format!(
            "10.{}.{}.{}",
            rand::random::<u8>(),
            rand::random::<u8>(),
            rand::random::<u8>()
        );
        let location_of = |res: &TestResponse| {
            res.headers
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let base = format!(
            "/upstream/microsoft/authorize?client_id={client_id}&redirect_uri={}&state=app-state-1",
            urlencoding::encode(APP_REDIRECT)
        );

        // A public client without PKCE is refused at the start, as `/authorize` refuses it: the
        // browser goes back to the app with the error and never reaches the provider.
        let res = call(&app, &base, None, &ip, None).await;
        let loc = location_of(&res);
        assert!(
            loc.starts_with(&format!("{APP_REDIRECT}?error=invalid_request")),
            "{loc}"
        );
        assert!(loc.contains("state=app-state-1"), "{loc}");
        assert!(!loc.contains("code="), "{loc}");

        // A scope outside the client's allowlist is refused the same way.
        let uri = format!(
            "{base}&code_challenge={CHALLENGE}&code_challenge_method=S256&scope=openid%20admin"
        );
        let loc = location_of(&call(&app, &uri, None, &ip, None).await);
        assert!(
            loc.starts_with(&format!("{APP_REDIRECT}?error=invalid_scope")),
            "{loc}"
        );
        // Only S256 is accepted.
        let uri = format!("{base}&code_challenge={CHALLENGE}&code_challenge_method=plain");
        let loc = location_of(&call(&app, &uri, None, &ip, None).await);
        assert!(
            loc.starts_with(&format!("{APP_REDIRECT}?error=invalid_request")),
            "{loc}"
        );

        // PKCE, a scope the client has and a nonce: on to the provider.
        let sign_in = |nonce: &'static str| {
            let (app, stub, ip, client_id, tag) = (
                app.clone(),
                stub.clone(),
                ip.clone(),
                client_id.clone(),
                tag.clone(),
            );
            async move {
                let s = start(
                    &app,
                    &client_id,
                    &ip,
                    &format!("&scope=openid&nonce={nonce}"),
                    None,
                )
                .await;
                *stub.claims.lock().unwrap() = json!({
                    "sub": format!("sub-tp-{tag}"),
                    "email": format!("ups-{tag}-new@example.invalid"),
                    "email_verified": true, "name": "Dr Third", "nonce": s.nonce,
                });
                call(
                    &app,
                    &callback_uri(&s.state_id, "good-code"),
                    Some(&s.cookie),
                    &ip,
                    None,
                )
                .await
            }
        };

        // The person has not consented: no code. The browser is handed to the hosted page with
        // the sign-in (the SSO handoff), where the consent step runs with the request.
        let res = sign_in("app-nonce-1").await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        let loc = location_of(&res);
        assert!(loc.starts_with("/sign-in/sso?"), "{loc}");
        assert!(loc.contains("#h="), "{loc}");
        assert!(res.headers.contains_key(axum::http::header::SET_COOKIE));
        let q = query_of(&format!("http://localhost{loc}"));
        assert_eq!(q["client_id"], client_id);
        assert_eq!(q["scope"], "openid");
        assert_eq!(q["code_challenge"], CHALLENGE);
        assert_eq!(q["nonce"], "app-nonce-1");
        assert_eq!(q["state"], "app-state-1");
        assert!(!loc.contains("code="), "{loc}");

        // After the person consents, the same sign-in ends in a code that carries the app's PKCE
        // challenge, nonce and state.
        let user = state
            .storage
            .users()
            .get_by_email(&format!("ups-{tag}-new@example.invalid"))
            .await
            .unwrap()
            .expect("the sign-in created the account");
        state
            .storage
            .consent()
            .grant(&lullaby_common::UserConsent {
                user_id: user.id,
                client_id: client_id.clone(),
                scopes: vec!["openid".to_string()],
                granted_at: Utc::now(),
            })
            .await
            .unwrap();
        let res = sign_in("app-nonce-2").await;
        let loc = location_of(&res);
        assert!(loc.starts_with(&format!("{APP_REDIRECT}?code=")), "{loc}");
        let q = query_of(&loc);
        assert_eq!(q["state"], "app-state-1");
        let code = state
            .storage
            .codes()
            .get(&q["code"])
            .await
            .unwrap()
            .expect("code");
        assert_eq!(code.scopes, vec!["openid".to_string()]);
        assert_eq!(code.code_challenge.as_deref(), Some(CHALLENGE));
        assert_eq!(code.code_challenge_method.as_deref(), Some("S256"));
        assert_eq!(code.nonce.as_deref(), Some("app-nonce-2"));

        // `prompt=consent` asks again, even though the scopes were granted.
        let s = start(&app, &client_id, &ip, "&scope=openid&prompt=consent", None).await;
        *stub.claims.lock().unwrap() = json!({
            "sub": format!("sub-tp-{tag}"),
            "email": format!("ups-{tag}-new@example.invalid"),
            "email_verified": true, "name": "Dr Third", "nonce": s.nonce,
        });
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert!(
            location_of(&res).starts_with("/sign-in/sso?"),
            "{}",
            location_of(&res)
        );
    }

    async fn cleanup_users(state: &AppState, tag: &str) {
        for suffix in [
            "new", "linked", "auto", "other", "session", "native", "squat",
        ] {
            let email = format!("ups-{tag}-{suffix}@example.invalid");
            if let Ok(Some(u)) = state.storage.users().get_by_email(&email).await {
                let _ = state.storage.users().delete(u.id).await;
            }
        }
    }

    /// The user's login-history rows and `Interaction.SignIn.Submit` events: a sign-in must
    /// leave exactly one of each, written by `fire_login_events_with`.
    async fn sign_in_records(
        state: &AppState,
        user_id: Uuid,
    ) -> (
        Vec<LoginAttempt>,
        Vec<lullaby_common::audit::StoredAuditEvent>,
    ) {
        let history = state
            .storage
            .audit()
            .get_user_login_history(user_id, 50)
            .await
            .unwrap();
        let events = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some(audit_key::INTERACTION_SIGN_IN_SUBMIT.to_string()),
                actor_id: Some(user_id.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        (history, events)
    }

    fn assert_sign_ins(
        records: &(
            Vec<LoginAttempt>,
            Vec<lullaby_common::audit::StoredAuditEvent>,
        ),
        n: usize,
    ) {
        let (history, events) = records;
        assert_eq!(history.len(), n, "login-history rows: {history:?}");
        assert!(history
            .iter()
            .all(|h| h.success && h.login_method == Some(LoginMethod::Sso)));
        assert_eq!(events.len(), n, "sign-in events: {events:?}");
        for e in events {
            assert_eq!(
                e.metadata,
                Some(json!({"channel": "upstream", "provider": "microsoft"}))
            );
        }
    }

    /// Returns the ids of every user it created, for cleanup.
    async fn flow_scenario(
        state: AppState,
        app: Router,
        stub: Stub,
        client_id: String,
        tag: String,
        original: SignInExperience,
    ) -> Vec<Uuid> {
        let store = state.storage.upstream_providers();
        let ip = format!(
            "10.{}.{}.{}",
            rand::random::<u8>(),
            rand::random::<u8>(),
            rand::random::<u8>()
        );
        let email_for = |suffix: &str| format!("ups-{tag}-{suffix}@example.invalid");
        let mut created: Vec<Uuid> = Vec::new();
        let auth_uri = format!(
            "/upstream/microsoft/authorize?client_id={client_id}&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256",
            urlencoding::encode(APP_REDIRECT)
        );

        // --- authorize: gate and validation -------------------------------------------------
        store
            .upsert(&provider_row(&stub, &client_id))
            .await
            .unwrap();
        assert!(!original.social.iter().any(|p| p == "microsoft"));
        let res = call(&app, &auth_uri, None, &ip, None).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::FORBIDDEN, json!("method_disabled")),
            "microsoft is not in the sign-in experience yet"
        );
        let mut with_ms = original.clone();
        with_ms.social.push("microsoft".to_string());
        with_ms.validate().unwrap();
        state
            .storage
            .sign_in_experience()
            .update(&with_ms, None)
            .await
            .unwrap();

        let res = call(
            &app,
            "/upstream/nope/authorize?client_id=x&redirect_uri=y",
            None,
            &ip,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        let res = call(
            &app,
            &format!(
                "/upstream/microsoft/authorize?client_id={client_id}&redirect_uri={}",
                urlencoding::encode("https://evil.example.invalid/cb")
            ),
            None,
            &ip,
            None,
        )
        .await;
        assert_eq!(res.json()["error"], "invalid_redirect_uri");
        let res = call(
            &app,
            &format!(
                "/upstream/microsoft/authorize?client_id=nope&redirect_uri={}",
                urlencoding::encode(APP_REDIRECT)
            ),
            None,
            &ip,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        // A secret variable that is not set is "not configured", not a mystery failure.
        let mut broken = provider_row(&stub, &client_id);
        broken.client_secret_ref = Some("UPSTREAM_SECRET_TEST_NEVER_SET_ANYWHERE".to_string());
        store.upsert(&broken).await.unwrap();
        let res = call(&app, &auth_uri, None, &ip, None).await;
        assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
        store
            .upsert(&provider_row(&stub, &client_id))
            .await
            .unwrap();

        // --- authorize: the redirect ---------------------------------------------------------
        let s = start(&app, &client_id, &ip, "", None).await;
        assert!(
            s.location.starts_with(&format!("{}/authorize?", stub.base)),
            "{}",
            s.location
        );
        let q = query_of(&s.location);
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], client_id);
        assert_eq!(
            q["redirect_uri"],
            "http://localhost:3005/upstream/microsoft/callback"
        );
        assert_eq!(q["code_challenge_method"], "S256");
        assert!(!q["code_challenge"].is_empty());
        assert!(q["scope"].contains("openid") && q["scope"].contains("email"));
        assert_ne!(q["state"], q["nonce"]);

        // --- callback: browser binding and single use ----------------------------------------
        // Without the cookie the state is refused, and it is spent all the same.
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            None,
            &ip,
            None,
        )
        .await;
        assert_eq!(res.json()["error"], "csrf_mismatch");
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.json()["error"], "invalid_or_expired_state");
        assert_eq!(
            stub.token_calls.load(Ordering::SeqCst),
            0,
            "no code was exchanged"
        );
        // A made-up state.
        let res = call(
            &app,
            &callback_uri("not-a-state", "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        // --- callback: a new user ------------------------------------------------------------
        let new_email = email_for("new");
        *stub.claims.lock().unwrap() = json!({
            "sub": format!("sub-new-{tag}"), "email": new_email, "email_verified": true,
            "name": "Dr New", "nonce": "",
        });
        let s = start(&app, &client_id, &ip, "", None).await;
        stub.claims.lock().unwrap()["nonce"] = json!(s.nonce);
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        let location = res
            .headers
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            location.starts_with(&format!("{APP_REDIRECT}?code=")),
            "{location}"
        );
        let q = query_of(&location);
        assert_eq!(
            q["state"], "app-state-1",
            "the app's own state is echoed back"
        );
        let code = state
            .storage
            .codes()
            .get(&q["code"])
            .await
            .unwrap()
            .expect("auth code stored");
        assert_eq!(code.client_id, client_id);
        assert_eq!(code.redirect_uri, APP_REDIRECT);
        let user = state
            .storage
            .users()
            .get_by_email(&new_email)
            .await
            .unwrap()
            .expect("user created");
        created.push(user.id);
        assert_eq!(code.user_id, user.id);
        assert!(user.email_verified);
        assert_eq!(user.name.as_deref(), Some("Dr New"));
        let link = store
            .find_link("microsoft", &format!("sub-new-{tag}"))
            .await
            .unwrap()
            .expect("link");
        assert_eq!(link.user_id, user.id);
        // One login-history row and one sign-in event for the first sign-in.
        assert_sign_ins(&sign_in_records(&state, user.id).await, 1);
        // PKCE verifier and redirect URI reached the token endpoint.
        {
            let form = stub.last_form.lock().unwrap();
            assert!(!form["code_verifier"].is_empty());
            assert_eq!(
                form["redirect_uri"],
                "http://localhost:3005/upstream/microsoft/callback"
            );
        }
        // The cookie is cleared.
        assert!(res
            .headers
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));

        // The same state again is rejected; it is spent.
        let calls = stub.token_calls.load(Ordering::SeqCst);
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.json()["error"], "invalid_or_expired_state");
        assert_eq!(
            stub.token_calls.load(Ordering::SeqCst),
            calls,
            "replay never reached the provider"
        );

        // --- callback: the same subject signs in as the same user -----------------------------
        let s = start(&app, &client_id, &ip, "", None).await;
        stub.claims.lock().unwrap()["nonce"] = json!(s.nonce);
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::SEE_OTHER);
        let q = query_of(res.headers.get(header::LOCATION).unwrap().to_str().unwrap());
        let code = state
            .storage
            .codes()
            .get(&q["code"])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code.user_id, user.id, "second sign-in, same account");
        assert_sign_ins(&sign_in_records(&state, user.id).await, 2);

        // --- callback: bad nonce, bad code ----------------------------------------------------
        let s = start(&app, &client_id, &ip, "", None).await;
        stub.claims.lock().unwrap()["nonce"] = json!("someone-elses-nonce");
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.json()["error"], "id_token_validation_failed");
        let s = start(&app, &client_id, &ip, "", None).await;
        let res = call(
            &app,
            &callback_uri(&s.state_id, "bad-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_GATEWAY);
        let s = start(&app, &client_id, &ip, "", None).await;
        let res = call(
            &app,
            &format!(
                "/upstream/microsoft/callback?error=access_denied&state={}",
                s.state_id
            ),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.json()["error"], "provider_error");

        // --- callback: account rules ----------------------------------------------------------
        // A verified email that already has an account is refused without auto_link...
        let mut owner = User::new(email_for("linked"), String::new());
        owner.email_verified = true;
        state.storage.users().create(&owner).await.unwrap();
        created.push(owner.id);
        let sub_linked = format!("sub-linked-{tag}");
        let try_login = |sub: String, email: String, verified: Option<bool>| {
            let (app, stub, client_id, ip) =
                (app.clone(), stub.clone(), client_id.clone(), ip.clone());
            async move {
                let s = start(&app, &client_id, &ip, "", None).await;
                let mut c = json!({"sub": sub, "email": email, "nonce": s.nonce});
                if let Some(v) = verified {
                    c["email_verified"] = json!(v);
                }
                *stub.claims.lock().unwrap() = c;
                call(
                    &app,
                    &callback_uri(&s.state_id, "good-code"),
                    Some(&s.cookie),
                    &ip,
                    None,
                )
                .await
            }
        };
        let res = try_login(sub_linked.clone(), email_for("linked"), Some(true)).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::FORBIDDEN, json!("account_not_linked"))
        );
        assert!(store
            .find_link("microsoft", &sub_linked)
            .await
            .unwrap()
            .is_none());

        // ...an unverified email is refused even with auto_link...
        let mut auto = provider_row(&stub, &client_id);
        auto.auto_link = true;
        store.upsert(&auto).await.unwrap();
        for verified in [Some(false), None] {
            let res = try_login(sub_linked.clone(), email_for("linked"), verified).await;
            assert_eq!(
                (res.status, res.json()["error"].clone()),
                (StatusCode::FORBIDDEN, json!("account_not_linked")),
                "{verified:?}"
            );
        }
        // ...an account whose own email is unverified is not linked to either...
        let mut squatter = User::new(email_for("squat"), String::new());
        squatter.email_verified = false;
        state.storage.users().create(&squatter).await.unwrap();
        created.push(squatter.id);
        let res = try_login(format!("sub-squat-{tag}"), email_for("squat"), Some(true)).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::FORBIDDEN, json!("account_not_linked"))
        );
        // ...and a verified one links with it.
        let res = try_login(sub_linked.clone(), email_for("linked"), Some(true)).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        let q = query_of(res.headers.get(header::LOCATION).unwrap().to_str().unwrap());
        let code = state
            .storage
            .codes()
            .get(&q["code"])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code.user_id, owner.id);
        assert_eq!(
            store
                .find_link("microsoft", &sub_linked)
                .await
                .unwrap()
                .unwrap()
                .user_id,
            owner.id
        );
        store
            .upsert(&provider_row(&stub, &client_id))
            .await
            .unwrap();

        // A provider that sends no email_verified claim: refused unless trust_email.
        let res = try_login(format!("sub-nov-{tag}"), email_for("auto"), None).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::FORBIDDEN, json!("email_not_verified"))
        );
        let mut trusting = provider_row(&stub, &client_id);
        trusting.trust_email = true;
        store.upsert(&trusting).await.unwrap();
        let res = try_login(format!("sub-nov-{tag}"), email_for("auto"), None).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        let auto_user = state
            .storage
            .users()
            .get_by_email(&email_for("auto"))
            .await
            .unwrap()
            .unwrap();
        created.push(auto_user.id);
        // An explicit email_verified: false still wins over trust_email.
        let res = try_login(format!("sub-false-{tag}"), email_for("other"), Some(false)).await;
        assert_eq!(res.json()["error"], "email_not_verified");
        store
            .upsert(&provider_row(&stub, &client_id))
            .await
            .unwrap();

        // Domain allowlist.
        let mut limited = provider_row(&stub, &client_id);
        limited.allowed_domains = Some(vec!["acme.example".to_string()]);
        store.upsert(&limited).await.unwrap();
        let res = try_login(format!("sub-dom-{tag}"), email_for("other"), Some(true)).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::FORBIDDEN, json!("domain_not_allowed"))
        );
        assert!(state
            .storage
            .users()
            .get_by_email(&email_for("other"))
            .await
            .unwrap()
            .is_none());
        // An identity that is already linked is held to it too.
        let res = try_login(format!("sub-new-{tag}"), new_email.clone(), Some(true)).await;
        assert_eq!(res.json()["error"], "domain_not_allowed");

        // Onboarding off.
        let mut closed = provider_row(&stub, &client_id);
        closed.auto_onboarding = false;
        store.upsert(&closed).await.unwrap();
        let res = try_login(format!("sub-closed-{tag}"), email_for("other"), Some(true)).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::FORBIDDEN, json!("account_not_linked"))
        );
        assert!(state
            .storage
            .users()
            .get_by_email(&email_for("other"))
            .await
            .unwrap()
            .is_none());
        // ...but a linked identity still signs in.
        let res = try_login(format!("sub-new-{tag}"), new_email.clone(), Some(true)).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER);
        store
            .upsert(&provider_row(&stub, &client_id))
            .await
            .unwrap();

        // --- link mode (a signed-in user attaches the provider) -------------------------------
        let session_user = {
            let mut u = User::new(email_for("session"), String::new());
            u.email_verified = true;
            state.storage.users().create(&u).await.unwrap();
            created.push(u.id);
            u
        };
        let (token, _) =
            crate::middleware::suspension_tests::session_token(&state, &session_user).await;
        let res = call(&app, &format!("{auth_uri}&mode=link"), None, &ip, None).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "link mode needs a Bearer token"
        );
        // A machine token (nil subject) cannot start a link flow, and neither can a token of
        // a suspended account.
        let machine = crate::handlers::subject_tests::machine_token(&state, &app).await;
        let res = call(
            &app,
            &format!("{auth_uri}&mode=link"),
            None,
            &ip,
            Some(&machine),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        // A token with no session has no binding to read: refused. A session bound to an
        // organization's IdP cannot link a provider.
        let no_session = state
            .jwt_service
            .create_access_token(session_user.id, &session_user.email, None)
            .unwrap();
        let res = call(
            &app,
            &format!("{auth_uri}&mode=link"),
            None,
            &ip,
            Some(&no_session),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        let org = crate::handlers::sso_binding_tests::org_with(&state, &session_user).await;
        let bound = crate::test_support::bound_sessions(&state, &session_user, org).await;
        let res = call(
            &app,
            &format!("{auth_uri}&mode=link"),
            None,
            &ip,
            Some(&bound.bearer),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(res.json()["error"], "sso_session_org_bound");
        let _ = state.storage.organizations().delete_organization(org).await;
        let suspended = {
            let mut u = User::new(email_for("suspended"), String::new());
            u.status = UserStatus::Suspended;
            state.storage.users().create(&u).await.unwrap();
            created.push(u.id);
            u
        };
        let suspended_token = state
            .jwt_service
            .create_access_token(suspended.id, &suspended.email, None)
            .unwrap();
        let res = call(
            &app,
            &format!("{auth_uri}&mode=link"),
            None,
            &ip,
            Some(&suspended_token),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        let s = start(&app, &client_id, &ip, "&mode=link", Some(&token)).await;
        let sub_session = format!("sub-session-{tag}");
        *stub.claims.lock().unwrap() =
            json!({"sub": sub_session, "nonce": s.nonce, "email": "someone@else.example"});
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        let loc = res.headers.get(header::LOCATION).unwrap().to_str().unwrap();
        assert_eq!(
            loc,
            format!("{APP_REDIRECT}?linked=microsoft&state=app-state-1")
        );
        assert_eq!(
            store
                .find_link("microsoft", &sub_session)
                .await
                .unwrap()
                .unwrap()
                .user_id,
            session_user.id
        );
        // The same identity cannot then be attached to a second account.
        let other_token = {
            let (u, _) = user_with_token(&state, UserRole::User).await;
            created.push(u.id);
            crate::middleware::suspension_tests::session_token(&state, &u)
                .await
                .0
        };
        let s = start(&app, &client_id, &ip, "&mode=link", Some(&other_token)).await;
        stub.claims.lock().unwrap()["nonce"] = json!(s.nonce);
        let res = call(
            &app,
            &callback_uri(&s.state_id, "good-code"),
            Some(&s.cookie),
            &ip,
            None,
        )
        .await;
        let loc = res.headers.get(header::LOCATION).unwrap().to_str().unwrap();
        assert_eq!(
            loc,
            format!("{APP_REDIRECT}?error=already_linked&state=app-state-1")
        );

        // --- native: POST /upstream/microsoft/token -------------------------------------------
        let native_email = email_for("native");
        let claims = |nonce: &str, sub: &str| json!({"sub": sub, "nonce": nonce, "email": native_email, "email_verified": true, "name": "Native"});
        let post = |body: Value| {
            let app = app.clone();
            let ip = ip.clone();
            async move {
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/upstream/microsoft/token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("cf-connecting-ip", ip)
                    .body(Body::from(body.to_string()))
                    .unwrap();
                send(&app, req).await
            }
        };
        let sub_native = format!("sub-native-{tag}");
        let good = stub.sign(claims("n-1", &sub_native), &client_id, 300);
        let res = post(json!({"id_token": good, "nonce": "n-1", "client_id": client_id})).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["is_new_user"], true);
        assert_eq!(body["token_type"], "Bearer");
        assert!(!body["access_token"].as_str().unwrap().is_empty());
        assert!(!body["refresh_token"].as_str().unwrap().is_empty());
        let native_user = state
            .storage
            .users()
            .get_by_email(&native_email)
            .await
            .unwrap()
            .unwrap();
        created.push(native_user.id);
        assert_eq!(body["user_id"], native_user.id.to_string());
        let session = state
            .storage
            .sessions()
            .get(body["session_id"].as_str().unwrap().parse().unwrap())
            .await
            .unwrap()
            .expect("a session was issued");
        assert_eq!(session.user_id, native_user.id);
        assert_sign_ins(&sign_in_records(&state, native_user.id).await, 1);
        // Second use signs in as the same user.
        let again = stub.sign(claims("n-2", &sub_native), &client_id, 300);
        let res = post(json!({"id_token": again, "nonce": "n-2", "client_id": client_id})).await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["is_new_user"], false);
        assert_eq!(res.json()["user_id"], native_user.id.to_string());
        assert_sign_ins(&sign_in_records(&state, native_user.id).await, 2);

        // Rejections: wrong nonce, wrong audience, expired, tampered, missing nonce, unknown client.
        for (name, body) in [
            (
                "nonce",
                json!({"id_token": good, "nonce": "other", "client_id": client_id}),
            ),
            (
                "no nonce",
                json!({"id_token": good, "nonce": "", "client_id": client_id}),
            ),
            (
                "audience",
                json!({"id_token": stub.sign(claims("n-3", &sub_native), "someone-elses-app", 300), "nonce": "n-3"}),
            ),
            (
                "expired",
                json!({"id_token": stub.sign(claims("n-4", &sub_native), &client_id, -600), "nonce": "n-4"}),
            ),
            (
                "signature",
                json!({"id_token": format!("{}x", stub.sign(claims("n-5", &sub_native), &client_id, 300)), "nonce": "n-5"}),
            ),
            ("garbage", json!({"id_token": "a.b.c", "nonce": "n-6"})),
            (
                "client",
                json!({"id_token": good, "nonce": "n-1", "client_id": "nope"}),
            ),
        ] {
            let res = post(body).await;
            assert!(
                res.status == StatusCode::BAD_REQUEST,
                "{name}: {} {}",
                res.status,
                res.text()
            );
            assert!(res.json().get("access_token").is_none(), "{name}");
        }
        // A token from another issuer (signed with the same key but another `iss`) fails too.
        let mut foreign = claims("n-7", &sub_native);
        let now = chrono::Utc::now().timestamp();
        foreign["iss"] = json!("https://evil.example.invalid");
        foreign["aud"] = json!(client_id);
        foreign["iat"] = json!(now);
        foreign["exp"] = json!(now + 300);
        let token = sign_claims(&stub.key, &foreign).unwrap();
        let res = post(json!({"id_token": token, "nonce": "n-7"})).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        created
    }

    // ------------------------------------------------------------------
    // Single use under concurrency
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn flow_state_and_first_link_are_taken_once_under_concurrency() {
        // DB-backed: skipped without LULLABY_TEST_DATABASE_URL.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let tag = Uuid::new_v4().simple().to_string();
        let key = format!("{STATE_PREFIX}test-{tag}");
        state
            .storage
            .upstream_providers()
            .put_state(&key, "v", 60)
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (state, barrier, key) = (state.clone(), Arc::clone(&barrier), key.clone());
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                state
                    .storage
                    .upstream_providers()
                    .take_state(&key)
                    .await
                    .unwrap()
            }));
        }
        let mut winners = 0;
        for t in tasks {
            if t.await.unwrap().as_deref() == Some("v") {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one callback gets the state");

        // An expired state is not handed out.
        state
            .storage
            .upstream_providers()
            .put_state(&key, "v", 1)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
        assert_eq!(
            state
                .storage
                .upstream_providers()
                .take_state(&key)
                .await
                .unwrap(),
            None
        );

        // Two first sign-ins racing for one (provider, sub): one link, one loser.
        let user = User::new(format!("ups-conc-{tag}@example.invalid"), String::new());
        state.storage.users().create(&user).await.unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (state, barrier, user_id, tag) =
                (state.clone(), Arc::clone(&barrier), user.id, tag.clone());
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                state
                    .storage
                    .upstream_providers()
                    .create_link(
                        user_id,
                        "test-conc",
                        &format!("sub-{tag}"),
                        &LinkProfile::default(),
                    )
                    .await
                    .unwrap()
            }));
        }
        let mut created = 0;
        for t in tasks {
            if t.await.unwrap() {
                created += 1;
            }
        }
        assert_eq!(created, 1, "exactly one link is created");
        state.storage.users().delete(user.id).await.unwrap();
    }

    // ------------------------------------------------------------------
    // Admin API
    // ------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_api_validates_stores_and_hides_the_secret() {
        // DB-backed: skipped without LULLABY_TEST_DATABASE_URL.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let (plain, plain_token) = user_with_token(&state, UserRole::User).await;
        let tag = Uuid::new_v4().simple().to_string()[..8].to_string();
        let id = format!("test-{tag}");
        let uri = format!("/admin/upstream-providers/{id}");
        let secret_var = format!("UPSTREAM_SECRET_TEST_{}", tag.to_uppercase());
        let body = json!({
            "display_name": "Test IdP",
            "issuer": "https://127.0.0.1:1",
            "client_id": "cid",
            "client_secret_ref": secret_var,
        });

        // Staff only.
        let res = authed(
            &app,
            Method::GET,
            "/admin/upstream-providers",
            &plain_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        // Invalid: plain http, then a provider that cannot be discovered. Nothing is stored.
        let mut http = body.clone();
        http["issuer"] = json!("http://127.0.0.1:1");
        let res = authed(&app, Method::PUT, &uri, &admin_token, Some(&http)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        let res = authed(&app, Method::PUT, &uri, &admin_token, Some(&body)).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::BAD_REQUEST, json!("discovery_failed"))
        );
        assert_eq!(
            res.json()["message"],
            "Could not read the provider's OpenID configuration"
        );
        assert!(state
            .storage
            .upstream_providers()
            .get(&id)
            .await
            .unwrap()
            .is_none());
        let res = authed(
            &app,
            Method::PUT,
            "/admin/upstream-providers/google",
            &admin_token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        // Stored: the row, the view, and no secret anywhere.
        std::env::set_var(&secret_var, "s3cret-value-for-test");
        let provider = validate_put(&id, body.clone()).unwrap();
        let mut put_headers = axum::http::HeaderMap::new();
        put_headers.insert(header::USER_AGENT, HeaderValue::from_static("console/1"));
        put_headers.insert("x-request-id", HeaderValue::from_static("req-upstream-put"));
        let view = store_provider(&state, &put_headers, admin.id, &provider)
            .await
            .unwrap();
        // The save is audited with its actor, its target and the request context.
        let saved = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                actor_id: Some(admin.id.to_string()),
                target_id: Some(id.clone()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        let event = saved.events.first().expect("the save is audited");
        assert_eq!(event.context.user_agent.as_deref(), Some("console/1"));
        assert_eq!(
            event.context.request_id.as_deref(),
            Some("req-upstream-put")
        );
        assert!(view.client_secret_configured);
        assert_eq!(
            view.redirect_uri,
            format!("http://localhost:3005/upstream/{id}/callback")
        );
        let res = authed(
            &app,
            Method::GET,
            "/admin/upstream-providers",
            &admin_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let text = res.text();
        assert!(
            !text.contains("s3cret-value-for-test"),
            "the secret value never leaves the process"
        );
        let list = res.json();
        let row = list
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id.as_str())
            .expect("listed");
        assert_eq!(row["client_secret_ref"], secret_var.as_str());
        assert_eq!(row["client_secret_configured"], true);
        assert_eq!(row["use_pkce"], true);

        // Delete.
        let res = authed(&app, Method::DELETE, &uri, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT);
        let res = authed(&app, Method::DELETE, &uri, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        std::env::remove_var(&secret_var);
        state.storage.users().delete(admin.id).await.unwrap();
        state.storage.users().delete(plain.id).await.unwrap();
    }
}
