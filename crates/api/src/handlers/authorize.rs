use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Redirect,
    Extension,
};
use chrono::{Duration, Utc};
use lullaby_common::{AuthorizationCode, SessionAssurance, UserConsent};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

// `ParamStatus`, `IGNORED_PARAMS` and `AUTHORIZE_PARAMS` are the list exported to
// `contracts/authorize-params.txt` (`contracts_tests.rs`); only the tests read them.
/// What `/authorize` does with a parameter that `docs/designs/flows-and-contracts.md` §2 lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ParamStatus {
    /// It does what the documentation says.
    Supported,
    /// Accepted and without effect, as RFC 6749 allows.
    Ignored,
    /// Answered with an error redirect to the app (`interaction_required` and the like).
    Refused,
}

#[allow(dead_code)]
impl ParamStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            ParamStatus::Supported => "supported",
            ParamStatus::Ignored => "ignored",
            ParamStatus::Refused => "refused",
        }
    }
}

/// Parameters accepted and given no effect. Supporting one later is a minor release.
#[allow(dead_code)]
pub const IGNORED_PARAMS: &[&str] = &[
    "domain_hint",
    "max_age",
    "id_token_hint",
    "acr_values",
    "claims",
];

/// The longest `login_hint` that is forwarded (the length of an e-mail address); longer is ignored.
pub const MAX_LOGIN_HINT_LEN: usize = 320;

/// Every parameter of the §2 table with its status. `prompt` has one row: its values are
/// `login` and `consent` (supported), `none` and `select_account` (refused).
#[allow(dead_code)]
pub const AUTHORIZE_PARAMS: &[(&str, ParamStatus)] = &[
    ("login_hint", ParamStatus::Supported),
    ("screen_hint", ParamStatus::Supported),
    ("prompt", ParamStatus::Supported),
    ("organization", ParamStatus::Supported),
    ("ui_locales", ParamStatus::Supported),
    ("domain_hint", ParamStatus::Ignored),
    ("max_age", ParamStatus::Ignored),
    ("id_token_hint", ParamStatus::Ignored),
    ("acr_values", ParamStatus::Ignored),
    ("claims", ParamStatus::Ignored),
    ("request", ParamStatus::Refused),
];

#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuthorizeRequest {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    /// PAR request_uri (RFC 9126)
    pub request_uri: Option<String>,
    /// An organization (id or slug) the sign-in is for: the hosted pages wear its branding.
    #[serde(default)]
    pub organization: Option<String>,
    /// OpenID Connect `ui_locales`: the languages the hosted pages should use, best first.
    #[serde(default)]
    pub ui_locales: Option<String>,
    /// Pre-fills the identifier on the hosted sign-in page (up to 320 characters; longer is ignored).
    #[serde(default)]
    pub login_hint: Option<String>,
    /// `sign-in` or `sign-up`: which step the hosted page opens on. Any other value is ignored.
    #[serde(default)]
    pub screen_hint: Option<String>,
    /// OpenID Connect signed request object. Refused with `request_not_supported`.
    #[serde(default)]
    pub request: Option<String>,
}

/// `login_hint` as it is forwarded: not empty and at most [`MAX_LOGIN_HINT_LEN`] characters.
fn login_hint_of(params: &AuthorizeRequest) -> Option<&str> {
    params
        .login_hint
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.chars().count() <= MAX_LOGIN_HINT_LEN)
}

/// `screen_hint` as it is forwarded: `sign-in` or `sign-up`.
fn screen_hint_of(params: &AuthorizeRequest) -> Option<&str> {
    params
        .screen_hint
        .as_deref()
        .map(str::trim)
        .filter(|h| matches!(*h, "sign-in" | "sign-up"))
}

/// The error an unsupported `prompt` or a `request` object is answered with, as a redirect to
/// the app: `none` (no silent sign-in), `select_account` (no account chooser) and `request`.
fn refused_param(params: &AuthorizeRequest) -> Option<(ErrorCode, &'static str)> {
    if params.request.is_some() {
        return Some((
            ErrorCode::RequestNotSupported,
            "Signed request objects (the request parameter) are not supported",
        ));
    }
    let prompt = params.prompt.as_deref()?;
    let has = |v: &str| prompt.split_whitespace().any(|p| p == v);
    if has("none") {
        Some((
            ErrorCode::InteractionRequired,
            "prompt=none is not supported: the person must sign in",
        ))
    } else if has("select_account") {
        Some((
            ErrorCode::AccountSelectionRequired,
            "prompt=select_account is not supported: there is no account chooser",
        ))
    } else {
        None
    }
}

/// The hosted consent page for `params` (scopes as resolved, PAR included).
fn consent_url(params: &AuthorizeRequest, scopes: &[String]) -> String {
    let scope = scopes.join(" ");
    let mut pairs: Vec<(&str, &str)> = vec![
        ("client_id", &params.client_id),
        ("redirect_uri", &params.redirect_uri),
        ("response_type", &params.response_type),
        ("scope", &scope),
    ];
    for (key, value) in [
        ("state", &params.state),
        ("code_challenge", &params.code_challenge),
        ("code_challenge_method", &params.code_challenge_method),
        ("nonce", &params.nonce),
        ("organization", &params.organization),
        ("ui_locales", &params.ui_locales),
    ] {
        if let Some(v) = value {
            pairs.push((key, v));
        }
    }
    let query: Vec<String> = pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
        .collect();
    format!("/authorize/consent?{}", query.join("&"))
}

/// The hosted sign-in page for `params`: the request it carries on, with the optional parts
/// (`organization`, `ui_locales`, `login_hint`, `screen_hint`) forwarded when they are valid.
pub(crate) fn login_url(params: &AuthorizeRequest, force_login: bool) -> String {
    hosted_page_url("/universal-login", params, force_login)
}

/// `login_url` for another hosted page that carries on the same request (the social handoff
/// page, `/sign-in/sso`).
pub(crate) fn hosted_page_url(path: &str, params: &AuthorizeRequest, force_login: bool) -> String {
    let mut login_url = format!("{path}?");
    login_url.push_str(&format!(
        "client_id={}",
        urlencoding::encode(&params.client_id)
    ));
    login_url.push_str(&format!(
        "&redirect_uri={}",
        urlencoding::encode(&params.redirect_uri)
    ));
    login_url.push_str(&format!("&scope={}", urlencoding::encode(&params.scope)));
    login_url.push_str(&format!(
        "&response_type={}",
        urlencoding::encode(&params.response_type)
    ));
    if let Some(ref state) = params.state {
        login_url.push_str(&format!("&state={}", urlencoding::encode(state)));
    }
    if let Some(ref cc) = params.code_challenge {
        login_url.push_str(&format!("&code_challenge={}", urlencoding::encode(cc)));
    }
    if let Some(ref ccm) = params.code_challenge_method {
        login_url.push_str(&format!(
            "&code_challenge_method={}",
            urlencoding::encode(ccm)
        ));
    }
    if let Some(ref nonce) = params.nonce {
        login_url.push_str(&format!("&nonce={}", urlencoding::encode(nonce)));
    }
    // `prompt` carries on as the values the hosted page still has to act on: `login` only when this
    // request makes the person sign in again (the page's fresh sign-in satisfies it), and `consent`
    // always, so `POST /authorize` asks for consent even if it was granted before. `none` and
    // `select_account` are refused before this point.
    let mut prompt = Vec::new();
    if force_login {
        prompt.push("login");
    }
    if wants_consent(params.prompt.as_deref()) {
        prompt.push("consent");
    }
    if !prompt.is_empty() {
        login_url.push_str(&format!("&prompt={}", prompt.join("%20")));
    }
    if let Some(org) = params
        .organization
        .as_deref()
        .map(str::trim)
        .filter(|o| !o.is_empty() && o.len() <= 64)
    {
        login_url.push_str(&format!("&organization={}", urlencoding::encode(org)));
    }
    if let Some(ui) = params
        .ui_locales
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 128)
    {
        login_url.push_str(&format!("&ui_locales={}", urlencoding::encode(ui)));
    }
    if let Some(hint) = login_hint_of(params) {
        login_url.push_str(&format!("&login_hint={}", urlencoding::encode(hint)));
    }
    if let Some(hint) = screen_hint_of(params) {
        login_url.push_str(&format!("&screen_hint={}", urlencoding::encode(hint)));
    }
    login_url
}

/// Whether the space-separated `prompt` list has `consent`: the person must be asked again, even
/// for a scope they granted before (OIDC Core 3.1.2.1).
pub(crate) fn wants_consent(prompt: Option<&str>) -> bool {
    prompt.is_some_and(|p| p.split_whitespace().any(|v| v == "consent"))
}

/// OIDC `prompt` is a space-separated list. `login` means the person must sign in again, even
/// when the browser already has a session (a shared desk computer, a desktop app).
fn must_show_login(prompt: Option<&str>) -> bool {
    prompt.is_some_and(|p| p.split_whitespace().any(|v| v == "login"))
}

/// What `/authorize` refuses about a request before it signs anyone in or issues anything, as the
/// `error` and `error_description` of the redirect to the app (the redirect URI is registered by
/// now): a parameter Lullaby refuses (`request`, `prompt=none`, `prompt=select_account`), a scope
/// the client is not registered for, a public client without PKCE, and a `code_challenge_method`
/// other than S256. The browser social and upstream sign-ins apply the same function, so the
/// three cannot drift.
pub(crate) fn request_refusal(
    client: &lullaby_common::OAuthClient,
    params: &AuthorizeRequest,
) -> Option<(&'static str, &'static str)> {
    if let Some((code, description)) = refused_param(params) {
        return Some((code.as_str(), description));
    }
    let scopes: Vec<String> = params.scope.split_whitespace().map(String::from).collect();
    if !client.are_scopes_valid(&scopes) {
        return Some(("invalid_scope", "Requested scope is not allowed"));
    }
    // PKCE enforcement (RFC 7636): public clients MUST use PKCE
    if client.client_type == lullaby_common::ClientType::Public && params.code_challenge.is_none() {
        return Some((
            "invalid_request",
            "Public clients must use PKCE (code_challenge required)",
        ));
    }
    if let Some(ref method) = params.code_challenge_method {
        // NM2 FIX: Only accept S256. The 'plain' method provides no security benefit
        // and is rejected at the token endpoint anyway (pkce.rs). Reject early to avoid
        // a confusing round-trip where the client gets a code but can't exchange it.
        if method != "S256" {
            return Some((
                "invalid_request",
                "Only S256 code_challenge_method is supported",
            ));
        }
        if params.code_challenge.is_none() {
            return Some((
                "invalid_request",
                "code_challenge required when code_challenge_method is provided",
            ));
        }
    }
    None
}

/// Whether a signed-in person has already answered the consent question for `scopes`: a
/// first-party client never asks (it has no consent screen, so `prompt=consent` has nothing to
/// ask either), a third-party client asks until every scope was granted once, and
/// `prompt=consent` (`force_consent`) asks again. `false` sends the person to the consent screen.
pub(crate) async fn consent_satisfied(
    state: &AppState,
    user_id: Uuid,
    client: &lullaby_common::OAuthClient,
    scopes: &[String],
    force_consent: bool,
) -> bool {
    // First-party apps skip consent. Checked before `force_consent`: `POST /authorize/consent`
    // refuses a first-party client, so sending one to the consent screen is a dead end.
    if client.first_party {
        return true;
    }
    if force_consent {
        return false;
    }
    // Check existing consent: all requested scopes must already be consented
    match state.storage.consent().get(user_id, &client.id).await {
        Ok(Some(existing)) => scopes.iter().all(|s| existing.scopes.contains(s)),
        _ => false,
    }
}

/// GET /authorize — Authorization endpoint
#[utoipa::path(
    get,
    path = "/authorize",
    tag = "OAuth",
    operation_id = "authorize",
    params(AuthorizeRequest),
    responses(
        (status = 303, description = "Redirect to the client with a code, to the hosted sign-in page, to the hosted consent page (/authorize/consent), or back to the client with an error"),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 429, body = crate::openapi::ErrorBody)
    )
)]
pub async fn authorize(
    State(state): State<AppState>,
    Query(mut params): Query<AuthorizeRequest>,
    user_id: Option<Extension<Uuid>>,
    claims: Option<Extension<lullaby_core::Claims>>,
) -> Result<AuthorizeResponse, ApiError> {
    let claims = claims.map(|Extension(c)| c);
    // RFC 9126: If request_uri is present, resolve PAR data
    if let Some(ref request_uri) = params.request_uri {
        if let Some(par_data) = super::par::resolve_par(&state.storage, request_uri).await {
            // Override params with PAR data
            if let Some(v) = par_data["client_id"].as_str() {
                params.client_id = v.to_string();
            }
            if let Some(v) = par_data["response_type"].as_str() {
                params.response_type = v.to_string();
            }
            if let Some(v) = par_data["redirect_uri"].as_str() {
                params.redirect_uri = v.to_string();
            }
            if let Some(v) = par_data["scope"].as_str() {
                params.scope = v.to_string();
            }
            if let Some(v) = par_data["state"].as_str() {
                params.state = Some(v.to_string());
            }
            if let Some(v) = par_data["nonce"].as_str() {
                params.nonce = Some(v.to_string());
            }
            if let Some(v) = par_data["code_challenge"].as_str() {
                params.code_challenge = Some(v.to_string());
            }
            if let Some(v) = par_data["code_challenge_method"].as_str() {
                params.code_challenge_method = Some(v.to_string());
            }
            if let Some(v) = par_data["prompt"].as_str() {
                params.prompt = Some(v.to_string());
            }
            if let Some(v) = par_data["organization"].as_str() {
                params.organization = Some(v.to_string());
            }
            if let Some(v) = par_data["ui_locales"].as_str() {
                params.ui_locales = Some(v.to_string());
            }
            if let Some(v) = par_data["login_hint"].as_str() {
                params.login_hint = Some(v.to_string());
            }
            if let Some(v) = par_data["screen_hint"].as_str() {
                params.screen_hint = Some(v.to_string());
            }
            if let Some(v) = par_data["request"].as_str() {
                params.request = Some(v.to_string());
            }
        } else {
            return Err(ApiError::from_code(
                ErrorCode::InvalidOrExpiredRequestUri,
                "Invalid or expired request_uri",
            ));
        }
    }

    if params.response_type != "code" {
        return Err(ApiError::from_code(
            ErrorCode::UnsupportedResponseType,
            format!("Unsupported response_type: {}", params.response_type),
        ));
    }

    let client = state
        .storage
        .clients()
        .get(&params.client_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::InvalidClientId, "Invalid client_id"))?;

    if !client.is_redirect_uri_valid(&params.redirect_uri) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidRedirectUri,
            "Invalid redirect_uri",
        ));
    }

    if let Some((error, description)) = request_refusal(&client, &params) {
        return redirect_error(
            &params.redirect_uri,
            error,
            description,
            params.state.as_deref(),
        );
    }

    let scopes: Vec<String> = params.scope.split_whitespace().map(String::from).collect();

    // If prompt=consent, force consent screen even if already granted
    let force_consent = wants_consent(params.prompt.as_deref());

    // prompt=login: ignore the browser's existing session and show the sign-in page.
    let force_login = must_show_login(params.prompt.as_deref());

    match user_id.filter(|_| !force_login) {
        Some(Extension(uid)) => {
            // User is logged in — check consent
            if consent_satisfied(&state, uid, &client, &scopes, force_consent).await {
                return generate_auth_code(&state, uid, claims.as_ref(), &params).await;
            }

            // The consent screen is the hosted page /authorize/consent (React, on the sign-in frame, translated),
            // with this same request; it posts the answer to POST /authorize/consent with the session.
            Ok(AuthorizeResponse::Redirect(Redirect::to(&consent_url(
                &params, &scopes,
            ))))
        }
        None => {
            // The hosted sign-in page handles every login method (phone code, password, passkey,
            // SSO) in the identifier-first flow.
            let login_url = login_url(&params, force_login);
            Ok(AuthorizeResponse::Redirect(Redirect::to(&login_url)))
        }
    }
}

/// POST /authorize — Complete OAuth flow after Universal Login authentication
///
/// The hosted sign-in page authenticates the user via OTP/password/passkey,
/// receives an access_token, then POSTs here with:
///   - Authorization: Bearer <access_token>
///   - Body: OAuth params (client_id, redirect_uri, scope, state, code_challenge, etc.)
///
/// This handler validates the token, extracts the user, generates an auth code,
/// and returns a JSON response with the redirect_uri (since the page uses fetch with
/// redirect: 'manual', it cannot follow HTTP redirects).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AuthorizeLoginRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    /// The app's `prompt`, as the hosted page forwards it. Only `consent` acts here: the person is
    /// asked for a third-party app's consent again even if it was granted before (a first-party app
    /// has no consent screen). `login` was met by the sign-in that produced the bearer.
    pub prompt: Option<String>,
    /// Deserialized for forward-compatibility but not validated here —
    /// the GET /authorize handler already validates response_type before
    /// redirecting to Universal Login.
    #[allow(dead_code)]
    pub response_type: Option<String>,
}

#[utoipa::path(
    post,
    path = "/authorize",
    tag = "OAuth",
    operation_id = "authorize_login",
    request_body(content = AuthorizeLoginRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "The code is issued: where to send the browser", body = crate::openapi::RedirectUriResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Invalid or expired token", body = crate::openapi::ErrorBody),
        (status = 403, description = "Consent is required (`consent_required`), or the current terms must be accepted first (`terms_required`)", body = crate::openapi::ErrorBody),
        (status = 503, description = "Unavailable", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn authorize_login(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::Form(form): axum::Form<AuthorizeLoginRequest>,
) -> Result<axum::response::Response, (StatusCode, axum::response::Response)> {
    // Check for Bearer token (Universal Login flow)
    let bearer_token = headers
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));

    if let Some(token) = bearer_token {
        return authorize_with_token(&state, token, &form).await;
    }

    // The old server-rendered email-and-password form posted here without a token. It checked
    // the password only (no MFA, lockout, captcha, suspension or organization policy), and no
    // client uses it: the hosted sign-in always sends the bearer, and the apps reach the hosted
    // sign-in through `GET /authorize`. A request without a bearer is refused.
    Err(authorize_error(
        ErrorCode::InvalidAccessToken,
        "Invalid or expired token",
    ))
}

/// A hosted-sign-in refusal in the one error shape, as the pair `authorize_login` returns.
fn authorize_error(code: ErrorCode, message: &str) -> (StatusCode, axum::response::Response) {
    use axum::response::IntoResponse;
    let err = ApiError::from_code(code, message);
    (err.status(), err.into_response())
}

/// New flow: validate Bearer token from Universal Login and issue auth code
async fn authorize_with_token(
    state: &AppState,
    token: &str,
    form: &AuthorizeLoginRequest,
) -> Result<axum::response::Response, (StatusCode, axum::response::Response)> {
    use axum::response::IntoResponse;

    // Validate the access token
    let claims = state
        .verify_own_bearer(token)
        .await
        .map_err(|_| authorize_error(ErrorCode::InvalidAccessToken, "Invalid or expired token"))?;

    // The signature only proves we minted the token. A machine token (nil `sub`), a token with no
    // live session or a token of a suspended or deleted account must not get an authorization
    // code. The code carries the binding of the session (below), so a bound session's code is
    // bound.
    let (user, _binding) = super::require_user_subject(state, &claims)
        .await
        .map_err(|e| (e.status(), e.into_response()))?;
    let user_id = user.id;
    // The code carries how the caller's session was signed in, and its binding.
    let (assurance, sso_org_id) = minting_assurance(state, Some(&claims), user_id)
        .await
        .map_err(login_server_error)?;

    // Validate client
    let client = state
        .storage
        .clients()
        .get(&form.client_id)
        .await
        .map_err(login_server_error)?
        .ok_or_else(|| authorize_error(ErrorCode::InvalidClientId, "Invalid client_id"))?;

    if !client.is_redirect_uri_valid(&form.redirect_uri) {
        return Err(authorize_error(
            ErrorCode::InvalidRedirectUri,
            "Invalid redirect_uri",
        ));
    }

    let scopes: Vec<String> = form.scope.split_whitespace().map(String::from).collect();
    if !client.are_scopes_valid(&scopes) {
        return Err(authorize_error(
            ErrorCode::InvalidScope,
            "The requested scope is not allowed for this client",
        ));
    }

    // prompt=consent: ask a third-party app's consent again, as `GET /authorize` does. A
    // first-party app has no consent screen (`POST /authorize/consent` refuses it).
    if !client.first_party && wants_consent(form.prompt.as_deref()) {
        return Err(authorize_error(
            ErrorCode::ConsentRequired,
            "User consent is required",
        ));
    }

    // First-party apps skip consent
    if client.first_party {
        super::consents::require_terms_accepted(state, user_id, &client.id)
            .await
            .map_err(|e| (e.status(), e.into_response()))?;
        let code = generate_code();
        let now = Utc::now();
        let auth_code = AuthorizationCode {
            code: code.clone(),
            client_id: form.client_id.clone(),
            user_id,
            redirect_uri: form.redirect_uri.clone(),
            scopes,
            code_challenge: form.code_challenge.clone(),
            code_challenge_method: form.code_challenge_method.clone(),
            nonce: form.nonce.clone(),
            created_at: now,
            expires_at: now + Duration::minutes(5),
            used: false,
            amr: Vec::new(),
            acr: None,
            auth_time: None,
            sso_org_id: None,
        }
        .with_session_assurance(&assurance, sso_org_id);
        state
            .storage
            .codes()
            .create(&auth_code)
            .await
            .map_err(login_server_error)?;
        tracing::info!(user_id = %user_id, client_id = %form.client_id, "Authorization code issued via Universal Login");

        // Return redirect URL as JSON (SPA uses fetch with redirect: 'manual')
        let mut redirect_url = form.redirect_uri.clone();
        redirect_url.push(if redirect_url.contains('?') { '&' } else { '?' });
        redirect_url.push_str(&format!("code={}", code));
        if let Some(ref s) = form.state {
            redirect_url.push_str(&format!("&state={}", s));
        }

        let body = serde_json::json!({ "redirect_uri": redirect_url });
        return Ok(axum::Json(body).into_response());
    }

    // Third-party apps: check existing consent
    if let Ok(Some(existing)) = state.storage.consent().get(user_id, &client.id).await {
        let all_covered = scopes.iter().all(|s| existing.scopes.contains(s));
        if all_covered {
            super::consents::require_terms_accepted(state, user_id, &client.id)
                .await
                .map_err(|e| (e.status(), e.into_response()))?;
            let code = generate_code();
            let now = Utc::now();
            let auth_code = AuthorizationCode {
                code: code.clone(),
                client_id: form.client_id.clone(),
                user_id,
                redirect_uri: form.redirect_uri.clone(),
                scopes,
                code_challenge: form.code_challenge.clone(),
                code_challenge_method: form.code_challenge_method.clone(),
                nonce: form.nonce.clone(),
                created_at: now,
                expires_at: now + Duration::minutes(5),
                used: false,
                amr: Vec::new(),
                acr: None,
                auth_time: None,
                sso_org_id: None,
            }
            .with_session_assurance(&assurance, sso_org_id);
            state
                .storage
                .codes()
                .create(&auth_code)
                .await
                .map_err(login_server_error)?;

            tracing::info!(user_id = %user_id, client_id = %form.client_id, "Authorization code issued (existing consent)");

            let mut redirect_url = form.redirect_uri.clone();
            redirect_url.push(if redirect_url.contains('?') { '&' } else { '?' });
            redirect_url.push_str(&format!("code={}", code));
            if let Some(ref s) = form.state {
                redirect_url.push_str(&format!("&state={}", s));
            }

            let body = serde_json::json!({ "redirect_uri": redirect_url });
            return Ok(axum::Json(body).into_response());
        }
    }

    // Consent needed — return error so SPA can handle
    Err(authorize_error(
        ErrorCode::ConsentRequired,
        "User consent is required",
    ))
}

/// POST /authorize/consent request body (the SPA sends JSON; a form-encoded
/// body is accepted too). The user is never read from the body: the route sits
/// behind `auth_middleware`, which injects the authenticated user id.
#[derive(Debug, Deserialize)]
pub struct ConsentRequest {
    /// "allow" or "deny" (`action` is accepted as an alias).
    #[serde(alias = "action")]
    pub consent: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: Option<String>,
    pub state: Option<String>,
    pub response_type: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
}

type ConsentError = (StatusCode, axum::Json<serde_json::Value>);

/// The assurance and SSO binding a code minted for this caller carries: those of the session
/// its token or cookie names (`sid`, the same live session of the same user). A session that
/// recorded no methods (created before session assurance) falls back to the token's own
/// claims; no claims or no session gives none.
pub(super) async fn minting_assurance(
    state: &AppState,
    claims: Option<&lullaby_core::Claims>,
    user_id: Uuid,
) -> lullaby_common::Result<(SessionAssurance, Option<Uuid>)> {
    let Some(claims) = claims else {
        return Ok((SessionAssurance::default(), None));
    };
    let from_claims = SessionAssurance {
        amr: claims.amr.clone(),
        acr: claims.acr.clone(),
        auth_time: claims
            .auth_time
            .and_then(|t| chrono::DateTime::<Utc>::from_timestamp(t, 0)),
    };
    let session_id = claims.sid.as_deref().and_then(|s| Uuid::parse_str(s).ok());
    let session = match session_id {
        Some(id) => state.storage.sessions().get(id).await?,
        None => None,
    };
    Ok(match session {
        Some(session) if session.user_id == user_id && !session.is_revoked => {
            let assurance = if session.assurance.amr.is_empty() {
                from_claims
            } else {
                session.assurance
            };
            (assurance, session.sso_org_id)
        }
        _ => (from_claims, None),
    })
}

/// Log the real error and answer with the shared `{"error": "Internal error"}`.
fn login_server_error<E: std::fmt::Display>(err: E) -> (StatusCode, axum::response::Response) {
    use axum::response::IntoResponse;
    let err = ApiError::internal_from(err);
    (err.status(), err.into_response())
}

fn consent_error(status: StatusCode, error: &str, description: Option<&str>) -> ConsentError {
    let body = match description {
        Some(d) => serde_json::json!({ "error": error, "error_description": d }),
        None => serde_json::json!({ "error": error }),
    };
    (status, axum::Json(body))
}

fn consent_server_error() -> ConsentError {
    consent_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
}

/// Treat empty strings (HTML forms submit empty hidden inputs) as absent.
fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.is_empty())
}

/// Parse the consent body as JSON or form-encoded, by content type.
async fn parse_consent_request(
    req: axum::extract::Request,
) -> Result<ConsentRequest, ConsentError> {
    use axum::extract::FromRequest;

    let is_form = req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim()
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        });

    let parsed = if is_form {
        axum::Form::<ConsentRequest>::from_request(req, &())
            .await
            .map(|axum::Form(v)| v)
            .map_err(|_| ())
    } else {
        axum::Json::<ConsentRequest>::from_request(req, &())
            .await
            .map(|axum::Json(v)| v)
            .map_err(|_| ())
    };

    let mut parsed = parsed.map_err(|_| {
        consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("Malformed consent request"),
        )
    })?;
    parsed.scope = non_empty(parsed.scope);
    parsed.state = non_empty(parsed.state);
    parsed.response_type = non_empty(parsed.response_type);
    parsed.code_challenge = non_empty(parsed.code_challenge);
    parsed.code_challenge_method = non_empty(parsed.code_challenge_method);
    parsed.nonce = non_empty(parsed.nonce);
    Ok(parsed)
}

/// Append query parameters to a (registered) redirect URI.
fn append_query(redirect_uri: &str, params: &[(&str, &str)]) -> String {
    let mut url = redirect_uri.to_string();
    url.push(if url.contains('?') { '&' } else { '?' });
    let pairs: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
        .collect();
    url.push_str(&pairs.join("&"));
    url
}

/// POST /authorize/consent — record the signed-in user's allow/deny decision.
///
/// Authenticated by `auth_middleware` (bearer access token); the user id comes
/// only from the `Extension<Uuid>` it injects. Responds with JSON
/// `{"redirect_uri": "..."}` (the SPA follows it), never an HTTP redirect, and
/// never to a redirect URI that is not registered for the client.
#[utoipa::path(
    post,
    path = "/authorize/consent",
    tag = "OAuth",
    operation_id = "authorize_consent",
    responses(
        (status = 200, description = "The code is issued: where to send the browser", body = crate::openapi::RedirectUriResponse),
        (status = 400, description = "Bad request", body = crate::openapi::OAuthError),
        (status = 403, description = "Forbidden; `terms_required` when the client asks for the terms and the person has not accepted the current ones", body = crate::openapi::OAuthError),
        (status = 500, description = "Server error", body = crate::openapi::OAuthError),
        (status = 401, description = "Refused", body = crate::openapi::ErrorBody),
        (status = 429, description = "Refused", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn authorize_consent(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<lullaby_core::Claims>>,
    req: axum::extract::Request,
) -> Result<axum::Json<serde_json::Value>, ConsentError> {
    let claims = claims.map(|Extension(c)| c);
    let form = parse_consent_request(req).await?;

    // Client and redirect_uri are validated before anything else (including
    // deny) so this endpoint can never be used as an open redirect.
    let client = state
        .storage
        .clients()
        .get(&form.client_id)
        .await
        .map_err(|_| consent_server_error())?
        .ok_or_else(|| consent_error(StatusCode::BAD_REQUEST, "invalid_client", None))?;

    if !client.is_redirect_uri_valid(&form.redirect_uri) {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("redirect_uri is not registered for this client"),
        ));
    }

    if form.response_type.as_deref().is_some_and(|rt| rt != "code") {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            Some("Only response_type=code is supported"),
        ));
    }

    let allow = match form.consent.as_str() {
        "allow" => true,
        "deny" => false,
        _ => {
            return Err(consent_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("consent must be \"allow\" or \"deny\""),
            ))
        }
    };

    // First-party clients skip consent entirely (the authorize flow issues their
    // codes); never mint one from here.
    if client.first_party {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("Consent is not applicable to this client"),
        ));
    }

    let scopes: Vec<String> = form
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(String::from)
        .collect();
    if !client.are_scopes_valid(&scopes) {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            Some("Requested scope is not allowed for this client"),
        ));
    }

    // PKCE (mirrors GET /authorize): public clients must use S256, and S256 is
    // the only method accepted at all.
    let is_public = client.secret_hash.is_none();
    if (is_public || client.require_pkce) && form.code_challenge.is_none() {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code_challenge is required for this client"),
        ));
    }
    if form.code_challenge.is_some() || form.code_challenge_method.is_some() {
        if form.code_challenge.is_none() {
            return Err(consent_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("code_challenge required when code_challenge_method is provided"),
            ));
        }
        if form.code_challenge_method.as_deref() != Some("S256") {
            return Err(consent_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("Only S256 code_challenge_method is supported"),
            ));
        }
    }

    if !allow {
        let mut params = vec![
            ("error", "access_denied"),
            ("error_description", "The user denied the request"),
        ];
        if let Some(s) = form.state.as_deref() {
            params.push(("state", s));
        }
        let redirect = append_query(&form.redirect_uri, &params);
        return Ok(axum::Json(serde_json::json!({ "redirect_uri": redirect })));
    }

    // The terms come before consent is stored and a code is minted: a person who has not accepted
    // them gets neither.
    if let Err(e) = super::consents::require_terms_accepted(&state, user_id, &client.id).await {
        return Err(if e.error_code() == ErrorCode::TermsRequired {
            consent_error(e.status(), e.code(), Some(e.message()))
        } else {
            consent_server_error()
        });
    }

    // Store consent (merge with existing — incremental consent like Google)
    let existing_scopes = state
        .storage
        .consent()
        .get(user_id, &client.id)
        .await
        .ok()
        .flatten()
        .map(|c| c.scopes)
        .unwrap_or_default();
    let mut merged_scopes = existing_scopes;
    for s in &scopes {
        if !merged_scopes.contains(s) {
            merged_scopes.push(s.clone());
        }
    }

    let consent = UserConsent {
        user_id,
        client_id: client.id.clone(),
        scopes: merged_scopes,
        granted_at: Utc::now(),
    };
    state
        .storage
        .consent()
        .grant(&consent)
        .await
        .map_err(|_| consent_server_error())?;

    // Audit: consent granted (user and client only)
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::ConsentGranted)
        .with_details(&format!(
            "client_id={}, scopes={}",
            client.id,
            scopes.join(" ")
        ));
    let _ = state.storage.audit().record_audit(&audit).await;

    // Generate authorization code
    let code = generate_code();
    let now = Utc::now();

    let (assurance, sso_org_id) = minting_assurance(&state, claims.as_ref(), user_id)
        .await
        .map_err(|_| consent_server_error())?;
    let auth_code = AuthorizationCode {
        code: code.clone(),
        client_id: client.id.clone(),
        user_id,
        redirect_uri: form.redirect_uri.clone(),
        scopes,
        code_challenge: form.code_challenge.clone(),
        code_challenge_method: form.code_challenge_method.clone(),
        nonce: form.nonce.clone(),
        created_at: now,
        expires_at: now + Duration::minutes(5),
        used: false,
        amr: Vec::new(),
        acr: None,
        auth_time: None,
        sso_org_id: None,
    }
    .with_session_assurance(&assurance, sso_org_id);

    state
        .storage
        .codes()
        .create(&auth_code)
        .await
        .map_err(|_| consent_server_error())?;

    tracing::info!(
        user_id = %user_id,
        client_id = %client.id,
        "Authorization code issued after consent"
    );

    let mut params = vec![("code", code.as_str())];
    if let Some(s) = form.state.as_deref() {
        params.push(("state", s));
    }
    let redirect = append_query(&form.redirect_uri, &params);
    Ok(axum::Json(serde_json::json!({ "redirect_uri": redirect })))
}

// ==================== Response type ====================

pub enum AuthorizeResponse {
    Redirect(Redirect),
}

impl axum::response::IntoResponse for AuthorizeResponse {
    fn into_response(self) -> axum::response::Response {
        match self {
            AuthorizeResponse::Redirect(r) => r.into_response(),
        }
    }
}

// ==================== Helpers ====================

fn build_redirect(redirect_uri: &str, code: &str, state: Option<&str>) -> Redirect {
    let mut url = redirect_uri.to_string();
    url.push_str(if url.contains('?') { "&" } else { "?" });
    url.push_str(&format!("code={}", code));
    if let Some(s) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(s)));
    }
    Redirect::to(&url)
}

pub(crate) async fn generate_auth_code(
    state: &AppState,
    user_id: Uuid,
    claims: Option<&lullaby_core::Claims>,
    params: &AuthorizeRequest,
) -> Result<AuthorizeResponse, ApiError> {
    // GET /authorize has no JSON channel: a person who owes the terms goes to the hosted sign-in
    // page with this request, where the page's terms step runs.
    match super::consents::require_terms_accepted(state, user_id, &params.client_id).await {
        Ok(()) => {}
        Err(e) if e.error_code() == ErrorCode::TermsRequired => {
            return Ok(AuthorizeResponse::Redirect(Redirect::to(&login_url(
                params, false,
            ))));
        }
        Err(e) => return Err(e),
    }
    let code = generate_code();
    let now = Utc::now();
    let scopes: Vec<String> = params.scope.split_whitespace().map(String::from).collect();
    let (assurance, sso_org_id) = minting_assurance(state, claims, user_id).await?;

    let auth_code = AuthorizationCode {
        code: code.clone(),
        client_id: params.client_id.clone(),
        user_id,
        redirect_uri: params.redirect_uri.clone(),
        scopes,
        code_challenge: params.code_challenge.clone(),
        code_challenge_method: params.code_challenge_method.clone(),
        nonce: params.nonce.clone(),
        created_at: now,
        expires_at: now + Duration::minutes(5),
        used: false,
        amr: Vec::new(),
        acr: None,
        auth_time: None,
        sso_org_id: None,
    }
    .with_session_assurance(&assurance, sso_org_id);

    state.storage.codes().create(&auth_code).await?;

    tracing::info!(user_id = %user_id, client_id = %params.client_id, "Authorization code issued");

    Ok(AuthorizeResponse::Redirect(build_redirect(
        &params.redirect_uri,
        &code,
        params.state.as_deref(),
    )))
}

pub(crate) fn redirect_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Result<AuthorizeResponse, ApiError> {
    let mut url = redirect_uri.to_string();
    url.push_str(if url.contains('?') { "&" } else { "?" });
    url.push_str(&format!(
        "error={}&error_description={}",
        error,
        urlencoding::encode(description)
    ));
    if let Some(s) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(s)));
    }
    Ok(AuthorizeResponse::Redirect(Redirect::to(&url)))
}

fn generate_code() -> String {
    use rand::rngs::OsRng;
    let bytes: [u8; 32] = rand::Rng::gen(&mut OsRng);
    hex::encode(bytes)
}

mod urlencoding {
    pub fn encode(s: &str) -> String {
        let mut result = String::new();
        for c in s.chars() {
            match c {
                'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => result.push(c),
                ' ' => result.push_str("%20"),
                _ => {
                    for b in c.to_string().as_bytes() {
                        result.push_str(&format!("%{:02X}", b));
                    }
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod prompt_tests {
    use super::must_show_login;

    #[test]
    fn must_show_login_is_true_for_login() {
        assert!(must_show_login(Some("login")));
    }

    #[test]
    fn must_show_login_finds_login_in_a_space_separated_list() {
        assert!(must_show_login(Some("consent login")));
        assert!(must_show_login(Some("login  consent")));
    }

    #[test]
    fn must_show_login_is_false_otherwise() {
        assert!(!must_show_login(None));
        assert!(!must_show_login(Some("")));
        assert!(!must_show_login(Some("consent")));
        assert!(!must_show_login(Some("none")));
        assert!(!must_show_login(Some("select_account")));
        assert!(!must_show_login(Some("relogin")));
        assert!(!must_show_login(Some("Login")));
    }
}

#[cfg(test)]
mod consent_tests {
    use std::sync::Arc;

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use lullaby_common::{OAuthClient, User};
    use lullaby_storage::Storage;
    use uuid::Uuid;

    use crate::test_support::{app_for, request_json, send, test_database_url, test_state};
    use crate::AppState;

    const REDIRECT: &str = "https://consent-test.example.invalid/callback";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// Rows created by a test, removed on drop.
    struct Fixture {
        storage: Arc<Storage>,
        users: Vec<Uuid>,
        client_id: String,
    }

    impl Fixture {
        /// Remove the rows this test created. Called at the end of each test;
        /// if a test panics first, the rows carry unique markers and are harmless.
        async fn cleanup(&self) {
            for user_id in &self.users {
                let _ = self
                    .storage
                    .consent()
                    .revoke(*user_id, &self.client_id)
                    .await;
                let _ = self.storage.users().delete(*user_id).await;
            }
            let _ = self.storage.clients().delete(&self.client_id).await;
        }
    }

    async fn make_user(state: &AppState, fx: &mut Fixture) -> User {
        let user = User::new(
            format!("consent-{}@example.invalid", Uuid::new_v4()),
            "not-a-real-hash".to_string(),
        );
        state
            .storage
            .users()
            .create(&user)
            .await
            .expect("create user");
        fx.users.push(user.id);
        user
    }

    fn bearer(state: &AppState, user: &User) -> String {
        let token = state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .expect("mint token");
        format!("Bearer {token}")
    }

    async fn setup(state: &AppState, first_party: bool) -> Fixture {
        let client_id = format!("consent-test-{}", Uuid::new_v4());
        let mut client = OAuthClient::new(
            client_id.clone(),
            "Consent Test".to_string(),
            vec![REDIRECT.to_string()],
            vec!["openid".to_string(), "profile".to_string()],
        );
        client.first_party = first_party;
        state
            .storage
            .clients()
            .upsert(&client)
            .await
            .expect("upsert client");
        Fixture {
            storage: Arc::clone(&state.storage),
            users: Vec::new(),
            client_id,
        }
    }

    fn body(client_id: &str, consent: &str, redirect_uri: &str) -> serde_json::Value {
        serde_json::json!({
            "client_id": client_id,
            "scope": "openid profile",
            "redirect_uri": redirect_uri,
            "state": "xyz-123",
            "response_type": "code",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "consent": consent,
        })
    }

    async fn post(
        app: &axum::Router,
        bearer: Option<&str>,
        body: &serde_json::Value,
    ) -> crate::test_support::TestResponse {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/authorize/consent")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(b) = bearer {
            builder = builder.header(header::AUTHORIZATION, b);
        }
        send(
            app,
            builder
                .body(Body::from(body.to_string()))
                .expect("valid request"),
        )
        .await
    }

    fn code_from(redirect: &str) -> String {
        redirect
            .split(['?', '&'])
            .find_map(|p| p.strip_prefix("code="))
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn consent_without_authorization_is_401() {
        let app = app_for(test_state().await).await;
        let resp = request_json(
            &app,
            Method::POST,
            "/authorize/consent",
            &body("whatever", "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert!(!resp.text().contains("redirect_uri"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn consent_with_bad_bearer_is_401() {
        let app = app_for(test_state().await).await;
        let resp = post(
            &app,
            Some("Bearer not-a-jwt"),
            &body("whatever", "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn forged_user_email_is_ignored_and_no_bearer_is_401() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user_a = make_user(&state, &mut fx).await;
        let user_b = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let mut forged = body(&fx.client_id, "allow", REDIRECT);
        forged["user_email"] = serde_json::json!(user_b.email);

        // Same forged body, no bearer: rejected.
        let resp = post(&app, None, &forged).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);

        // With A's bearer the code belongs to A, whatever user_email says.
        let resp = post(&app, Some(&bearer(&state, &user_a)), &forged).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let code = code_from(&redirect);
        assert!(!code.is_empty(), "redirect {redirect}");
        let stored = state
            .storage
            .codes()
            .get(&code)
            .await
            .expect("read code")
            .expect("code exists");
        assert_eq!(stored.user_id, user_a.id);
        assert_ne!(stored.user_id, user_b.id);
        assert_eq!(stored.client_id, fx.client_id);
        assert!(state
            .storage
            .consent()
            .get(user_b.id, &fx.client_id)
            .await
            .expect("read consent")
            .is_none());
        let _ = state.storage.codes().delete(&code).await;
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn allow_happy_path_returns_json_redirect() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(&fx.client_id, "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        assert!(resp.content_type().starts_with("application/json"));
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(redirect.starts_with(REDIRECT), "{redirect}");
        assert!(redirect.contains("code="), "{redirect}");
        assert!(redirect.contains("state=xyz-123"), "{redirect}");
        let code = code_from(&redirect);
        let stored = state
            .storage
            .codes()
            .get(&code)
            .await
            .expect("read code")
            .expect("code exists");
        assert_eq!(stored.redirect_uri, REDIRECT);
        assert_eq!(stored.scopes, vec!["openid", "profile"]);
        let _ = state.storage.codes().delete(&code).await;
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn form_encoded_body_with_action_alias_is_accepted() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let form = format!(
            "client_id={}&redirect_uri=https%3A%2F%2Fconsent-test.example.invalid%2Fcallback\
             &scope=openid&state=&code_challenge={}&code_challenge_method=S256&action=allow",
            fx.client_id, CHALLENGE
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/authorize/consent")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, bearer(&state, &user))
            .body(Body::from(form))
            .expect("valid request");
        let resp = send(&app, req).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(redirect.starts_with(REDIRECT));
        assert!(!redirect.contains("state="));
        let _ = state.storage.codes().delete(&code_from(&redirect)).await;
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deny_redirects_with_access_denied_and_state() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(&fx.client_id, "deny", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(redirect.starts_with(REDIRECT), "{redirect}");
        assert!(redirect.contains("error=access_denied"), "{redirect}");
        assert!(redirect.contains("state=xyz-123"), "{redirect}");
        assert!(!redirect.contains("code="), "{redirect}");
        assert!(state
            .storage
            .consent()
            .get(user.id, &fx.client_id)
            .await
            .expect("read consent")
            .is_none());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unregistered_redirect_uri_is_400_without_redirect() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;
        let auth = bearer(&state, &user);

        for consent in ["allow", "deny"] {
            let resp = post(
                &app,
                Some(&auth),
                &body(&fx.client_id, consent, "https://evil.example.invalid/steal"),
            )
            .await;
            assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{consent}");
            let json = resp.json();
            assert_eq!(json["error"], "invalid_request");
            assert_eq!(
                json["error_description"],
                "redirect_uri is not registered for this client"
            );
            assert!(json.get("redirect_uri").is_none());
            assert!(!resp.headers.contains_key(header::LOCATION));
            assert!(!resp.text().contains("evil.example"));
        }
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_client_is_400_invalid_client() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(
                &format!("no-such-client-{}", Uuid::new_v4()),
                "allow",
                REDIRECT,
            ),
        )
        .await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["error"], "invalid_client");
        assert!(resp.json().get("redirect_uri").is_none());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scope_pkce_and_client_kind_are_enforced() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;
        let auth = bearer(&state, &user);

        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["scope"] = serde_json::json!("openid admin");
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["error"], "invalid_scope");

        // Public client without PKCE.
        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["code_challenge"] = serde_json::Value::Null;
        b["code_challenge_method"] = serde_json::Value::Null;
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["error"], "invalid_request");

        // Method other than S256.
        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["code_challenge_method"] = serde_json::json!("plain");
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);

        // response_type other than code.
        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["response_type"] = serde_json::json!("token");
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);

        // Unknown decision.
        let resp = post(&app, Some(&auth), &body(&fx.client_id, "maybe", REDIRECT)).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);

        // None of the above may have recorded consent.
        assert!(state
            .storage
            .consent()
            .get(user.id, &fx.client_id)
            .await
            .expect("read consent")
            .is_none());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn first_party_client_cannot_mint_codes_via_consent() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, true).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(&fx.client_id, "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert!(resp.json().get("redirect_uri").is_none());
        fx.cleanup().await;
    }

    /// The old email-and-password form (no bearer) no longer signs anyone in: it checked the
    /// password only, skipping MFA, lockout, captcha, suspension and organization policy.
    #[tokio::test(flavor = "multi_thread")]
    async fn legacy_password_form_is_refused_and_issues_no_code() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let fx_client = setup(&state, true).await;
        let hash =
            lullaby_core::PasswordService::hash("Sup3r-secret-pass!").expect("hash password");
        let mut user = User::new(format!("legacy-{}@example.invalid", Uuid::new_v4()), hash);
        user.email_verified = true;
        state
            .storage
            .users()
            .create(&user)
            .await
            .expect("create user");
        let mut fx = fx_client;
        fx.users.push(user.id);
        let app = app_for(state.clone()).await;

        let form = format!(
            "client_id={}&redirect_uri=https%3A%2F%2Fconsent-test.example.invalid%2Fcallback\
             &scope=openid&email={}&password=Sup3r-secret-pass%21",
            fx.client_id,
            user.email.replace('@', "%40"),
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/authorize")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .expect("valid request");
        let resp = send(&app, req).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{}", resp.text());
        assert!(resp.json().get("redirect_uri").is_none());
        assert!(!resp.text().contains("code="));
        fx.cleanup().await;
    }
}
