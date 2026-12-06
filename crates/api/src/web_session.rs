//! The browser session of the Lullaby web app (site/content/docs/operations/admin-console.mdx).
//!
//! The web app holds no token. After sign-in it sends the token pair it just received to
//! `POST /web/session` once; the server turns that session into a *browser session*: a random
//! secret, kept by the browser only as an `HttpOnly` `__Host-` cookie and by the server only as a
//! SHA-256 hash on the existing `sessions` row. Every request that carries the cookie must pass
//! the same-origin check ([`origin_allows`]); `SameSite=Strict` alone would not stop a script on a
//! sibling subdomain.
//!
//! - [`resolve_browser_session`]: cookie, origin check, live session, account, request `Claims`.
//! - [`create_web_session`] / [`end_web_session`]: `POST` and `DELETE /web/session`.

use axum::{
    extract::State,
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent};
use lullaby_common::SessionAssurance;
use lullaby_common::{Session, User, UserStatus};
use lullaby_core::{Claims, JwtService};
use lullaby_storage::BrowserExchange;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use uuid::Uuid;

use crate::cookies::{
    clear_session_cookie, cookie_value, session_cookie, with_cookie, SESSION_COOKIE,
};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// A real cookie secret is 43 characters; anything longer is not one.
const MAX_SECRET_LEN: usize = 200;
/// A real refresh token is far shorter than this.
const MAX_TOKEN_LEN: usize = 4096;

// ---------------------------------------------------------------------------------------------
// The issuer origin and the same-origin check
// ---------------------------------------------------------------------------------------------

/// `scheme://host[:port]` of `raw`, or `None` when it is not exactly that.
///
/// The scheme must be `http` or `https`; there must be a host; no userinfo, path (a single
/// trailing `/` is dropped), query or fragment. Scheme and host are lowercased and the scheme's
/// default port (80, 443) is dropped, so two spellings of one origin compare equal.
pub fn normalize_origin(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ', '\\']) {
        return None;
    }
    let (host, port) = if rest.starts_with('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        let port = match after {
            "" => None,
            a => Some(a.strip_prefix(':')?),
        };
        (&rest[..=end], port)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        }
    };
    let host_ok = if host.starts_with('[') {
        host.len() > 2
            && host[1..host.len() - 1]
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
    } else {
        !host.is_empty()
            && !host.starts_with(['.', '-'])
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    };
    if !host_ok {
        return None;
    }
    let port = match port {
        None => None,
        Some(p) => {
            let n: u16 = p.parse().ok().filter(|n| *n != 0)?;
            let default = if scheme == "https" { 443 } else { 80 };
            (n != default).then_some(n)
        }
    };
    let host = host.to_ascii_lowercase();
    Some(match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

/// The origin the web app is served from, taken from `jwt.issuer`. The server refuses to start
/// when the issuer is not an origin (see `main.rs`).
pub fn issuer_origin(issuer: &str) -> Result<String, String> {
    normalize_origin(issuer).ok_or_else(|| {
        format!(
            "jwt.issuer must be an origin like https://auth.example.com (scheme, host, optional \
             port, no path); got {issuer:?}"
        )
    })
}

/// Whether a request that is about to be authenticated by the browser cookie (or that creates or
/// ends it) comes from the issuer origin:
///
/// - `Origin` present: it must equal `issuer_origin`; a `null` or malformed one is refused.
/// - `Sec-Fetch-Site` present: `same-origin` passes; `none` (typed address, bookmark) passes only
///   with no `Origin` on a `GET` or `HEAD`; anything else is refused.
/// - No `Origin` on a method other than `GET` and `HEAD`: refused. Browsers send `Origin` on
///   every same-origin `POST`, `PUT`, `PATCH` and `DELETE`, so this fails closed.
pub fn origin_allows(method: &Method, headers: &HeaderMap, issuer_origin: &str) -> bool {
    let safe = matches!(*method, Method::GET | Method::HEAD);
    let origin = match headers.get(header::ORIGIN) {
        None => None,
        Some(v) => match v.to_str().ok().and_then(normalize_origin) {
            Some(o) => Some(o),
            None => return false,
        },
    };
    if let Some(site) = headers.get("sec-fetch-site") {
        match site.to_str().map(str::to_ascii_lowercase).as_deref() {
            Ok("same-origin") => {}
            Ok("none") => {
                if origin.is_some() || !safe {
                    return false;
                }
            }
            _ => return false,
        }
    }
    match origin {
        Some(o) => o == issuer_origin,
        None => safe,
    }
}

fn origin_refused() -> ApiError {
    ApiError::from_code(
        ErrorCode::OriginRefused,
        "The request came from an origin that is not allowed",
    )
}

fn invalid_session() -> ApiError {
    ApiError::from_code(
        ErrorCode::InvalidSession,
        "The session is missing or no longer valid",
    )
}

// ---------------------------------------------------------------------------------------------
// Resolving the cookie
// ---------------------------------------------------------------------------------------------

/// What a cookie request is: its account and the `Claims` handlers read (`sid` names the session).
pub struct BrowserAuth {
    pub user: User,
    pub claims: Claims,
    /// The organization whose IdP signed the session in (`sessions.sso_org_id`); the session is
    /// bound to it. `None` for every other session.
    pub sso_org_id: Option<Uuid>,
}

/// Why a cookie did not authenticate a request.
#[derive(Debug, PartialEq, Eq)]
pub enum BrowserAuthError {
    /// The request carries no cookie.
    NoCookie,
    /// The request does not come from the issuer origin: `403 origin_refused`.
    OriginRefused,
    /// Unknown secret, revoked or ended session, unknown or deleted account: `401`.
    Unauthorized,
    /// The account is suspended: `403 account_suspended`.
    Suspended,
    /// A lookup failed: `500`. Nothing is let through.
    Internal,
}

/// The `Claims` a handler sees on a cookie request, built from the session row and the account.
/// Never signed, never sent anywhere. `amr`, `acr` and `auth_time` are what the exchange stored;
/// a session without them (a migrated one) has an empty `amr` and no `acr` or `auth_time`, so
/// every consumer fails closed. `roles`, `scope`, `jti`, `act` and `impersonator_id` are
/// always empty, and `lullaby` is empty except `sso_org` on a bound session: a browser session is never an impersonation and carries no RBAC claims.
pub fn request_claims(
    state: &AppState,
    session: &Session,
    user: &User,
    now: DateTime<Utc>,
) -> Claims {
    let assurance = &session.assurance;
    let issuer = state.config.jwt.issuer.clone();
    Claims {
        sub: user.id.to_string(),
        email: user.token_email().to_string(),
        email_verified: (!user.token_email().is_empty()).then_some(true),
        name: user.name.clone(),
        iss: issuer.clone(),
        iat: now.timestamp(),
        exp: session.expires_at.timestamp(),
        aud: Some(vec![issuer]),
        phone: user.phone.clone(),
        phone_verified: Some(user.phone_verified),
        roles: None,
        org_id: session.org_id.map(|id| id.to_string()),
        impersonator_id: None,
        // A bound session's claims say so and nothing else (no roles, no tenants): the cookie
        // path never carried RBAC claims, so there is nothing for the claims wrapper to narrow.
        lullaby: session.sso_org_id.map(|org| lullaby_core::LullabyClaims {
            sso_org: Some(org.to_string()),
            ..Default::default()
        }),
        act: None,
        jti: None,
        sid: Some(session.id.to_string()),
        scope: None,
        acr: assurance.acr.clone(),
        amr: assurance.amr.clone(),
        auth_time: assurance.auth_time_secs(),
    }
}

/// The account of the live browser session the request's `__Host-lullaby_session` cookie names,
/// if there is one: the session exists, is not revoked and has not passed its idle or absolute
/// deadline. Reads only: nothing moves the session's deadline and no origin check applies, so it
/// is for telling the person what a new sign-in would replace, never for authenticating.
pub async fn live_browser_user(state: &AppState, headers: &HeaderMap) -> Option<Uuid> {
    let secret = cookie_value(headers, SESSION_COOKIE)
        .filter(|s| !s.is_empty() && s.len() <= MAX_SECRET_LEN)?;
    let found = state
        .storage
        .sessions()
        .get_by_browser_secret(&JwtService::hash_refresh_token(&secret))
        .await
        .ok()??;
    let session = found.session;
    let lifetime = session.lifetime();
    session
        .refreshed_expiry(Utc::now(), lifetime)
        .map(|_| session.user_id)
}

/// Authenticate a request by its `__Host-lullaby_session` cookie.
///
/// In order: the cookie is present (else `NoCookie`); the request passes [`origin_allows`]; the
/// secret's hash names a session that is not revoked and has not passed its idle or absolute
/// deadline; the account exists, is not deleted and is not suspended. A live session's idle
/// deadline moves forward (a write at most once a minute).
pub async fn resolve_browser_session(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
) -> Result<BrowserAuth, BrowserAuthError> {
    let secret = cookie_value(headers, SESSION_COOKIE)
        .filter(|s| !s.is_empty() && s.len() <= MAX_SECRET_LEN)
        .ok_or(BrowserAuthError::NoCookie)?;
    let origin = issuer_origin(&state.config.jwt.issuer).map_err(|e| {
        tracing::error!(error = %e, "Issuer origin is unusable");
        BrowserAuthError::Internal
    })?;
    if !origin_allows(method, headers, &origin) {
        tracing::warn!(method = %method, "Cookie request from another origin refused");
        return Err(BrowserAuthError::OriginRefused);
    }

    let found = state
        .storage
        .sessions()
        .get_by_browser_secret(&JwtService::hash_refresh_token(&secret))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Browser session lookup failed");
            BrowserAuthError::Internal
        })?
        .ok_or(BrowserAuthError::Unauthorized)?;
    let session = found.session;
    let now = Utc::now();
    let lifetime = session.lifetime();
    let Some(expires_at) = session.refreshed_expiry(now, lifetime) else {
        return Err(BrowserAuthError::Unauthorized);
    };

    let user = state
        .storage
        .users()
        .get(session.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Browser session account lookup failed");
            BrowserAuthError::Internal
        })?
        .ok_or(BrowserAuthError::Unauthorized)?;
    match user.status {
        UserStatus::Active => {}
        UserStatus::Suspended => return Err(BrowserAuthError::Suspended),
        UserStatus::Deleted | UserStatus::Merged => return Err(BrowserAuthError::Unauthorized),
    }

    if let Err(e) = state
        .storage
        .sessions()
        .touch_browser_session(session.id, now, expires_at)
        .await
    {
        // Not a security failure: the session is live; its idle deadline just did not move.
        tracing::warn!(error = %e, "Could not move a browser session's idle deadline");
    }

    let mut session = session;
    session.expires_at = expires_at;
    let claims = request_claims(state, &session, &user, now);
    Ok(BrowserAuth {
        user,
        claims,
        sso_org_id: session.sso_org_id,
    })
}

// ---------------------------------------------------------------------------------------------
// POST /web/session, DELETE /web/session
// ---------------------------------------------------------------------------------------------

/// The body of `POST /web/session`. The old `migrate` flag (the one-time move of `localStorage`
/// tokens without a usable access token) was retired on 29 Oct 2026, before the cookie session
/// was ever deployed: a body that still sends it is read as an ordinary exchange, so it needs a
/// valid access token like any other.
#[derive(Debug, Deserialize)]
pub struct CreateWebSessionRequest {
    pub refresh_token: String,
    /// The access token that came with `refresh_token`. Required.
    #[serde(default)]
    pub access_token: Option<String>,
}

fn random_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `POST /web/session`: exchange the sign-in token pair for the browser cookie. Single use; see
/// `SessionStore::convert_to_browser`.
///
/// `204` and `Set-Cookie`; `401 invalid_session` for an unknown, spent (that revokes the
/// session), revoked or ended refresh token, a session not created by the hosted Lullaby
/// sign-in (any `client_id` but none; see
/// `lullaby_common::is_hosted_sign_in_client`), or an access token that is missing, does not
/// verify, is an impersonation token or does not belong to the same session;
/// `403 origin_refused`.
pub async fn create_web_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateWebSessionRequest>,
) -> Result<Response, ApiError> {
    let origin = issuer_origin(&state.config.jwt.issuer).map_err(ApiError::internal_from)?;
    if !origin_allows(&Method::POST, &headers, &origin) {
        tracing::warn!("Web session exchange from another origin refused");
        return Err(origin_refused());
    }
    if req.refresh_token.is_empty() || req.refresh_token.len() > MAX_TOKEN_LEN {
        return Err(invalid_session());
    }

    // The access token ties the exchange to one session and carries the sign-in assurance.
    let access_token = req
        .access_token
        .as_deref()
        .filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN_LEN)
        .ok_or_else(invalid_session)?;
    let claims = state
        .verify_own_bearer(access_token)
        .await
        .ok()
        .filter(|c| c.act.is_none() && c.impersonator_id.is_none())
        .ok_or_else(invalid_session)?;
    let expected_session = claims
        .sid
        .as_deref()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(invalid_session)?;
    let assurance = SessionAssurance {
        amr: claims.amr.clone(),
        acr: claims.acr.clone(),
        auth_time: claims
            .auth_time
            .and_then(|t| DateTime::<Utc>::from_timestamp(t, 0)),
    };

    let secret = random_secret();
    let outcome = state
        .storage
        .sessions()
        .convert_to_browser(
            &JwtService::hash_refresh_token(&req.refresh_token),
            &JwtService::hash_refresh_token(&secret),
            &JwtService::hash_refresh_token(&random_secret()),
            &assurance,
            Some(expected_session),
        )
        .await
        .map_err(ApiError::internal_from)?;
    let session = match outcome {
        BrowserExchange::Converted(session) => *session,
        BrowserExchange::Invalid => return Err(invalid_session()),
        BrowserExchange::Replayed { session_id } => {
            tracing::warn!(session_id = %session_id, "Spent refresh token presented to the web session exchange: session revoked");
            return Err(invalid_session());
        }
    };

    // A browser that signs in again drops the session it held before.
    if let Some(old) = cookie_value(&headers, SESSION_COOKIE).filter(|s| s.len() <= MAX_SECRET_LEN)
    {
        if let Ok(Some(previous)) = state
            .storage
            .sessions()
            .get_by_browser_secret(&JwtService::hash_refresh_token(&old))
            .await
        {
            if previous.session.id != session.id {
                let _ = state
                    .storage
                    .sessions()
                    .revoke_session(previous.session.id)
                    .await;
            }
        }
    }

    let lifetime = session.lifetime();
    let max_age = (session.absolute_deadline(lifetime) - Utc::now()).num_seconds();
    tracing::info!(session_id = %session.id, user_id = %session.user_id, "Browser session created");
    with_cookie(
        StatusCode::NO_CONTENT.into_response(),
        &session_cookie(&secret, max_age),
    )
}

/// `DELETE /web/session`: sign out. Revokes the session the cookie names, if it names a live one,
/// and always answers `204` with an expired cookie. The origin check applies as everywhere:
/// `403 origin_refused` for a request from another origin.
pub async fn end_web_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let origin = issuer_origin(&state.config.jwt.issuer).map_err(ApiError::internal_from)?;
    if !origin_allows(&Method::DELETE, &headers, &origin) {
        return Err(origin_refused());
    }
    if let Some(secret) = cookie_value(&headers, SESSION_COOKIE)
        .filter(|s| !s.is_empty() && s.len() <= MAX_SECRET_LEN)
    {
        let found = state
            .storage
            .sessions()
            .get_by_browser_secret(&JwtService::hash_refresh_token(&secret))
            .await
            .map_err(ApiError::internal_from)?;
        if let Some(found) = found {
            let revoked = state
                .storage
                .sessions()
                .revoke_session(found.session.id)
                .await
                .map_err(ApiError::internal_from)?;
            if revoked {
                let event = AuditEvent::new(audit_key::SESSION_SIGN_OUT)
                    .actor(AuditActor::user(found.session.user_id))
                    .session_id(&found.session.id.to_string());
                crate::handlers::console_audit::record(
                    &state,
                    crate::handlers::console_audit::with_request(event, &headers),
                )
                .await;
            }
        }
    }
    with_cookie(
        StatusCode::NO_CONTENT.into_response(),
        &clear_session_cookie(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn origins_normalise_to_scheme_host_and_a_non_default_port() {
        let ok = [
            ("https://auth.lullaby.test", "https://auth.lullaby.test"),
            ("https://Auth.Lullaby.test/", "https://auth.lullaby.test"),
            ("HTTPS://auth.lullaby.test:443", "https://auth.lullaby.test"),
            ("http://localhost:80", "http://localhost"),
            ("http://localhost:3005", "http://localhost:3005"),
            ("https://[::1]:8443", "https://[::1]:8443"),
        ];
        for (raw, want) in ok {
            assert_eq!(normalize_origin(raw).as_deref(), Some(want), "{raw}");
        }
        let bad = [
            "",
            "auth.lullaby.test",
            "ftp://auth.lullaby.test",
            "https://auth.lullaby.test/path",
            "https://auth.lullaby.test/?x=1",
            "https://user@auth.lullaby.test",
            "https://auth.lullaby.test:0",
            "https://auth.lullaby.test:99999",
            "https://auth.lullaby.test:abc",
            "https://",
            "https://-bad.example",
            "null",
        ];
        for raw in bad {
            assert_eq!(normalize_origin(raw), None, "{raw}");
        }
        assert!(issuer_origin("not a url").is_err());
        assert!(issuer_origin("https://auth.lullaby.test/oauth").is_err());
    }

    fn hdrs(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, HeaderValue::from_static(v));
        }
        h
    }

    #[test]
    fn the_origin_table() {
        const ISSUER: &str = "https://auth.lullaby.test";
        const OK: &str = "https://auth.lullaby.test";
        const OTHER: &str = "https://lullaby.test";
        type Case = (Method, Vec<(&'static str, &'static str)>, bool);
        let cases: [Case; 16] = [
            (Method::GET, vec![("origin", OK)], true),
            (Method::POST, vec![("origin", OK)], true),
            (
                Method::POST,
                vec![("origin", OK), ("sec-fetch-site", "same-origin")],
                true,
            ),
            (
                Method::POST,
                vec![("origin", OK), ("sec-fetch-site", "same-site")],
                false,
            ),
            (
                Method::POST,
                vec![("origin", OK), ("sec-fetch-site", "cross-site")],
                false,
            ),
            (
                Method::GET,
                vec![("origin", OK), ("sec-fetch-site", "none")],
                false,
            ),
            (Method::GET, vec![("origin", OTHER)], false),
            (Method::POST, vec![("origin", OTHER)], false),
            (Method::DELETE, vec![("origin", "null")], false),
            (Method::GET, vec![], true),
            (Method::HEAD, vec![("sec-fetch-site", "same-origin")], true),
            (Method::POST, vec![], false),
            (
                Method::DELETE,
                vec![("sec-fetch-site", "same-origin")],
                false,
            ),
            (Method::GET, vec![("sec-fetch-site", "none")], true),
            (Method::POST, vec![("sec-fetch-site", "none")], false),
            (Method::GET, vec![("sec-fetch-site", "cross-site")], false),
        ];
        for (method, pairs, want) in cases {
            assert_eq!(
                origin_allows(&method, &hdrs(&pairs), ISSUER),
                want,
                "{method} {pairs:?}"
            );
        }
        // A sibling subdomain of the issuer is another origin.
        assert!(!origin_allows(
            &Method::GET,
            &hdrs(&[("origin", "https://devauth.lullaby.test")]),
            ISSUER
        ));
    }
}
